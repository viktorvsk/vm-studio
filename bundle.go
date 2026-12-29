package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// A bundle carries all controller data except console sign-in, settings,
// revisions and activity between databases, for example into a container
// that only accepts an uploaded file. It contains private keys and
// credentials, so it is written with mode 0600.

const (
	bundleFormat  = "vm-studio-bundle"
	bundleVersion = 1
	bundleLimit   = 32 << 20
)

type controllerBundle struct {
	Format        string             `json:"format"`
	Version       int                `json:"version"`
	Identities    []bundleIdentity   `json:"ssh_identities"`
	Hosts         []bundleHost       `json:"hosts"`
	KnownHosts    []bundleKnownHosts `json:"known_hosts"`
	RelayHost     *relayHost         `json:"relay_host,omitempty"`
	VMDefaults    *string            `json:"vm_defaults,omitempty"`
	SSHPublicKeys []bundlePublicKey  `json:"ssh_public_keys"`
	GuestKeys     []bundleGuestKey   `json:"guest_keys"`
	DNSProfiles   []dnsProfile       `json:"dns_profiles"`
	Domains       []assignedDomain   `json:"domains"`
	Relays        []relayState       `json:"relays"`
}

type bundleIdentity struct {
	ID         string `json:"id"`
	Source     string `json:"source,omitempty"`
	PrivateKey string `json:"private_key"`
}

type bundleHost struct {
	Name             string            `json:"name"`
	Target           string            `json:"target"`
	Port             int               `json:"port,omitempty"`
	Identity         string            `json:"identity,omitempty"`
	KnownHosts       string            `json:"known_hosts,omitempty"`
	KnownHostsSource string            `json:"known_hosts_source,omitempty"`
	StateHomes       []string          `json:"state_homes"`
	IncusProject     string            `json:"incus_project,omitempty"`
	Sudo             bool              `json:"sudo,omitempty"`
	GuestIdentities  map[string]string `json:"guest_identities,omitempty"`
}

type bundleKnownHosts struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Lines   string `json:"lines"`
}

type bundlePublicKey struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
}

type bundleGuestKey struct {
	ID         string `json:"id"`
	VM         string `json:"vm,omitempty"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

func (h bundleHost) remote() remoteHost {
	return remoteHost{Name: h.Name, Target: h.Target, Port: h.Port, Identity: h.Identity, KnownHostsFile: h.KnownHostsSource,
		StateHomes: h.StateHomes, IncusProject: h.IncusProject, Sudo: h.Sudo, GuestIdentities: h.GuestIdentities, knownHosts: h.KnownHosts}
}

func newBundle() controllerBundle {
	return controllerBundle{Format: bundleFormat, Version: bundleVersion, Identities: []bundleIdentity{}, Hosts: []bundleHost{},
		KnownHosts: []bundleKnownHosts{}, SSHPublicKeys: []bundlePublicKey{}, GuestKeys: []bundleGuestKey{},
		DNSProfiles: []dnsProfile{}, Domains: []assignedDomain{}, Relays: []relayState{}}
}

// exportBundle reads every controller record into a bundle in a stable order.
func exportBundle(ctx context.Context, db *sql.DB) (controllerBundle, error) {
	b := newBundle()
	scan := func(query string, row func(*sql.Rows) error) error {
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := row(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	err := scan(`SELECT id, source, private_key FROM ssh_identities ORDER BY id`, func(rows *sql.Rows) error {
		var item bundleIdentity
		var key []byte
		err := rows.Scan(&item.ID, &item.Source, &key)
		item.PrivateKey = string(key)
		b.Identities = append(b.Identities, item)
		return err
	})
	if err != nil {
		return b, err
	}
	hosts, err := loadHosts(ctx, db)
	if err != nil {
		return b, err
	}
	for _, h := range hosts {
		b.Hosts = append(b.Hosts, bundleHost{Name: h.Name, Target: h.Target, Port: h.Port, Identity: h.Identity,
			KnownHosts: h.knownHosts, KnownHostsSource: h.KnownHostsFile, StateHomes: h.StateHomes,
			IncusProject: h.IncusProject, Sudo: h.Sudo, GuestIdentities: h.GuestIdentities})
	}
	err = scan(`SELECT address, port, lines FROM ssh_known_hosts ORDER BY address, port`, func(rows *sql.Rows) error {
		var item bundleKnownHosts
		err := rows.Scan(&item.Address, &item.Port, &item.Lines)
		b.KnownHosts = append(b.KnownHosts, item)
		return err
	})
	if err != nil {
		return b, err
	}
	relay, err := readRelayHostFrom(ctx, db)
	if err != nil {
		return b, err
	}
	if relay.Target != "" {
		b.RelayHost = &relay
	}
	var defaults []byte
	err = db.QueryRowContext(ctx, `SELECT cloud_init FROM vm_defaults WHERE id = 1`).Scan(&defaults)
	if err == nil {
		text := string(defaults)
		b.VMDefaults = &text
	} else if !errors.Is(err, sql.ErrNoRows) {
		return b, err
	}
	err = scan(`SELECT name, public_key FROM ssh_public_keys ORDER BY name`, func(rows *sql.Rows) error {
		var item bundlePublicKey
		err := rows.Scan(&item.Name, &item.PublicKey)
		b.SSHPublicKeys = append(b.SSHPublicKeys, item)
		return err
	})
	if err != nil {
		return b, err
	}
	err = scan(`SELECT id, vm, public_key, private_key FROM guest_keys ORDER BY id`, func(rows *sql.Rows) error {
		var item bundleGuestKey
		var key []byte
		err := rows.Scan(&item.ID, &item.VM, &item.PublicKey, &key)
		item.PrivateKey = string(key)
		b.GuestKeys = append(b.GuestKeys, item)
		return err
	})
	if err != nil {
		return b, err
	}
	var names []string
	err = scan(`SELECT name FROM dns_profiles ORDER BY name`, func(rows *sql.Rows) error {
		var name string
		err := rows.Scan(&name)
		names = append(names, name)
		return err
	})
	if err != nil {
		return b, err
	}
	for _, name := range names {
		profile, err := readDNSProfileFrom(ctx, db, name)
		if err != nil {
			return b, err
		}
		b.DNSProfiles = append(b.DNSProfiles, profile)
	}
	if b.Domains, err = readAssignedDomains(ctx, db); err != nil {
		return b, err
	}
	names = nil
	err = scan(`SELECT name FROM relays ORDER BY name`, func(rows *sql.Rows) error {
		var name string
		err := rows.Scan(&name)
		names = append(names, name)
		return err
	})
	if err != nil {
		return b, err
	}
	for _, name := range names {
		state, err := savedRelayFrom(ctx, db, name)
		if err != nil {
			return b, err
		}
		b.Relays = append(b.Relays, state)
	}
	return b, nil
}

type importSummary struct {
	Identities    int      `json:"ssh_identities"`
	Hosts         []string `json:"hosts"`
	KnownHosts    int      `json:"known_hosts"`
	RelayHost     bool     `json:"relay_host"`
	VMDefaults    bool     `json:"vm_defaults"`
	SSHPublicKeys []string `json:"ssh_public_keys"`
	GuestKeys     int      `json:"guest_keys"`
	DNSProfiles   []string `json:"dns_profiles"`
	Domains       []string `json:"domains"`
	Relays        []string `json:"relays"`
}

// print lists counts and names only, never key or credential material.
func (s importSummary) print(w io.Writer) {
	list := func(label string, names []string) {
		fmt.Fprintf(w, "%-16s %d", label, len(names))
		if len(names) > 0 {
			fmt.Fprintf(w, " (%s)", strings.Join(names, ", "))
		}
		fmt.Fprintln(w)
	}
	yes := map[bool]int{false: 0, true: 1}
	list("Hosts", s.Hosts)
	fmt.Fprintf(w, "%-16s %d\n", "SSH identities", s.Identities)
	fmt.Fprintf(w, "%-16s %d\n", "Relay host keys", s.KnownHosts)
	fmt.Fprintf(w, "%-16s %d\n", "Relay host", yes[s.RelayHost])
	fmt.Fprintf(w, "%-16s %d\n", "VM defaults", yes[s.VMDefaults])
	list("SSH keys", s.SSHPublicKeys)
	fmt.Fprintf(w, "%-16s %d\n", "Guest keys", s.GuestKeys)
	list("DNS profiles", s.DNSProfiles)
	list("Domains", s.Domains)
	list("Relays", s.Relays)
}

func (b controllerBundle) validate() error {
	if b.Format != bundleFormat {
		return errors.New("not a vm-studio bundle")
	}
	if b.Version > bundleVersion {
		return errors.New("the bundle was written by a newer vm-studio; upgrade vm-studio")
	}
	if b.Version != bundleVersion {
		return fmt.Errorf("unsupported bundle version %d", b.Version)
	}
	seen := map[string]bool{}
	unique := func(kind, key string) error {
		if seen[kind+"\x00"+key] {
			return fmt.Errorf("the bundle lists %s %s twice", kind, key)
		}
		seen[kind+"\x00"+key] = true
		return nil
	}
	for _, item := range b.Identities {
		if item.ID != identityID([]byte(item.PrivateKey)) || !validPrivateKey([]byte(item.PrivateKey)) {
			return errors.New("the bundle has an invalid SSH identity")
		}
	}
	for _, item := range b.Hosts {
		if err := item.remote().validate(); err != nil {
			return fmt.Errorf("host %s: %w", item.Name, err)
		}
		if err := unique("host", item.Name); err != nil {
			return err
		}
		if strings.ContainsRune(item.KnownHosts, 0) {
			return fmt.Errorf("host %s: invalid known hosts", item.Name)
		}
	}
	for _, item := range b.KnownHosts {
		if item.Address == "" || item.Port < 1 || item.Port > 65535 || item.Lines == "" || strings.ContainsRune(item.Lines, 0) {
			return errors.New("the bundle has an invalid relay host key")
		}
		if err := unique("host key", fmt.Sprintf("%s:%d", item.Address, item.Port)); err != nil {
			return err
		}
	}
	if b.RelayHost != nil {
		if err := b.RelayHost.validate(); err != nil {
			return fmt.Errorf("relay host: %w", err)
		}
	}
	if b.VMDefaults != nil {
		if _, err := parseCloudInit([]byte(*b.VMDefaults)); err != nil {
			return fmt.Errorf("VM defaults: %w", err)
		}
	}
	for _, item := range b.SSHPublicKeys {
		key, err := sshPublicKey([]byte(item.PublicKey))
		if err != nil || !instanceName.MatchString(item.Name) || string(key) != item.PublicKey {
			return fmt.Errorf("SSH key %s is invalid", item.Name)
		}
		if err := unique("SSH key", item.Name); err != nil {
			return err
		}
	}
	for _, item := range b.GuestKeys {
		if item.ID == "" || sshKeyDigest([]byte(item.PublicKey)) != item.ID || !validPrivateKey([]byte(item.PrivateKey)) {
			return errors.New("the bundle has an invalid guest key")
		}
		if !privateKeyMatches([]byte(item.PrivateKey), []byte(item.PublicKey)) {
			return fmt.Errorf("guest key %s: the private key does not match its public key", item.ID[:12])
		}
	}
	for _, item := range b.DNSProfiles {
		if err := item.validate(); err != nil {
			return fmt.Errorf("DNS profile %s: %w", item.Name, err)
		}
		if err := unique("DNS profile", item.Name); err != nil {
			return err
		}
	}
	for _, item := range b.Domains {
		if domain, err := normalizeDomain(item.Domain); err != nil || domain != item.Domain || item.VM == "" {
			return fmt.Errorf("domain %s is invalid", item.Domain)
		}
		if err := unique("domain", item.Domain); err != nil {
			return err
		}
	}
	for _, item := range b.Relays {
		if err := item.validate(); err != nil {
			return fmt.Errorf("relay %s: %w", item.Deployment.Name, err)
		}
		if err := unique("relay", item.Deployment.Name); err != nil {
			return err
		}
	}
	return nil
}

// importBundle merges a bundle into the database in one transaction. Records
// are matched by their names or key fingerprints, so importing again updates
// them and never duplicates them.
func importBundle(ctx context.Context, db *sql.DB, r io.Reader) (importSummary, error) {
	var summary importSummary
	data, err := io.ReadAll(io.LimitReader(r, bundleLimit+1))
	if err != nil {
		return summary, err
	}
	if len(data) > bundleLimit {
		return summary, fmt.Errorf("the bundle exceeds %d MiB", bundleLimit>>20)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var b controllerBundle
	if err := decoder.Decode(&b); err != nil || decoder.Decode(new(any)) != io.EOF {
		return summary, errors.New("the file is not a valid vm-studio bundle")
	}
	if err := b.validate(); err != nil {
		return summary, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return summary, err
	}
	defer tx.Rollback()
	for _, item := range b.Identities {
		if _, err := saveIdentity(ctx, tx, []byte(item.PrivateKey), item.Source); err != nil {
			return summary, err
		}
		summary.Identities++
	}
	checkIdentity := func(owner, ref string) error {
		if ref == "" {
			return nil
		}
		if _, err := identityKey(ctx, tx, ref); err != nil {
			return fmt.Errorf("%s refers to an SSH identity that is not in the bundle or the database", owner)
		}
		return nil
	}
	areas := map[string]bool{}
	for _, item := range b.Hosts {
		host := item.remote()
		if err := checkIdentity("host "+host.Name, host.Identity); err != nil {
			return summary, err
		}
		if err := upsertHost(ctx, tx, host); err != nil {
			return summary, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_guest_identities WHERE host = ?`, host.Name); err != nil {
			return summary, err
		}
		for _, vm := range sortedKeys(host.GuestIdentities) {
			ref := host.GuestIdentities[vm]
			if err := checkIdentity("host "+host.Name, ref); err != nil {
				return summary, err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_guest_identities (host, vm, identity) VALUES (?, ?, ?)`, host.Name, vm, ref); err != nil {
				return summary, err
			}
		}
		summary.Hosts = append(summary.Hosts, host.Name)
		areas["hosts"], areas["vms"] = true, true
	}
	for _, item := range b.KnownHosts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ssh_known_hosts (address, port, lines) VALUES (?, ?, ?)
			ON CONFLICT(address, port) DO UPDATE SET lines = excluded.lines`, item.Address, item.Port, item.Lines); err != nil {
			return summary, err
		}
		summary.KnownHosts++
	}
	if relay := b.RelayHost; relay != nil {
		if err := checkIdentity("the relay host", relay.Identity); err != nil {
			return summary, err
		}
		port := relay.effectivePort()
		if _, err := tx.ExecContext(ctx, `INSERT INTO relay_host (id, target, port, identity, use_sudo, public_address, traefik_network)
			VALUES (1, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET target = excluded.target, port = excluded.port,
			identity = excluded.identity, use_sudo = excluded.use_sudo, public_address = excluded.public_address,
			traefik_network = excluded.traefik_network`,
			relay.Target, port, relay.Identity, relay.UseSudo, relay.PublicAddress, relay.TraefikNetwork); err != nil {
			return summary, err
		}
		summary.RelayHost, areas["hosts"] = true, true
	}
	if b.VMDefaults != nil {
		if _, err := tx.ExecContext(ctx, `INSERT INTO vm_defaults (id, cloud_init) VALUES (1, ?)
			ON CONFLICT(id) DO UPDATE SET cloud_init = excluded.cloud_init`, []byte(*b.VMDefaults)); err != nil {
			return summary, err
		}
		summary.VMDefaults, areas["defaults"] = true, true
	}
	for _, item := range b.SSHPublicKeys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ssh_public_keys (name, public_key) VALUES (?, ?)
			ON CONFLICT(name) DO UPDATE SET public_key = excluded.public_key`, item.Name, item.PublicKey); err != nil {
			return summary, err
		}
		summary.SSHPublicKeys, areas["ssh_keys"] = append(summary.SSHPublicKeys, item.Name), true
	}
	for _, item := range b.GuestKeys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO guest_keys (id, vm, public_key, private_key) VALUES (?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET vm = excluded.vm, public_key = excluded.public_key, private_key = excluded.private_key`,
			item.ID, item.VM, item.PublicKey, []byte(item.PrivateKey)); err != nil {
			return summary, err
		}
		summary.GuestKeys, areas["vms"] = summary.GuestKeys+1, true
	}
	for _, item := range b.DNSProfiles {
		old, err := readDNSProfileFrom(ctx, tx, item.Name)
		if err == nil && (old.Provider != item.Provider || old.Zone != item.Zone) {
			return summary, fmt.Errorf("DNS profile %s already exists for another provider or zone; rename it in the bundle or remove it here first", item.Name)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return summary, err
		}
		if err := upsertDNSProfile(ctx, tx, item); err != nil {
			return summary, err
		}
		summary.DNSProfiles, areas["dns"] = append(summary.DNSProfiles, item.Name), true
	}
	for _, item := range b.Domains {
		if err := saveAssignedDomain(ctx, tx, item); err != nil {
			return summary, err
		}
		summary.Domains, areas["dns"] = append(summary.Domains, item.Domain), true
	}
	for _, item := range b.Relays {
		if err := checkIdentity("relay "+item.Deployment.Name, item.Deployment.Host.Identity); err != nil {
			return summary, err
		}
		if err := upsertRelayState(ctx, tx, item); err != nil {
			return summary, err
		}
		summary.Relays, areas["dns"] = append(summary.Relays, item.Deployment.Name), true
	}
	for _, area := range sortedKeys(areas) {
		if err := bumpRevision(ctx, tx, area); err != nil {
			return summary, err
		}
	}
	return summary, tx.Commit()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// writePrivateFile replaces path with data, readable only by its owner.
func writePrivateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".vm-studio-")
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Chmod(0600), file.Close()); err != nil {
		_ = os.Remove(file.Name())
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		_ = os.Remove(file.Name())
		return err
	}
	return nil
}

func exportCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("export", flag.ContinueOnError)
	output := flags.String("output", "", "new bundle file (mode 0600) with keys and credentials")
	if err := parse(flags, args); err != nil {
		return err
	}
	if *output == "" {
		return errors.New("provide --output FILE")
	}
	db, err := store()
	if err != nil {
		return err
	}
	b, err := exportBundle(ctx, db)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivateFile(localPath(*output), append(data, '\n')); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Wrote %d hosts, %d SSH identities, %d DNS profiles and %d relays to %s. The file holds private keys and credentials.\n",
		len(b.Hosts), len(b.Identities), len(b.DNSProfiles), len(b.Relays), *output)
	return nil
}

func importCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("import", flag.ContinueOnError)
	file := flags.String("file", "", "bundle written by vm-studio export (mode 0600)")
	if err := parse(flags, args); err != nil {
		return err
	}
	data, err := privateFileLimit(*file, bundleLimit)
	if err != nil {
		return err
	}
	db, err := store()
	if err != nil {
		return err
	}
	summary, err := importBundle(ctx, db, bytes.NewReader(data))
	if err != nil {
		return err
	}
	fmt.Println("Imported:")
	summary.print(os.Stdout)
	return nil
}

// configImport reads a file-based config layout into the SQLite database.
type configImport struct {
	configDir, hostsFile, stateHome, sshDir string
	bundle                                  controllerBundle
	problems, notes                         []string
}

func importConfigCommand(ctx context.Context, args []string) error {
	in := configImport{bundle: newBundle()}
	flags := flag.NewFlagSet("import-config", flag.ContinueOnError)
	flags.StringVar(&in.configDir, "config-dir", "", "configuration directory (default ~/.config/vm-studio, or the directory of VM_STUDIO_HOSTS_FILE)")
	flags.StringVar(&in.stateHome, "state-home", "", "state home with .relays (default VM_STUDIO_HOME or ~/.vm-studio)")
	flags.StringVar(&in.sshDir, "ssh-dir", "", "OpenSSH directory with known_hosts and config (default ~/.ssh)")
	if err := parse(flags, args); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	switch {
	case in.configDir != "":
		in.configDir = localPath(in.configDir)
		in.hostsFile = filepath.Join(in.configDir, "hosts.json")
	case os.Getenv("VM_STUDIO_HOSTS_FILE") != "":
		in.hostsFile = localPath(os.Getenv("VM_STUDIO_HOSTS_FILE"))
		in.configDir = filepath.Dir(in.hostsFile)
	default:
		in.configDir = filepath.Join(home, ".config", "vm-studio")
		in.hostsFile = filepath.Join(in.configDir, "hosts.json")
	}
	if in.stateHome == "" {
		if in.stateHome, err = stateHome(); err != nil {
			return err
		}
	}
	in.stateHome = localPath(in.stateHome)
	if in.sshDir == "" {
		in.sshDir = filepath.Join(home, ".ssh")
	}
	in.sshDir = localPath(in.sshDir)
	in.read(ctx)
	db, err := store()
	if err != nil {
		return err
	}
	data, err := json.Marshal(in.bundle)
	if err != nil {
		return err
	}
	summary, err := importBundle(ctx, db, bytes.NewReader(data))
	if err != nil {
		return err
	}
	fmt.Printf("Imported from %s and %s:\n", in.configDir, in.stateHome)
	summary.print(os.Stdout)
	for _, note := range in.notes {
		fmt.Println("Note:", note)
	}
	for _, problem := range in.problems {
		fmt.Println("Not imported:", problem)
	}
	if len(in.problems) > 0 {
		return fmt.Errorf("%d items were not imported; fix them and run import-config again", len(in.problems))
	}
	fmt.Println("The source files were left in place.")
	return nil
}

// keyPath maps ~/.ssh paths into --ssh-dir and expands other ~/ paths.
func (in *configImport) keyPath(path string) string {
	if rest, ok := strings.CutPrefix(path, "~/.ssh/"); ok {
		return filepath.Join(in.sshDir, rest)
	}
	if home, err := os.UserHomeDir(); err == nil {
		if rest, ok := strings.CutPrefix(path, filepath.Join(home, ".ssh")+string(filepath.Separator)); ok {
			return filepath.Join(in.sshDir, rest)
		}
	}
	return localPath(path)
}

func (in *configImport) sshConfig() string {
	config := filepath.Join(in.sshDir, "config")
	if info, err := os.Stat(config); err == nil && info.Mode().IsRegular() {
		return config
	}
	return os.DevNull
}

func (in *configImport) problem(format string, args ...any) {
	in.problems = append(in.problems, fmt.Sprintf(format, args...))
}

// identity reads a private key file into the bundle and returns its reference.
func (in *configImport) identity(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	if _, ok := storedIdentityID(path); ok {
		return path, nil
	}
	key, err := readPrivateKeyFile(in.keyPath(path))
	if err != nil {
		return "", err
	}
	id := identityID(key)
	if !slices.ContainsFunc(in.bundle.Identities, func(item bundleIdentity) bool { return item.ID == id }) {
		in.bundle.Identities = append(in.bundle.Identities, bundleIdentity{ID: id, Source: path, PrivateKey: string(key)})
	}
	return storedIdentityPrefix + id, nil
}

func (in *configImport) knownHosts(ctx context.Context, target string, port int, file string) string {
	files := []string{filepath.Join(in.sshDir, "known_hosts")}
	if file != "" {
		files = []string{in.keyPath(file)}
	}
	lines, err := lookupKnownHosts(ctx, target, port, files, in.sshConfig())
	if err != nil {
		in.notes = append(in.notes, fmt.Sprintf("could not look up the host key of %s: %v", target, err))
	}
	return lines
}

func readJSONFile(path string, limit int64, value any) error {
	data, err := privateFileLimit(path, limit)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, value); err != nil {
		return fmt.Errorf("%s: invalid JSON", path)
	}
	return nil
}

func (in *configImport) read(ctx context.Context) {
	in.readHosts(ctx)
	in.readRelayHost(ctx)
	if data, err := privateFileLimit(filepath.Join(in.configDir, "cloud-init.yml"), 64<<10); err == nil {
		if _, err := parseCloudInit(data); err != nil {
			in.problem("VM defaults: %v", err)
		} else {
			text := string(data)
			in.bundle.VMDefaults = &text
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		in.problem("VM defaults: %v", err)
	}
	in.readPublicKeys()
	in.readGuestKeys()
	in.readDNS()
	in.readRelays(ctx)
}

func (in *configImport) readHosts(ctx context.Context) {
	var hosts []remoteHost
	if err := readJSONFile(in.hostsFile, 1<<20, &hosts); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			data, readErr := os.ReadFile(in.hostsFile)
			if readErr != nil || json.Unmarshal(data, &hosts) != nil {
				in.problem("Hosts: %s could not be read", in.hostsFile)
				return
			}
		}
	}
	for _, host := range hosts {
		if err := host.validate(); err != nil {
			in.problem("host %s: %v", host.Name, err)
			continue
		}
		identity, err := in.identity(host.Identity)
		if err != nil {
			in.problem("host %s: SSH identity: %v", host.Name, err)
			continue
		}
		if identity == "" {
			in.notes = append(in.notes, fmt.Sprintf("host %s uses OpenSSH's default keys, which a machine without ~/.ssh does not have", host.Name))
		}
		guests := map[string]string{}
		failed := false
		for _, vm := range sortedKeys(host.GuestIdentities) {
			if guests[vm], err = in.identity(host.GuestIdentities[vm]); err != nil {
				in.problem("host %s: guest identity for %s: %v", host.Name, vm, err)
				failed = true
			}
		}
		if failed {
			continue
		}
		lines := in.knownHosts(ctx, host.Target, host.Port, host.KnownHostsFile)
		if lines == "" {
			in.notes = append(in.notes, fmt.Sprintf("host %s: no known host key was found for %s; save the host again once its key is trusted", host.Name, host.Target))
		}
		if len(guests) == 0 {
			guests = nil
		}
		in.bundle.Hosts = append(in.bundle.Hosts, bundleHost{Name: host.Name, Target: host.Target, Port: host.Port,
			Identity: identity, KnownHosts: lines, KnownHostsSource: host.KnownHostsFile, StateHomes: host.StateHomes,
			IncusProject: host.IncusProject, Sudo: host.Sudo, GuestIdentities: guests})
	}
}

func (in *configImport) addKnownHosts(ctx context.Context, target string, port int) {
	_, address, found := strings.Cut(target, "@")
	if !found {
		address = target
	}
	if port == 0 {
		port = 22
	}
	if address == "" || port < 1 || slices.ContainsFunc(in.bundle.KnownHosts, func(k bundleKnownHosts) bool {
		return k.Address == address && k.Port == port
	}) {
		return
	}
	if lines := in.knownHosts(ctx, target, port, ""); lines != "" {
		in.bundle.KnownHosts = append(in.bundle.KnownHosts, bundleKnownHosts{Address: address, Port: port, Lines: lines})
	}
}

func (in *configImport) readRelayHost(ctx context.Context) {
	var relay relayHost
	err := readJSONFile(filepath.Join(in.configDir, "relay-host.json"), 4096, &relay)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil || relay.validate() != nil {
		in.problem("relay host: %s is invalid", filepath.Join(in.configDir, "relay-host.json"))
		return
	}
	if relay.Identity, err = in.identity(relay.Identity); err != nil {
		in.problem("relay host: SSH identity: %v", err)
		return
	}
	in.addKnownHosts(ctx, relay.Target, relay.effectivePort())
	in.bundle.RelayHost = &relay
}

func (in *configImport) readPublicKeys() {
	dir := filepath.Join(in.configDir, "ssh-public-keys")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			in.problem("SSH keys: %v", err)
		}
		return
	}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".pub")
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		data, err := privateFileLimit(filepath.Join(dir, entry.Name()), 8192)
		var key []byte
		if err == nil {
			key, err = sshPublicKey(data)
		}
		if err != nil || !instanceName.MatchString(name) {
			in.problem("SSH key %s: not a valid saved public key", name)
			continue
		}
		in.bundle.SSHPublicKeys = append(in.bundle.SSHPublicKeys, bundlePublicKey{Name: name, PublicKey: string(key)})
	}
}

func (in *configImport) readGuestKeys() {
	root := filepath.Join(in.configDir, "guest-keys")
	entries, err := os.ReadDir(root)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			in.problem("guest keys: %v", err)
		}
		return
	}
	for _, entry := range entries {
		if raw, err := hex.DecodeString(entry.Name()); err != nil || len(raw) != 32 || !entry.IsDir() {
			continue
		}
		dir := filepath.Join(root, entry.Name())
		private, err := readPrivateKeyFile(filepath.Join(dir, "id_ed25519"))
		var public []byte
		if err == nil {
			public, err = readSSHPublicKeyFile(filepath.Join(dir, "id_ed25519.pub"))
		}
		if err == nil && sshKeyDigest(public) != entry.Name() {
			err = errors.New("the public key does not match its directory")
		}
		if err != nil {
			in.problem("guest key %s: %v", entry.Name()[:12], err)
			continue
		}
		vm := ""
		if fields := strings.Fields(string(public)); len(fields) > 2 {
			vm = strings.TrimPrefix(fields[2], "vm-studio-")
		}
		key, _ := sshPublicKey(public)
		in.bundle.GuestKeys = append(in.bundle.GuestKeys, bundleGuestKey{ID: entry.Name(), VM: vm, PublicKey: string(key), PrivateKey: string(private)})
	}
}

func (in *configImport) readDNS() {
	dir := filepath.Join(in.configDir, "dns", "profiles")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		in.problem("DNS profiles: %v", err)
	}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || entry.IsDir() || !instanceName.MatchString(name) {
			continue
		}
		var profile dnsProfile
		if err := readJSONFile(filepath.Join(dir, entry.Name()), 4096, &profile); err != nil || profile.Name != name {
			in.problem("DNS profile %s: the file could not be read", name)
			continue
		}
		if err := profile.validate(); err != nil {
			in.problem("DNS profile %s: %v", name, err)
			continue
		}
		in.bundle.DNSProfiles = append(in.bundle.DNSProfiles, profile)
	}
	path := filepath.Join(in.configDir, "dns", "domains.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var domains []assignedDomain
	if err != nil || json.Unmarshal(data, &domains) != nil {
		in.problem("domains: %s could not be read", path)
		return
	}
	for _, binding := range domains {
		if domain, err := normalizeDomain(binding.Domain); err != nil || domain != binding.Domain || binding.VM == "" {
			in.problem("domain %s: invalid record", binding.Domain)
			continue
		}
		in.bundle.Domains = append(in.bundle.Domains, binding)
	}
}

func (in *configImport) readRelays(ctx context.Context) {
	root := filepath.Join(in.stateHome, ".relays")
	entries, err := os.ReadDir(root)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			in.problem("relays: %v", err)
		}
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || !instanceName.MatchString(entry.Name()) {
			continue
		}
		var state relayState
		err := readJSONFile(filepath.Join(root, entry.Name(), "state.json"), 64<<10, &state)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil && state.Deployment.Name != entry.Name() {
			err = errors.New("the state names a different relay")
		}
		if err == nil {
			err = state.validate()
		}
		if err == nil {
			state.Deployment.Host.Identity, err = in.identity(state.Deployment.Host.Identity)
		}
		if err != nil {
			in.problem("relay %s: %v", entry.Name(), err)
			continue
		}
		in.addKnownHosts(ctx, state.Deployment.Host.Target, state.Deployment.Host.effectivePort())
		in.bundle.Relays = append(in.bundle.Relays, state)
	}
}

// importData merges an uploaded export into the database.
func (c *vmConsole) importData(w http.ResponseWriter, r *http.Request) {
	db, err := store()
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	summary, err := importBundle(r.Context(), db, http.MaxBytesReader(w, r.Body, bundleLimit+1))
	if err != nil {
		webError(w, http.StatusBadRequest, err)
		return
	}
	who := signedInEmail(r)
	if who == "" {
		who = "local console"
	}
	log.Printf("import: %s imported %d hosts, %d SSH keys, %d guest keys", who, len(summary.Hosts), summary.Identities, summary.GuestKeys)
	webJSON(w, http.StatusOK, summary)
}
