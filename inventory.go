package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

type inventoryRow struct {
	lab
	Host         string `json:"host"`
	Status       string `json:"status"`
	IP           string `json:"ip,omitempty"`
	SSHHost      string `json:"ssh_host,omitempty"`
	GuestSSHPort int    `json:"guest_ssh_port,omitempty"`
	ManagedKey   bool   `json:"managed_ssh_key,omitempty"`
	remote       *remoteHost
	stateDir     string
}

type remoteHost struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	// Identity is a stored identity reference (see identities.go); lists show its source file.
	Identity string `json:"identity,omitempty"`
	Port     int    `json:"port,omitempty"`
	// KnownHostsFile is the file the stored known host entries were read from.
	KnownHostsFile  string            `json:"known_hosts_file,omitempty"`
	StateHomes      []string          `json:"state_homes"`
	IncusProject    string            `json:"incus_project,omitempty"`
	Sudo            bool              `json:"sudo,omitempty"`
	GuestIdentities map[string]string `json:"guest_identities,omitempty"`

	knownHosts     string // known_hosts lines for this host
	identityPath   string // materialised Identity
	knownHostsPath string // materialised knownHosts
}

// remoteHosts returns the registered compute hosts with their SSH files
// materialised. A remote worker has no registered hosts.
func remoteHosts() ([]remoteHost, error) {
	if os.Getenv("VM_STUDIO_REMOTE_WORKER") == "1" {
		return nil, nil
	}
	ctx := context.Background()
	db, err := store()
	if err != nil {
		return nil, err
	}
	hosts, err := loadHosts(ctx, db)
	if err != nil {
		return nil, err
	}
	for i := range hosts {
		host := &hosts[i]
		if host.identityPath, err = identityFile(ctx, host.Identity); err != nil {
			return nil, fmt.Errorf("host %s: %w", host.Name, err)
		}
		if host.knownHosts != "" {
			if host.knownHostsPath, err = materialise("known_hosts", []byte(host.knownHosts)); err != nil {
				return nil, err
			}
		}
	}
	return hosts, nil
}

type rowsQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// loadHosts reads host records in the order they were added, without materialising files.
func loadHosts(ctx context.Context, db rowsQuerier) ([]remoteHost, error) {
	rows, err := db.QueryContext(ctx, `SELECT name, target, port, identity, known_hosts, known_hosts_source,
		state_homes, incus_project, sudo FROM hosts ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	var hosts []remoteHost
	for rows.Next() {
		var host remoteHost
		var homes string
		if err := rows.Scan(&host.Name, &host.Target, &host.Port, &host.Identity, &host.knownHosts,
			&host.KnownHostsFile, &homes, &host.IncusProject, &host.Sudo); err != nil {
			rows.Close()
			return nil, err
		}
		if err := json.Unmarshal([]byte(homes), &host.StateHomes); err != nil {
			rows.Close()
			return nil, fmt.Errorf("host %s: invalid state directories", host.Name)
		}
		hosts = append(hosts, host)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	guests, err := db.QueryContext(ctx, `SELECT host, vm, identity FROM host_guest_identities ORDER BY host, vm`)
	if err != nil {
		return nil, err
	}
	defer guests.Close()
	for guests.Next() {
		var host, vm, identity string
		if err := guests.Scan(&host, &vm, &identity); err != nil {
			return nil, err
		}
		for i := range hosts {
			if hosts[i].Name == host {
				if hosts[i].GuestIdentities == nil {
					hosts[i].GuestIdentities = map[string]string{}
				}
				hosts[i].GuestIdentities[vm] = identity
			}
		}
	}
	return hosts, guests.Err()
}

// displayHost shows the source files of stored identities instead of references.
func displayHost(ctx context.Context, host remoteHost) remoteHost {
	host.Identity = identityLabel(ctx, host.Identity)
	if host.GuestIdentities != nil {
		labels := make(map[string]string, len(host.GuestIdentities))
		for vm, identity := range host.GuestIdentities {
			labels[vm] = identityLabel(ctx, identity)
		}
		host.GuestIdentities = labels
	}
	return host
}

func (h remoteHost) validate() error {
	if h.Name == "local" || !instanceName.MatchString(h.Name) {
		return fmt.Errorf("invalid host name %q. Use a lowercase name other than local", h.Name)
	}
	if h.Target == "" || strings.ContainsAny(h.Target, " \t\r\n/\x00") || strings.HasPrefix(h.Target, "-") {
		return errors.New("enter an SSH alias or a target such as user@host")
	}
	if h.Port < 0 || h.Port > 65535 {
		return errors.New("SSH port must be between 1 and 65535 when set")
	}
	if len(h.StateHomes) == 0 {
		return errors.New("provide at least one VM state directory")
	}
	for _, dir := range h.StateHomes {
		if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "\r\n\x00") {
			return fmt.Errorf("state directory %q must be an absolute path on the host", dir)
		}
	}
	for vm := range h.GuestIdentities {
		if !instanceName.MatchString(vm) {
			return fmt.Errorf("invalid VM name %q in guest identities", vm)
		}
	}
	return nil
}

func (h remoteHost) sshArgs() []string {
	identity := h.identityPath
	if identity == "" && !strings.HasPrefix(h.Identity, storedIdentityPrefix) {
		identity = h.Identity
	}
	args := sshOptions(identity)
	if h.Port > 0 {
		args = append(args, "-p", strconv.Itoa(h.Port))
	}
	own := defaultKnownHostsFiles()
	if h.KnownHostsFile != "" {
		own = []string{h.KnownHostsFile}
	}
	if h.knownHostsPath != "" || h.KnownHostsFile != "" {
		if files := knownHostsOption(h.knownHostsPath, own); files != "" {
			args = append(args, "-o", "UserKnownHostsFile="+files)
		}
	}
	return args
}

func sshOptions(identity string) []string {
	args := []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5"}
	if identity != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", localPath(identity))
	}
	return args
}

func shellArgs(args ...string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
	}
	return strings.Join(quoted, " ")
}

func (h *remoteHost) shell(ctx context.Context, script string, args ...string) ([]byte, error) {
	cmd := h.command(ctx, append([]string{"sh", "-s", "--"}, args...)...)
	cmd.Stdin = strings.NewReader(script)
	return capture(cmd)
}

const readRemoteState = `set -eu
for root do
    [ -d "$root" ] || continue
    for state in "$root"/*/state.json; do
        [ -f "$state" ] || continue
        printf '%s\0' "${state%/state.json}"
        cat "$state"
        printf '\0'
    done
done
`

// Probe the original native guest. Incus state is checked against the recorded owner ID.
const probeRemoteGuest = `set -eu
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
name=$1 dir=$2 backend=$3 project=$4 id=$5 encrypted=$6
if [ "$backend" = lima ]; then
    export LIMA_HOME="$dir/vm"
    if [ "$encrypted" = true ] && { [ ! -d "$LIMA_HOME" ] || [ "$(stat -f %d "$dir")" = "$(stat -f %d "$LIMA_HOME")" ]; }; then
        printf 'locked\n\n'
        exit
    fi
    if [ ! -f "$LIMA_HOME/lab/lima.yaml" ]; then
        printf 'missing\n\n'
        exit
    fi
    summary=$(limactl list --format '{{.Status}} {{.SSHLocalPort}}' lab </dev/null)
    printf '%s\n' "$summary"
    case $summary in
        Running*) guest_ip=$(limactl shell --workdir=/ -- lab ip -4 route get 1.1.1.1 </dev/null 2>/dev/null || true) ;;
        *) guest_ip= ;;
    esac
else
    actual=$(incus --project "$project" list "local:$name" --format csv -c ns | awk -F, -v name="$name" '$1==name {print $2}')
    if [ -z "$actual" ]; then
        printf 'missing\n\n'
        exit
    fi
    [ "$(incus --project "$project" config get "local:$name" user.vm-studio-id)" = "$id" ] || { echo 'Incus guest ownership does not match' >&2; exit 1; }
    printf '%s 22\n' "$actual"
    guest_ip=
    if [ "$actual" = RUNNING ]; then
        guest_ip=$(incus --project "$project" exec "local:$name" --force-noninteractive -- ip -4 route get 1.1.1.1 </dev/null 2>/dev/null || true)
    fi
fi
printf '%s\n' "$guest_ip"
`

func (h *remoteHost) inventory(ctx context.Context, name string) ([]inventoryRow, error) {
	query, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := h.shell(query, readRemoteState, h.StateHomes...)
	if err != nil {
		return nil, err
	}
	records := bytes.Split(out, []byte{0})
	if len(records)%2 != 1 || len(records[len(records)-1]) != 0 {
		return nil, errors.New("invalid remote inventory")
	}
	var rows []inventoryRow
	for i := 0; i+1 < len(records); i += 2 {
		dir := string(records[i])
		if !instanceName.MatchString(filepath.Base(dir)) || (name != "" && filepath.Base(dir) != name) {
			continue
		}
		var item lab
		if err := json.Unmarshal(records[i+1], &item); err != nil {
			return nil, fmt.Errorf("read VM %s: %w", dir, err)
		}
		if item.Name != filepath.Base(dir) || item.ID == "" || (item.Backend != "lima" && item.Backend != "incus" && item.Backend != tartBackend) {
			return nil, fmt.Errorf("invalid VM state in %s", dir)
		}
		rows = append(rows, inventoryRow{lab: item, Host: h.Name, Status: "unknown", remote: h, stateDir: dir})
	}
	var wg sync.WaitGroup
	for i := range rows {
		row := &rows[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			probe, stop := context.WithTimeout(ctx, 10*time.Second)
			defer stop()
			if err := row.probeRemote(probe); err != nil {
				fmt.Fprintf(os.Stderr, "%s/%s: %v\n", row.Host, row.Name, err)
			}
		}()
	}
	wg.Wait()
	return rows, nil
}

func (r *inventoryRow) probeRemote(ctx context.Context) error {
	if r.Backend == tartBackend {
		m := machine{dir: r.stateDir, lab: r.lab, remote: r.remote}
		status, err := m.status(ctx)
		if err != nil {
			return err
		}
		r.Status = status
		if status == "running" {
			r.IP, _ = m.guestIP(ctx)
		}
		return nil
	}
	project := r.IncusProject
	if project == "" {
		project = "default"
	}
	out, err := r.remote.shell(ctx, probeRemoteGuest, r.Name, r.stateDir, r.Backend, project, r.ID, strconv.FormatBool(r.VMKey))
	if err != nil {
		return err
	}
	summary, route, _ := strings.Cut(string(out), "\n")
	fields := strings.Fields(summary)
	if len(fields) == 0 {
		return errors.New("native backend returned no status")
	}
	r.Status = strings.ToLower(fields[0])
	if r.Status != "running" || len(fields) < 2 {
		return nil
	}
	values := strings.Fields(route)
	for i, field := range values {
		if field == "src" && i+1 < len(values) && net.ParseIP(values[i+1]).To4() != nil {
			r.IP = values[i+1]
			break
		}
	}
	r.SSHHost = r.IP
	if r.Backend == "lima" {
		r.SSHHost = "127.0.0.1"
	}
	r.GuestSSHPort, _ = strconv.Atoi(fields[1])
	return nil
}

func inventory(ctx context.Context, selector string) ([]inventoryRow, error) {
	hosts, err := remoteHosts()
	if err != nil {
		return nil, err
	}
	var hostFilter, name string
	if selector != "" {
		if host, vm, qualified := strings.Cut(selector, "/"); qualified {
			if !instanceName.MatchString(host) || !instanceName.MatchString(vm) {
				return nil, fmt.Errorf("invalid VM selector %q", selector)
			}
			hostFilter, name = host, vm
		} else {
			if !instanceName.MatchString(selector) {
				return nil, fmt.Errorf("invalid VM selector %q", selector)
			}
			name = selector
			for _, host := range hosts {
				if host.Name == selector {
					hostFilter, name = selector, ""
					break
				}
			}
		}
	}
	var wg sync.WaitGroup
	remoteRows := make([][]inventoryRow, len(hosts))
	remoteErrors := make([]error, len(hosts))
	matchedHost := hostFilter == "" || hostFilter == "local"
	for i := range hosts {
		host := &hosts[i]
		if hostFilter != "" && hostFilter != host.Name {
			continue
		}
		matchedHost = true
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			rows, err := host.inventory(ctx, name)
			remoteRows[index] = rows
			if err != nil {
				remoteErrors[index] = fmt.Errorf("%s: %w", host.Name, err)
			}
		}(i)
	}
	if !matchedHost {
		return nil, fmt.Errorf("no configured host %q", hostFilter)
	}
	rows := []inventoryRow{}
	var localErr error
	if hostFilter == "" || hostFilter == "local" {
		rows, localErr = localInventory(ctx, name)
	}
	wg.Wait()
	for _, remote := range remoteRows {
		rows = append(rows, remote...)
	}
	return rows, errors.Join(append(remoteErrors, localErr)...)
}

var errVMNotFound = errors.New("no VM found")

func resolveVM(ctx context.Context, selector string) (inventoryRow, error) {
	rows, err := inventory(ctx, selector)
	if err != nil {
		return inventoryRow{}, err
	}
	if len(rows) == 1 {
		return rows[0], nil
	}
	if len(rows) == 0 {
		return inventoryRow{}, fmt.Errorf("%w for %q", errVMNotFound, selector)
	}
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		names = append(names, row.Host+"/"+row.Name)
	}
	return inventoryRow{}, fmt.Errorf("%q matches multiple VMs: %s", selector, strings.Join(names, ", "))
}

func describe(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("describe", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "output JSON")
	flags.Usage = func() { fmt.Fprintln(flags.Output(), "Usage: vm-studio describe NAME [--json]") }
	if len(args) == 0 {
		return errors.New("provide a VM name")
	}
	if args[0] == "-h" || args[0] == "--help" {
		flags.Usage()
		return nil
	}
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	row, err := resolveVM(ctx, args[0])
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(row)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "VM\t%s\nHost\t%s\nStatus\t%s\nBackend\t%s\nMode\t%s\nvCPUs\t%d\nRAM\t%d GiB\nDisk\t%d GiB\nImage\t%s\nProvisioned\t%t\nEncrypted VM storage\t%t\n", row.Name, row.Host, row.Status, row.Backend, row.Mode, row.CPU, row.Memory, row.Disk, row.Image, row.Ready, row.VMKey)
	if row.DataDisk > 0 {
		fmt.Fprintf(w, "Encrypted data disk\t%d GiB\n", row.DataDisk)
	}
	if row.StoragePool != "" {
		fmt.Fprintf(w, "Storage pool\t%s\n", row.StoragePool)
	}
	if row.BaseImage != "" {
		fmt.Fprintf(w, "Base image\t%s\n", row.BaseImage)
	}
	if row.IP != "" {
		fmt.Fprintf(w, "Guest IP\t%s\n", row.IP)
	}
	if row.Domain != "" {
		fmt.Fprintf(w, "Public domain\thttps://%s\n", row.Domain)
	}
	fmt.Fprintf(w, "SSH\tvm-studio ssh %s/%s --user %s\nSSH user\t%s\n", row.Host, row.Name, row.User, row.User)
	if relay, _, err := net.SplitHostPort(row.Relay); err == nil && row.SSHPort > 0 {
		fmt.Fprintf(w, "Rathole SSH\tssh -p %d %s@%s\n", row.SSHPort, row.User, relay)
	}
	return w.Flush()
}

func sshVM(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return handleLab(ctx, "ssh", args)
	}
	row, err := resolveVM(ctx, args[0])
	if err != nil {
		return err
	}
	if row.Backend == tartBackend && row.remote != nil {
		return errors.New("use vm-studio exec to run commands in a Tart guest, or configure SSH inside the image")
	}
	if row.remote == nil {
		return handleLab(ctx, "ssh", append([]string{row.Name}, args[1:]...))
	}
	options, command := args[1:], []string(nil)
	if i := slices.Index(options, "--"); i >= 0 {
		options, command = options[:i], options[i+1:]
	}
	flags := flag.NewFlagSet("ssh", flag.ContinueOnError)
	var identity string
	flags.StringVar(&identity, "i", "", "guest SSH private key on this machine")
	flags.StringVar(&identity, "identity", "", "guest SSH private key on this machine")
	user := flags.String("user", row.User, "override guest SSH user")
	port := flags.Int("port", 0, "override SSH port")
	viaRelay := flags.Bool("via-rathole", false, "SSH via the public Rathole relay")
	relayHost := flags.String("rathole-host", "", "override public Rathole SSH host")
	if err := parse(flags, options); err != nil {
		return err
	}
	if identity == "" {
		identity = guestIdentityForVM(row)
	}
	if !userName.MatchString(*user) {
		return errors.New("invalid SSH user")
	}
	if *viaRelay {
		if row.Relay == "" {
			return errors.New("there is no Rathole relay configured")
		}
		if *relayHost == "" {
			*relayHost, _, _ = net.SplitHostPort(row.Relay)
		}
		row.SSHHost, row.GuestSSHPort = *relayHost, row.SSHPort
	} else if *relayHost != "" {
		return errors.New("--rathole-host requires --via-rathole")
	} else if row.Status != "running" {
		return fmt.Errorf("guest is %s", row.Status)
	}
	if *port != 0 {
		row.GuestSSHPort = *port
	}
	if row.SSHHost == "" || strings.HasPrefix(row.SSHHost, "-") || strings.ContainsAny(row.SSHHost, " \t\r\n/@%") || !validPort(strconv.Itoa(row.GuestSSHPort)) {
		return errors.New("no valid guest SSH endpoint")
	}
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	keys, err := row.remote.shell(probe, `cat "$1/known_hosts"`, row.stateDir)
	if err != nil {
		return fmt.Errorf("read guest SSH host key: %w", err)
	}
	keyFile, err := os.CreateTemp("", "vm-studio-known-hosts-")
	if err != nil {
		return err
	}
	defer os.Remove(keyFile.Name())
	_, writeErr := keyFile.Write(keys)
	if err := errors.Join(writeErr, keyFile.Close()); err != nil {
		return err
	}
	sshArgs := append(sshOptions(identity), "-o", "UserKnownHostsFile="+keyFile.Name(), "-o", "HostKeyAlias="+row.Name, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "UpdateHostKeys=no", "-p", strconv.Itoa(row.GuestSSHPort))
	if !*viaRelay {
		proxy := append([]string{"ssh"}, row.remote.sshArgs()...)
		proxy = append(proxy, "-W", "%h:%p", row.remote.Target)
		sshArgs = append(sshArgs, "-o", "ProxyCommand="+shellArgs(proxy...))
	}
	sshArgs = append(sshArgs, *user+"@"+row.SSHHost)
	if len(command) > 0 {
		sshArgs = append(sshArgs, shellArgs(command...))
	}
	return stream(exec.CommandContext(ctx, "ssh", sshArgs...), os.Stdin)
}

func writeInventory(out io.Writer, rows []inventoryRow) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tHOST\tMODE\tSTATUS\tGUEST IP\tvCPU\tRAM GiB\tDISK GiB\tPROVISIONED")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%t\n", r.Name, r.Host, r.Mode, r.Status, r.IP, r.CPU, r.Memory, r.Disk, r.Ready)
	}
	return w.Flush()
}
