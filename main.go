package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var version = "dev"

const usage = `vm-studio manages Ubuntu VMs, containers, and macOS build VMs across local and SSH hosts.

  check [--backend tart] [--mode vm|container] [--host HOST]
  up [--host HOST] --name NAME [--backend tart --image IMAGE] [options]
  ssh-key list | save --name NAME --public-key FILE
  cloud-init show | save --file FILE | reset
  relay-host show | set TARGET [options] | check | clear
  attach-relay HOST/VM [--domain DOMAIN] [options]
  deploy-relay --name NAME [--domain DOMAIN] [options]
  delete-relay NAME --yes
  relay-config --name NAME [--domain DOMAIN] [options]
  dns-profile list | save --name NAME --provider PROVIDER --zone ZONE --credentials-file FILE
  domain list | assign HOST/VM DOMAIN --dns-profile NAME [options]
  host list | save --from-file FILE [--edit]
  network HOST/VM [--rathole] [--domain DOMAIN --dns-profile NAME] [options]
  list [--json]
  describe NAME [--json]
  start NAME [--vm-key-file FILE]
  stop NAME
  exec HOST/NAME -- COMMAND [ARG...]
  ssh NAME [-i FILE] [--via-rathole] [-- COMMAND ...]
  unlock NAME --luks-key-file FILE
  down NAME --yes
  storage create --size GiB [--host HOST] | show [--host HOST] | remove --yes [--host HOST]
  base list [--host HOST] | remove ALIAS|--all [--host HOST]
  serve [--listen ADDR | --port PORT] [--locked-without-sign-in]
  import-config [--config-dir DIR] [--state-home DIR] [--ssh-dir DIR]
  export --output FILE
  import --file FILE
  version

Hosts, keys and settings are kept in one SQLite database (VM_STUDIO_DB, or
vm-studio.db in VM_STUDIO_HOME). Register remote VM hosts with 'host save'.
Use HOST/NAME to select a VM on a specific host. Run '<command> --help' for flags.
`

var (
	instanceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,29}$`)
	userName     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}$`)
)

type lab struct {
	Name         string `json:"name"`
	ID           string `json:"id"`
	Backend      string `json:"backend"`
	IncusProject string `json:"incus_project,omitempty"`
	Mode         string `json:"mode"`
	Image        string `json:"image"`
	User         string `json:"user"`
	CPU          int    `json:"cpu"`
	Memory       int    `json:"memory_gib"`
	Disk         int    `json:"disk_gib"`
	VMKey        bool   `json:"encrypted_vm_storage"`
	DataDisk     int    `json:"encrypted_data_gib,omitempty"`
	Relay        string `json:"rathole_server,omitempty"`
	SSHPort      int    `json:"rathole_ssh_port,omitempty"`
	HTTPPort     int    `json:"guest_http_port,omitempty"`
	TLSPort      int    `json:"guest_https_port,omitempty"`
	SSHKeyID     string `json:"ssh_key_id,omitempty"`
	Domain       string `json:"domain,omitempty"`
	Created      string `json:"created_at"`
	Ready        bool   `json:"provisioned"`
	StoragePool  string `json:"storage_pool,omitempty"`
	BaseImage    string `json:"base_image,omitempty"`
}

type upOptions struct {
	publicKey, vmKey, luksKey, token, relayKey, rathole, bootstrap, cloudInit string
	timeout                                                                   time.Duration
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	finish := trackCLI(os.Args[1:])
	err := run(ctx, os.Args[1:])
	finish(err)
	cleanupRuntime()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "vm-studio:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(usage)
		return nil
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Printf("vm-studio %s\n", version)
		return nil
	case "check":
		flags := flag.NewFlagSet("check", flag.ContinueOnError)
		mode := flags.String("mode", "vm", "vm or container")
		requested := flags.String("backend", "", "select tart for a macOS build VM")
		host := flags.String("host", "", "registered VM host")
		if err := parse(flags, args[1:]); err != nil {
			return err
		}
		if *host != "" && *host != "local" {
			return runHostFlags(ctx, *host, "", "check", flags, nil)
		}
		backend, err := selectRequestedBackend(*requested, *mode)
		if err != nil {
			return err
		}
		probe, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return check(probe, backend, *mode)
	case "up":
		return up(ctx, args[1:])
	case "ssh-key":
		return sshKeyCommand(args[1:])
	case "cloud-init":
		return cloudInitCommand(args[1:])
	case "attach-relay":
		return attachRelay(ctx, args[1:])
	case "delete-relay":
		return omitRelay(ctx, args[1:])
	case "__change-relay-client":
		return stagedClientChange(ctx)
	case "deploy-relay":
		return deployRelay(ctx, args[1:])
	case "relay-config":
		return relayConfig(args[1:])
	case "dns-profile":
		return dnsProfileCommand(args[1:])
	case "host":
		return hostCommand(args[1:])
	case "relay-host":
		return relayHostCommand(ctx, args[1:])
	case "network":
		return networkCommand(ctx, args[1:])
	case "domain":
		return domainCommand(ctx, args[1:])
	case "list":
		return list(ctx, args[1:])
	case "describe":
		return describe(ctx, args[1:])
	case "ssh":
		return sshVM(ctx, args[1:])
	case "start", "stop", "unlock", "down":
		return lifecycle(ctx, args[0], args[1:])
	case "exec":
		return execVM(ctx, args[1:])
	case "storage":
		return storageCommand(ctx, args[1:])
	case "base":
		return baseCommand(ctx, args[1:])
	case "serve":
		return serve(ctx, args[1:])
	case "import-config":
		return importConfigCommand(ctx, args[1:])
	case "export":
		return exportCommand(ctx, args[1:])
	case "import":
		return importCommand(ctx, args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func parse(flags *flag.FlagSet, args []string) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	return nil
}

func stateHome() (string, error) {
	home := os.Getenv("VM_STUDIO_HOME")
	if home == "" {
		userHome, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		home = filepath.Join(userHome, ".vm-studio")
	}
	return filepath.Abs(home)
}

func localPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func saveLab(dir string, item lab) error {
	return saveState(dir, item)
}

func saveState(dir string, item any) error {
	data, err := json.MarshalIndent(item, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateState(filepath.Join(dir, "state.json"), append(data, '\n'))
}

func writePrivateState(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func loadLab(dir string) (lab, error) {
	var item lab
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return item, err
	}
	if err := json.Unmarshal(data, &item); err != nil {
		return item, err
	}
	if item.Name != filepath.Base(dir) || item.ID == "" {
		return item, fmt.Errorf("invalid lab state in %s", dir)
	}
	return item, nil
}

func lockState(home string) (func(), error) {
	if err := os.MkdirAll(home, 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(home, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another operation is changing VMs in this state directory")
		}
		return nil, err
	}
	return func() { file.Close() }, nil
}

func up(ctx context.Context, args []string) error {
	var item lab
	var options upOptions
	flags := flag.NewFlagSet("up", flag.ContinueOnError)
	host := flags.String("host", "", "registered VM host")
	backend := flags.String("backend", "", "select tart for a macOS build VM")
	flags.StringVar(&item.Name, "name", "", "VM instance name")
	flags.StringVar(&item.Mode, "mode", "vm", "vm or container (Ubuntu hosts only)")
	flags.StringVar(&item.Image, "image", "", "Ubuntu image, Lima template or Tart image")
	flags.StringVar(&item.User, "lab-user", "labuser", "guest sudo user")
	flags.IntVar(&item.CPU, "cpu", 2, "guest vCPUs")
	flags.IntVar(&item.Memory, "memory", 8, "guest RAM in GiB")
	flags.IntVar(&item.Disk, "disk", 50, "guest root disk in GiB")
	flags.BoolVar(&item.VMKey, "encrypt-vm", false, "store the full macOS-hosted VM in an encrypted disk image")
	flags.StringVar(&options.vmKey, "vm-key-file", "", "private passphrase file for macOS VM storage")
	keyName := flags.String("ssh-key", "", "saved SSH public key name")
	flags.StringVar(&options.publicKey, "ssh-pub-key", "", "own OpenSSH public key file (generated by default)")
	flags.StringVar(&options.cloudInit, "cloud-init-file", "", "override the saved guest cloud-config with a local file")
	flags.StringVar(&options.luksKey, "luks-key-file", "", "private key file for a guest LUKS data volume")
	flags.IntVar(&item.DataDisk, "luks-size", 20, "guest LUKS data volume in GiB when enabled")
	flags.StringVar(&item.Relay, "rathole-server", "", "Rathole control endpoint (host:port)")
	flags.StringVar(&options.token, "rathole-token-file", "", "private Rathole service token file")
	flags.StringVar(&options.relayKey, "rathole-public-key-file", "", "Rathole Noise server public key file")
	flags.StringVar(&options.rathole, "rathole-bin", "", "trusted Rathole executable for the guest's Linux architecture")
	flags.IntVar(&item.SSHPort, "ssh-port", 2222, "public relay SSH port")
	flags.IntVar(&item.HTTPPort, "http-port", 0, "HTTP port inside the guest (defaults to 80 with --domain)")
	flags.IntVar(&item.TLSPort, "https-port", 0, "HTTPS port inside the guest (defaults to 443 with --domain)")
	flags.StringVar(&item.Domain, "domain", "", "optional base domain for HTTP/HTTPS ingress over the relay")
	flags.StringVar(&options.bootstrap, "bootstrap-file", "", "local shell script to run as root inside the guest")
	flags.DurationVar(&options.timeout, "timeout", 20*time.Minute, "maximum provisioning duration")
	if err := parse(flags, args); err != nil {
		return err
	}
	if !instanceName.MatchString(item.Name) {
		return errors.New("provide a valid --name")
	}
	if *backend == "tart" {
		return upTart(ctx, *host, flags, item, options.timeout)
	}
	if *backend != "" {
		return fmt.Errorf("unknown backend %q; omit --backend for Ubuntu or use --backend tart", *backend)
	}
	if *keyName != "" {
		if options.publicKey != "" {
			return errors.New("choose --ssh-key or --ssh-pub-key")
		}
		path, err := savedSSHKeyPath(*keyName)
		if err != nil {
			return err
		}
		if err := flags.Set("ssh-pub-key", path); err != nil {
			return err
		}
	}
	var remoteHome string
	if os.Getenv("VM_STUDIO_REMOTE_WORKER") != "1" {
		if options.cloudInit == "" {
			_, custom, err := configuredCloudInit()
			if err != nil {
				return err
			}
			if custom {
				path, err := cloudInitPath()
				if err != nil {
					return err
				}
				if err := flags.Set("cloud-init-file", path); err != nil {
					return err
				}
			}
		}
		target := *host
		if target == "" {
			target = "local"
		}
		if target != "local" || options.publicKey == "" {
			unlock, err := lockVMNetwork(inventoryRow{lab: item, Host: target})
			if err != nil {
				return err
			}
			defer unlock()
			row, err := resolveVM(ctx, target+"/"+item.Name)
			if err != nil && !errors.Is(err, errVMNotFound) {
				return err
			}
			if row.remote != nil {
				remoteHome = filepath.Dir(row.stateDir)
			}
			if options.publicKey == "" {
				var path string
				if row.ID == "" {
					path, err = generateGuestSSHKey(ctx, item.Name)
					if err != nil {
						return err
					}
				} else {
					path = managedGuestPublicKey(row.SSHKeyID)
					if path == "" {
						return errors.New("this VM already exists; retry with the original --ssh-key or --ssh-pub-key")
					}
				}
				if err := flags.Set("ssh-pub-key", path); err != nil {
					return err
				}
			}
		}
	}
	if *host != "" && *host != "local" {
		return runHostFlags(ctx, *host, remoteHome, "up", flags, map[string]bool{
			"ssh-pub-key": false, "vm-key-file": true, "luks-key-file": true,
			"rathole-token-file": true, "rathole-public-key-file": false,
			"rathole-bin": false, "bootstrap-file": false, "cloud-init-file": true,
		})
	}
	if item.Domain != "" {
		var err error
		item.Domain, err = normalizeDomain(item.Domain)
		if err != nil {
			return err
		}
		httpSet, tlsSet := false, false
		flags.Visit(func(f *flag.Flag) {
			httpSet = httpSet || f.Name == "http-port"
			tlsSet = tlsSet || f.Name == "https-port"
		})
		if !httpSet {
			item.HTTPPort = 80
		}
		if !tlsSet {
			item.TLSPort = 443
		}
	}
	var err error
	item.Backend, err = selectBackend(item.Mode)
	if err != nil {
		return err
	}
	if item.Backend == "incus" {
		item.IncusProject = os.Getenv("INCUS_PROJECT")
	}
	if options.vmKey != "" {
		item.VMKey = true
	}
	if options.luksKey == "" {
		item.DataDisk = 0
	}
	if item.Relay == "" {
		if item.Domain != "" {
			return errors.New("--domain requires --rathole-server (or attach networking afterwards with 'vm-studio network')")
		}
		item.SSHPort, item.HTTPPort, item.TLSPort = 0, 0, 0
	}
	if item.Image == "" {
		item.Image = "images:ubuntu/24.04/cloud"
		if item.Backend == "lima" {
			item.Image = "template:ubuntu-24.04"
		}
	}
	if err := validateUp(item, options); err != nil {
		return err
	}
	inputs, err := readInputs(item, options)
	if err != nil {
		return err
	}
	return upLab(ctx, item, inputs, options.timeout)
}

func upLab(ctx context.Context, item lab, inputs provisionInputs, timeout time.Duration) error {
	home, err := stateHome()
	if err != nil {
		return err
	}
	release, err := lockState(home)
	if err != nil {
		return err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dir := filepath.Join(home, item.Name)
	existing, err := loadLab(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := createLab(ctx, home, &item, inputs); err != nil {
			return err
		}
		return printJSON(item)
	}
	if err != nil {
		return err
	}
	if !matchesLabRequest(existing, item, inputs.publicKey) {
		return fmt.Errorf("VM %q already exists with different creation settings", item.Name)
	}
	m, err := reconcileLab(ctx, dir, existing, inputs)
	if err != nil {
		return fmt.Errorf("resume provisioning %s: %w", item.Name, err)
	}
	return printJSON(m.lab)
}

func reconcileLab(ctx context.Context, dir string, existing lab, inputs provisionInputs) (machine, error) {
	m := machine{dir: dir, lab: existing}
	status, err := m.status(ctx)
	if err != nil {
		return m, err
	}
	if status == "locked" && !existing.Ready {
		if _, err := os.Stat(m.imagePath()); errors.Is(err, os.ErrNotExist) {
			status = "missing"
		} else if err != nil {
			return m, err
		} else if err := m.attach(ctx, inputs.vmKey); err != nil {
			return m, err
		} else if status, err = m.status(ctx); err != nil {
			return m, err
		}
	}
	if !existing.Ready && (status == "missing" || (existing.Backend == tartBackend && status == "stopped")) {
		if err := m.launch(ctx, inputs); err != nil {
			return m, err
		}
	} else if err := m.start(ctx, inputs.vmKey); err != nil {
		return m, err
	}
	if !existing.Ready {
		if err := m.provision(ctx, inputs); err != nil {
			return m, err
		}
		m.lab.Ready = true
		return m, saveLab(dir, m.lab)
	}
	return m, nil
}

func matchesLabRequest(existing, requested lab, publicKey []byte) bool {
	if existing.SSHKeyID != sshKeyDigest(publicKey) {
		return false
	}
	if existing.Ready && requested.Relay == "" {
		// Network settings can be managed separately once a VM is provisioned.
		existing.Relay, existing.Domain = "", ""
		existing.SSHPort, existing.HTTPPort, existing.TLSPort = 0, 0, 0
	}
	existing.ID, existing.Created, existing.SSHKeyID = "", "", ""
	existing.StoragePool, existing.BaseImage = "", ""
	existing.Ready = false
	return existing == requested
}

func createLab(ctx context.Context, home string, item *lab, inputs provisionInputs) error {
	dir := filepath.Join(home, item.Name)
	if item.Backend == "lima" && len(filepath.Join(dir, "vm", "lab", "ha.sock")) > 100 {
		return errors.New("Lima socket path is too long. Choose a shorter VM_STUDIO_HOME or VM name")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return fmt.Errorf("reserve VM %q: %w", item.Name, err)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		os.Remove(dir)
		return err
	}
	item.ID = hex.EncodeToString(id[:])
	item.Created = time.Now().UTC().Format(time.RFC3339)
	item.SSHKeyID = sshKeyDigest(inputs.publicKey)
	if err := saveLab(dir, *item); err != nil {
		os.Remove(dir)
		return err
	}
	host := machine{dir: dir, lab: *item}
	err := host.launch(ctx, inputs)
	item.StoragePool, item.BaseImage = host.lab.StoragePool, host.lab.BaseImage
	if err != nil {
		return fmt.Errorf("create %s: %w (inspect or remove with down %s --yes)", item.Name, err, item.Name)
	}
	if err := host.provision(ctx, inputs); err != nil {
		return fmt.Errorf("provision %s: %w (inspect with exec or remove with down %s --yes)", item.Name, err, item.Name)
	}
	item.Ready = true
	return saveLab(dir, *item)
}

// minIncusVMDisk is Incus's default size for a VM root volume, which is the
// size of the shared base image's disk; a smaller VM cannot start from it.
const minIncusVMDisk = 10

func validateUp(item lab, o upOptions) error {
	if !instanceName.MatchString(item.Name) || !userName.MatchString(item.User) || item.User == "root" {
		return errors.New("provide a valid --name and a non-root --lab-user")
	}
	if item.Backend == "incus" && item.Mode == "vm" && item.Disk < minIncusVMDisk {
		return fmt.Errorf("an Incus VM needs at least --disk %d GiB", minIncusVMDisk)
	}
	if item.CPU < 1 || item.Memory < 1 || item.Disk < 8 || item.Disk > 65536 || o.timeout <= 0 {
		return errors.New("invalid CPU, memory, disk, or timeout")
	}
	if strings.HasPrefix(item.Image, "-") {
		return errors.New("invalid image reference")
	}
	if item.VMKey && (item.Backend != "lima" || o.vmKey == "") {
		return errors.New("encrypted VM storage requires macOS and --vm-key-file")
	}
	if o.luksKey != "" && (item.Mode != "vm" || item.DataDisk < 1 || item.DataDisk >= item.Disk) {
		return errors.New("LUKS data requires a VM and a positive size smaller than the VM disk")
	}
	if item.Relay == "" {
		if o.token != "" || o.relayKey != "" || o.rathole != "" {
			return errors.New("Rathole inputs require --rathole-server")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(item.Relay)
	if err != nil || host == "" || strings.ContainsAny(host, " \r\n\t/") || strings.HasPrefix(host, "-") ||
		!validPort(port) || !validPort(strconv.Itoa(item.SSHPort)) ||
		(item.HTTPPort != 0 && !validPort(strconv.Itoa(item.HTTPPort))) ||
		(item.TLSPort != 0 && !validPort(strconv.Itoa(item.TLSPort))) {
		return errors.New("invalid Rathole endpoint or port")
	}
	if o.token == "" || o.relayKey == "" || o.rathole == "" {
		return errors.New("provide --rathole-token-file, --rathole-public-key-file and --rathole-bin")
	}
	if item.HTTPPort != 0 && item.TLSPort != 0 && item.HTTPPort == item.TLSPort {
		return errors.New("guest HTTP and HTTPS ports must be distinct")
	}
	return nil
}

func validPort(value string) bool {
	port, err := strconv.Atoi(value)
	return err == nil && port > 0 && port <= 65535
}

func printJSON(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func list(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("list", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "output JSON")
	if err := parse(flags, args); err != nil {
		return err
	}
	rows, err := inventory(ctx, "")
	if rows == nil && err != nil {
		return err
	}
	var outputErr error
	if *asJSON {
		outputErr = printJSON(rows)
	} else {
		outputErr = writeInventory(os.Stdout, rows)
	}
	return errors.Join(err, outputErr)
}

func localInventory(ctx context.Context, name string) ([]inventoryRow, error) {
	home, err := stateHome()
	if err != nil {
		return nil, err
	}
	dirs, err := os.ReadDir(home)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	rows := make([]inventoryRow, 0)
	for _, entry := range dirs {
		if !entry.IsDir() || !instanceName.MatchString(entry.Name()) || (name != "" && entry.Name() != name) {
			continue
		}
		dir := filepath.Join(home, entry.Name())
		item, err := loadLab(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		host := machine{dir: dir, lab: item}
		status, statusErr := host.status(probe)
		var ip string
		if status == "running" {
			ip, _ = host.guestIP(probe)
		}
		cancel()
		if statusErr != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", item.Name, statusErr)
			status = "unknown"
		}
		rows = append(rows, inventoryRow{lab: item, Host: "local", Status: status, IP: ip, stateDir: dir})
	}
	return rows, nil
}

type labOptions struct {
	keyFile, identity, relayHost, user, expectID string
	viaRelay, confirmed                          bool
	port                                         int
}

func labFlags(action string) (*flag.FlagSet, *labOptions) {
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "Usage: vm-studio %s NAME [options]\n", action)
		flags.PrintDefaults()
	}
	opts := &labOptions{}
	if action == "start" || action == "stop" || action == "down" || action == "unlock" || action == "exec" {
		flags.StringVar(&opts.expectID, "expect-id", "", "only act on this VM identity")
	}
	switch action {
	case "start":
		flags.StringVar(&opts.keyFile, "vm-key-file", "", "private passphrase file for macOS VM storage")
	case "unlock":
		flags.StringVar(&opts.keyFile, "luks-key-file", "", "private guest LUKS key file")
	case "ssh":
		flags.StringVar(&opts.identity, "i", "", "SSH private key")
		flags.StringVar(&opts.identity, "identity", "", "SSH private key")
		flags.StringVar(&opts.user, "user", "", "override guest SSH user")
		flags.BoolVar(&opts.viaRelay, "via-rathole", false, "SSH via the public Rathole relay")
		flags.StringVar(&opts.relayHost, "rathole-host", "", "override public Rathole SSH host")
		flags.IntVar(&opts.port, "port", 0, "override SSH port")
	case "down":
		flags.BoolVar(&opts.confirmed, "yes", false, "confirm permanent deletion of this VM")
	}
	return flags, opts
}

func handleLab(ctx context.Context, action string, args []string) error {
	flags, opts := labFlags(action)
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		flags.Usage()
		if len(args) == 0 {
			return errors.New("missing VM name")
		}
		return nil
	}
	name := args[0]
	if !instanceName.MatchString(name) {
		return errors.New("invalid VM name")
	}
	args = args[1:]
	var remote []string
	if action == "exec" || action == "ssh" {
		for i, arg := range args {
			if arg == "--" {
				remote, args = args[i+1:], args[:i]
				break
			}
		}
	}
	if err := parse(flags, args); err != nil {
		return err
	}
	home, err := stateHome()
	if err != nil {
		return err
	}
	if action == "start" || action == "stop" || action == "down" || action == "unlock" {
		release, err := lockState(home)
		if err != nil {
			return err
		}
		defer release()
	}
	dir := filepath.Join(home, name)
	item, err := loadLab(dir)
	if err != nil {
		if action == "down" && opts.confirmed && errors.Is(err, os.ErrNotExist) {
			if _, statErr := os.Lstat(dir); errors.Is(statErr, os.ErrNotExist) {
				return nil
			}
		}
		return fmt.Errorf("load VM %q: %w", name, err)
	}
	if opts.expectID != "" && item.ID != opts.expectID {
		return errors.New("VM identity changed. Refresh the inventory before retrying")
	}
	host := machine{dir: dir, lab: item}
	switch action {
	case "start":
		if item.Backend == tartBackend && !item.Ready {
			return errors.New("Tart VM setup is incomplete; rerun up with the original options")
		}
		var key []byte
		if opts.keyFile != "" {
			if !item.VMKey {
				return errors.New("this VM has no encrypted VM storage")
			}
			key, err = privateFile(opts.keyFile, true)
			if err != nil {
				return err
			}
		}
		return host.start(ctx, key)
	case "stop":
		return host.stop(ctx)
	case "exec":
		if len(remote) == 0 {
			return errors.New("provide a guest command after --")
		}
		if err := host.requireRunning(ctx); err != nil {
			return err
		}
		return stream(host.guest(ctx, remote...), os.Stdin)
	case "ssh":
		if opts.identity == "" {
			opts.identity = guestIdentity(item.SSHKeyID)
		}
		return host.ssh(ctx, opts.identity, opts.user, opts.relayHost, opts.port, opts.viaRelay, remote)
	case "unlock":
		if item.DataDisk == 0 {
			return errors.New("this VM has no configured LUKS data volume")
		}
		key, err := privateFile(opts.keyFile, false)
		if err != nil {
			return err
		}
		return host.unlock(ctx, key)
	case "down":
		if !opts.confirmed {
			return errors.New("down permanently deletes the VM and its storage. Pass --yes to confirm")
		}
		if err := host.remove(ctx); err != nil {
			return err
		}
		return os.RemoveAll(dir)
	}
	return nil
}

func privateFile(path string, singleLine bool) ([]byte, error) {
	data, err := privateFileLimit(path, 4096)
	if err != nil {
		return nil, err
	}
	if singleLine {
		data = bytes.TrimRight(data, "\r\n")
	}
	if len(data) == 0 || (singleLine && bytes.ContainsAny(data, "\x00\r\n")) {
		return nil, fmt.Errorf("invalid key file %s", path)
	}
	return data, nil
}

func privateFileLimit(path string, limit int64) ([]byte, error) {
	if path == "" {
		return nil, errors.New("a private key file is required")
	}
	file, err := os.Open(localPath(path))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > limit {
		return nil, fmt.Errorf("%s must be a private regular file (0600 or stricter, up to %d bytes)", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, err
}

func stream(cmd *exec.Cmd, input io.Reader) error {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(cmd.Path), err)
	}
	return nil
}

func capture(cmd *exec.Cmd) ([]byte, error) {
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w %s", filepath.Base(cmd.Path), err, strings.TrimSpace(stderr.String()))
	}
	return data, nil
}
