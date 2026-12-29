package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type managedRelay struct {
	relayDeployment
	ID string `json:"id"`
}

// savedRelay reads a relay's state; a missing relay is os.ErrNotExist.
func savedRelay(name string) (relayState, error) {
	db, err := store()
	if err != nil {
		return relayState{}, err
	}
	return savedRelayFrom(context.Background(), db, name)
}

func savedRelayFrom(ctx context.Context, q querier, name string) (relayState, error) {
	var state relayState
	var data string
	err := q.QueryRowContext(ctx, `SELECT state FROM relays WHERE name = ?`, name).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return state, fmt.Errorf("relay %s: %w", name, os.ErrNotExist)
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal([]byte(data), &state); err != nil || state.Deployment.Name != name {
		return relayState{}, errors.New("invalid saved relay state")
	}
	return state, state.validate()
}

func managedRelays() ([]managedRelay, error) {
	db, err := store()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(context.Background(), `SELECT name FROM relays ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, err
		}
		names = append(names, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	result := []managedRelay{}
	for _, name := range names {
		state, err := savedRelay(name)
		if err != nil {
			return nil, fmt.Errorf("relay %s: %w", name, err)
		}
		result = append(result, managedRelay{relayDeployment: state.Deployment, ID: state.ID})
	}
	return result, nil
}

func ratholeClient(ctx context.Context, arch string) ([]byte, error) {
	var name, hash string
	switch arch {
	case "arm64":
		name, hash = "aarch64-unknown-linux-musl", "fa4a6fc63d86f8f1faa7c103a845e4715ce79a048455c0eec897b27237576564"
	case "amd64":
		name, hash = "x86_64-unknown-linux-gnu", "3e7d0d0f365120cd3cd351d147d1a12ee960c8068b464d4dd533a3821873b80e"
	default:
		return nil, fmt.Errorf("Rathole is unavailable for %s", arch)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://github.com/rathole-org/rathole/releases/download/v0.5.0/rathole-"+name+".zip", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 45 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("download Rathole client: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download Rathole client: HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != hash {
		return nil, errors.New("Rathole release checksum mismatch")
	}
	bundle, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	file, err := bundle.Open("rathole")
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, 8<<20))
}

func attachRelay(ctx context.Context, args []string) error {
	return attachRelayOnHost(ctx, args, nil, true)
}

func attachRelayOnHost(ctx context.Context, args []string, publicHost *relayHost, output bool) error {
	flags := flag.NewFlagSet("attach-relay HOST/VM", flag.ContinueOnError)
	setup := relayDeployment{Image: relayImage}
	flags.StringVar(&setup.Domain, "domain", "", "optional public base domain for HTTP/HTTPS ingress with Traefik")
	flags.StringVar(&setup.Host.Target, "relay-target", "", "SSH target for the relay server (defaults to saved relay-host)")
	flags.IntVar(&setup.Host.Port, "relay-port", 0, "SSH port on the relay server")
	flags.StringVar(&setup.Host.Identity, "relay-identity", "", "public relay server SSH identity on this machine")
	flags.BoolVar(&setup.Host.UseSudo, "relay-sudo", false, "run Docker commands with passwordless sudo on the relay server")
	flags.StringVar(&setup.Host.PublicAddress, "public-address", "", "public IP or DNS hostname clients connect to")
	flags.StringVar(&setup.TraefikNetwork, "traefik-network", "", "Docker network shared with Traefik (auto-detected if omitted)")
	dnsProfileName := flags.String("dns-profile", "", "publish the VM's DNS records with this saved profile")
	vmID := flags.String("expect-id", "", "only act on this VM identity")
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		flags.Usage()
		if len(args) == 0 {
			return errors.New("provide HOST/VM")
		}
		return nil
	}
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	var err error
	if setup.Domain != "" {
		setup.Domain, err = normalizeDomain(setup.Domain)
		if err != nil {
			return err
		}
	}
	if setup.TraefikNetwork != "" && !dockerNetworkName.MatchString(setup.TraefikNetwork) {
		return errors.New("invalid --traefik-network name")
	}
	var managedDNS dnsProfile
	if *dnsProfileName != "" {
		if setup.Domain == "" {
			return errors.New("--dns-profile requires --domain")
		}
		managedDNS, err = readDNSProfile(*dnsProfileName)
		if err != nil {
			return err
		}
		if err := managedDNS.allows(setup.Domain); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if publicHost != nil {
		setup.Host = *publicHost
		if setup.TraefikNetwork == "" {
			setup.TraefikNetwork = publicHost.TraefikNetwork
		}
	} else if err := resolveRelayHostInput(ctx, &setup, flags); err != nil {
		return err
	}
	row, err := resolveVM(ctx, args[0])
	if err != nil {
		return err
	}
	if *vmID != "" && row.ID != *vmID {
		return errors.New("VM identity changed. Refresh the inventory")
	}
	if row.Backend == tartBackend {
		return errors.New("managed Rathole relays are available only for Ubuntu guests")
	}
	if row.Status != "running" || !row.Ready {
		return errors.New("start and provision the VM before attaching a relay")
	}
	setup.VM, setup.VMID, setup.Name = row.Host+"/"+row.Name, row.ID, row.Name

	release, err := storeLock(ctx, "relays")
	if err != nil {
		return err
	}
	defer release()
	relays, err := managedRelays()
	if err != nil {
		return err
	}
	var saved *managedRelay
	for _, relay := range relays {
		if relay.VMID == row.ID && relay.VM == setup.VM {
			saved = &relay
			break
		}
	}
	if saved != nil {
		if saved.Host.Target != setup.Host.Target || saved.Host.PublicAddress != setup.Host.PublicAddress || saved.Domain != setup.Domain {
			return errors.New("this VM already has a managed relay. Remove it before changing the destination")
		}
		identity := setup.Host.Identity
		setup = saved.relayDeployment
		if identity != "" {
			setup.Host.Identity = identity
		}
	} else {
		if row.Relay != "" {
			return errors.New("this VM already has a relay configured outside vm-studio")
		}
		for _, relay := range relays {
			if setup.Domain != "" && (relay.Domain == setup.Domain || strings.HasSuffix(relay.Domain, "."+setup.Domain) || strings.HasSuffix(setup.Domain, "."+relay.Domain)) {
				return errors.New("a managed relay already routes that domain")
			}
			if relay.Name == setup.Name {
				sum := sha256.Sum256([]byte(row.ID))
				setup.Name = fmt.Sprintf("%.21s-%x", row.Name, sum[:4])
			}
		}
		if err := allocateRelayPorts(ctx, &setup, relays); err != nil {
			return err
		}
	}
	platform := runtime.GOOS + "-" + runtime.GOARCH
	if row.remote != nil {
		platform, err = row.remote.platform(ctx)
		if err != nil {
			return err
		}
	}
	_, arch, _ := strings.Cut(platform, "-")
	client, err := ratholeClient(ctx, arch)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Launching Rathole container %s on %s.\n", relayContainerName(setup.Name), setup.Host.Target)
	info, err := provisionRelay(ctx, setup, setup.Host.Identity)
	if err != nil {
		return err
	}
	if output && *dnsProfileName == "" && setup.Domain != "" {
		fmt.Fprintf(os.Stderr, "Point %s and *.%s at %s.\n", setup.Domain, setup.Domain, setup.Host.PublicAddress)
	}
	fmt.Fprintf(os.Stderr, "The VM uses TCP %d to connect its tunnel. Public guest SSH uses TCP %d.\n", setup.ControlPort, setup.SSHPort)
	state, err := savedRelay(setup.Name)
	if err != nil {
		return err
	}
	_, key, err := relayClientSecrets(state)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Connecting the VM to the relay over its existing management route.")
	if err := changeRelayClient(ctx, row, state, key, client, platform, false); err != nil {
		return err
	}
	if err := verifyRelaySSH(ctx, row, setup); err != nil {
		return err
	}
	if *dnsProfileName != "" {
		if _, err := publishAssignedDomain(ctx, managedDNS, assignedDomain{
			Domain: setup.Domain, VM: setup.VM, VMID: domainOwner(row), Target: setup.Host.PublicAddress, Profile: managedDNS.Name,
		}); err != nil {
			return err
		}
	}
	if !output {
		return nil
	}
	result := map[string]any{
		"relay":          setup.Name,
		"container":      info.Name,
		"vm":             setup.VM,
		"public_address": setup.Host.PublicAddress,
		"control_port":   setup.ControlPort,
		"ssh_port":       setup.SSHPort,
		"ssh_command":    fmt.Sprintf("ssh -p %d %s@%s", setup.SSHPort, row.User, setup.Host.PublicAddress),
	}
	if setup.Domain != "" {
		result["domain"] = setup.Domain
		result["dns_target"] = setup.Host.PublicAddress
	}
	if info.TraefikNetwork != "" {
		result["traefik_network"] = info.TraefikNetwork
	}
	return printJSON(result)
}

func allocateRelayPorts(ctx context.Context, setup *relayDeployment, relays []managedRelay) error {
	data, err := relaySSH(ctx, setup.Host, setup.Host.Identity, `ss -H -ltn`, nil)
	if err != nil {
		return err
	}
	used := map[int]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		addr := fields[3]
		if i := strings.LastIndexByte(addr, ':'); i >= 0 {
			port, _ := strconv.Atoi(addr[i+1:])
			used[port] = true
		}
	}
	for _, relay := range relays {
		if relay.Host.PublicAddress == setup.Host.PublicAddress || relay.Host.Target == setup.Host.Target {
			used[relay.ControlPort], used[relay.SSHPort] = true, true
		}
	}
	for port := 2333; port < 2500; port++ {
		if !used[port] {
			setup.ControlPort = port
			break
		}
	}
	for port := 2222; port < 2330; port++ {
		if !used[port] {
			setup.SSHPort = port
			break
		}
	}
	if setup.ControlPort == 0 || setup.SSHPort == 0 {
		return errors.New("no free Rathole ports on this relay host")
	}
	return nil
}

type clientChange struct {
	Name, ID, Endpoint, Domain string
	Port                       int
	Remove                     bool
}

func changeRelayClient(ctx context.Context, row inventoryRow, state relayState, key string, binary []byte, platform string, remove bool) error {
	setup := state.Deployment
	request := clientChange{
		Name:     row.Name,
		ID:       row.ID,
		Endpoint: net.JoinHostPort(setup.Host.PublicAddress, strconv.Itoa(setup.ControlPort)),
		Domain:   setup.Domain,
		Port:     setup.SSHPort,
		Remove:   remove,
	}
	var inputs []stagedInput
	if !remove {
		config := row.lab
		config.Name, config.Relay, config.Domain = setup.Name, request.Endpoint, request.Domain
		config.HTTPPort, config.TLSPort = 80, 443
		if request.Domain == "" {
			config.HTTPPort, config.TLSPort = 0, 0
		}
		inputs = []stagedInput{{"rathole-bin", 0600, binary}, {"rathole-config", 0600, ratholeConfig(config, state.Token, key)}}
	}
	if row.remote == nil {
		if remove {
			return applyClientChange(ctx, request, provisionInputs{})
		}
		dir, err := os.MkdirTemp("", "vm-studio-client-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		bin := filepath.Join(dir, "rathole")
		if err := os.WriteFile(bin, binary, 0600); err != nil {
			return err
		}
		return applyClientChange(ctx, request, provisionInputs{ratholePath: bin, relayConfig: inputs[1].data})
	}
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	inputs = append(inputs, stagedInput{"client.json", 0600, data})
	return row.remote.runWorker(ctx, platform, filepath.Dir(row.stateDir), inputs, "__change-relay-client")
}

func stagedClientChange(ctx context.Context) error {
	var request clientChange
	data, err := os.ReadFile("client.json")
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &request); err != nil {
		return err
	}
	var inputs provisionInputs
	if !request.Remove {
		inputs.ratholePath, err = readRatholeBinary("rathole-bin")
		if err != nil {
			return err
		}
		inputs.relayConfig, err = os.ReadFile("rathole-config")
		if err != nil {
			return err
		}
	}
	return applyClientChange(ctx, request, inputs)
}

func applyClientChange(ctx context.Context, request clientChange, inputs provisionInputs) error {
	if !instanceName.MatchString(request.Name) || request.ID == "" {
		return errors.New("invalid VM for relay attachment")
	}
	home, err := stateHome()
	if err != nil {
		return err
	}
	release, err := lockState(home)
	if err != nil {
		return err
	}
	defer release()
	dir := filepath.Join(home, request.Name)
	item, err := loadLab(dir)
	if err != nil {
		return err
	}
	if item.ID != request.ID || (item.Relay != "" && (item.Relay != request.Endpoint || item.Domain != request.Domain)) {
		return errors.New("the VM or its relay configuration changed")
	}
	m := machine{dir: dir, lab: item}
	if request.Remove {
		status, err := m.status(ctx)
		if err != nil {
			return err
		}
		if status == "running" {
			script := fmt.Sprintf(`if test -f /etc/systemd/system/%s; then exec systemctl disable --now %s; fi`, ratholeServiceName, ratholeServiceName)
			if err := stream(m.guest(ctx, "sh", "-c", script), nil); err != nil {
				return err
			}
		}
		item.Relay, item.Domain, item.SSHPort, item.HTTPPort, item.TLSPort = "", "", 0, 0, 0
	} else {
		if err := m.requireRunning(ctx); err != nil {
			return err
		}
		if err := m.provisionRathole(ctx, inputs); err != nil {
			return err
		}
		item.Relay, item.Domain, item.SSHPort, item.HTTPPort, item.TLSPort = request.Endpoint, request.Domain, request.Port, 80, 443
		if request.Domain == "" {
			item.HTTPPort, item.TLSPort = 0, 0
		}
	}
	return saveLab(dir, item)
}

func omitRelay(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("delete-relay NAME", flag.ContinueOnError)
	confirmed := flags.Bool("yes", false, "confirm deletion of the managed relay")
	expected := flags.String("expect-id", "", "only delete this relay identity")
	identity := flags.String("relay-identity", "", "public relay server SSH identity on this machine")
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		flags.Usage()
		if len(args) == 0 {
			return errors.New("provide a relay name")
		}
		return nil
	}
	if !instanceName.MatchString(args[0]) {
		return errors.New("provide a valid relay name")
	}
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	if !*confirmed {
		return errors.New("pass --yes to remove the public Rathole relay")
	}
	release, err := storeLock(ctx, "relays")
	if err != nil {
		return err
	}
	defer release()
	unlock, err := storeLock(ctx, "relay:"+args[0])
	if err != nil {
		return err
	}
	defer unlock()
	state, err := savedRelay(args[0])
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if *expected != "" && state.ID != *expected {
		return errors.New("the relay identity changed")
	}
	setup := state.Deployment
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if *identity, err = storeIdentityInput(ctx, *identity, setup.Host.Identity); err != nil {
		return fmt.Errorf("--relay-identity: %w", err)
	}
	if *identity == "" {
		*identity = setup.Host.Identity
	}
	hostConfig, err := relayConfigPath(ctx, setup, *identity)
	if err != nil {
		return err
	}
	if err := removeRelayContainer(ctx, state, *identity); err != nil {
		return err
	}
	_, server, err := renderRelay(setup.Name, setup.Domain, setup.Image, hostConfig, setup.TraefikNetwork, setup.ControlPort, setup.SSHPort,
		base64.StdEncoding.EncodeToString(state.PrivateKey), state.Token, state.ID)
	if err != nil {
		return err
	}
	remove := `set -eu
if [ -e "$1" ]; then
    test -f "$1" && test ! -L "$1" && cmp -s "$1" -
    unlink "$1"
    rmdir "$(dirname "$1")" 2>/dev/null || :
fi`
	if _, err := relaySSH(ctx, setup.Host, *identity, shellArgs("sh", "-c", remove, "relay-cleanup", hostConfig), server); err != nil {
		return err
	}
	if setup.VM != "" {
		rows, err := inventory(ctx, setup.VM)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if row.ID != setup.VMID {
				continue
			}
			platform := runtime.GOOS + "-" + runtime.GOARCH
			if row.remote != nil {
				platform, err = row.remote.platform(ctx)
				if err != nil {
					return err
				}
			}
			if err := changeRelayClient(ctx, row, state, "", nil, platform, true); err != nil {
				return err
			}
		}
	}
	err = storeTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM relays WHERE name = ?`, setup.Name)
		return err
	}, "dns")
	if err != nil {
		return err
	}
	// Remove client files written for the individual-command flow, if any.
	if home, err := stateHome(); err == nil {
		_ = os.RemoveAll(filepath.Join(home, ".relays", setup.Name))
	}
	return nil
}

func verifyRelaySSH(ctx context.Context, row inventoryRow, setup relayDeployment) error {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	var expected []byte
	var err error
	if row.remote == nil {
		home, err := stateHome()
		if err != nil {
			return err
		}
		expected, err = os.ReadFile(filepath.Join(home, row.Name, "known_hosts"))
		if err != nil {
			return err
		}
	} else {
		expected, err = row.remote.shell(ctx, `cat "$1/known_hosts"`, row.stateDir)
		if err != nil {
			return err
		}
	}
	_, key, found := strings.Cut(strings.TrimSpace(string(expected)), " ")
	if !found {
		return errors.New("could not read the VM's pinned SSH host key")
	}
	for {
		out, _ := capture(exec.CommandContext(ctx, "ssh-keyscan", "-T", "3", "-t", "ed25519", "-p", strconv.Itoa(setup.SSHPort), setup.Host.PublicAddress))
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if _, observed, ok := strings.Cut(line, " "); ok && observed == key {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the relay was configured, but the VM's SSH key did not respond at %s. Check firewall rules for TCP %d/%d and retry attach-relay",
				net.JoinHostPort(setup.Host.PublicAddress, strconv.Itoa(setup.SSHPort)), setup.ControlPort, setup.SSHPort)
		case <-time.After(2 * time.Second):
		}
	}
}
