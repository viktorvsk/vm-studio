package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const relayImage = "docker.io/rapiz1/rathole@sha256:a31b9178e985d4a84f46d4c3af6aa200ee0c5e7f821c7075a1f6669fb77392b1"

type relayDeployment struct {
	Name           string    `json:"name"`
	Domain         string    `json:"domain,omitempty"`
	VM             string    `json:"vm,omitempty"`
	VMID           string    `json:"vm_id,omitempty"`
	Image          string    `json:"image"`
	ControlPort    int       `json:"control_port"`
	SSHPort        int       `json:"ssh_port"`
	TraefikNetwork string    `json:"traefik_network,omitempty"`
	Host           relayHost `json:"host"`
}

type relayState struct {
	Deployment relayDeployment `json:"deployment"`
	ID         string          `json:"id"`
	PrivateKey []byte          `json:"private_key"`
	Token      string          `json:"token"`
}

type relayContainerInfo struct {
	Name           string `json:"container"`
	Status         string `json:"status"`
	RelayID        string `json:"relay_id"`
	Image          string `json:"image"`
	TraefikNetwork string `json:"traefik_network,omitempty"`
}

func deployRelay(ctx context.Context, args []string) error {
	var setup relayDeployment
	flags := flag.NewFlagSet("deploy-relay", flag.ContinueOnError)
	flags.StringVar(&setup.Name, "name", "", "VM name from up")
	flags.StringVar(&setup.Domain, "domain", "", "optional base domain for HTTP/HTTPS ingress with Traefik")
	flags.StringVar(&setup.Image, "rathole-image", relayImage, "trusted Rathole image pinned by SHA-256 digest")
	flags.IntVar(&setup.ControlPort, "control-port", 2333, "public Rathole control port")
	flags.IntVar(&setup.SSHPort, "ssh-port", 2222, "public relayed guest SSH port")
	flags.StringVar(&setup.Host.Target, "relay-target", "", "SSH target for the relay server (defaults to saved relay-host)")
	flags.IntVar(&setup.Host.Port, "relay-port", 0, "SSH port on the relay server")
	flags.StringVar(&setup.Host.Identity, "relay-identity", "", "OpenSSH private key for the public relay server")
	flags.BoolVar(&setup.Host.UseSudo, "relay-sudo", false, "run Docker commands with passwordless sudo on the relay server")
	flags.StringVar(&setup.Host.PublicAddress, "public-address", "", "public IP or DNS hostname clients connect to")
	flags.StringVar(&setup.TraefikNetwork, "traefik-network", "", "Docker network shared with Traefik (auto-detected if omitted)")
	timeout := flags.Duration("timeout", 10*time.Minute, "maximum relay deployment duration")
	if err := parse(flags, args); err != nil {
		return err
	}
	var err error
	if setup.Domain != "" {
		setup.Domain, err = normalizeDomain(setup.Domain)
		if err != nil {
			return err
		}
	}
	if !instanceName.MatchString(setup.Name) || !pinnedImage.MatchString(setup.Image) || *timeout <= 0 {
		return errors.New("provide a valid --name, --timeout and digest-pinned --rathole-image")
	}
	if setup.TraefikNetwork != "" && !dockerNetworkName.MatchString(setup.TraefikNetwork) {
		return errors.New("invalid --traefik-network name")
	}
	if err := validateRelayPorts(setup.ControlPort, setup.SSHPort); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	if err := resolveRelayHostInput(ctx, &setup, flags); err != nil {
		return err
	}
	info, err := provisionRelay(ctx, setup, setup.Host.Identity)
	if err != nil {
		return err
	}
	// The token and public key are also written as private files for 'up --rathole-token-file'.
	dir, err := writeRelayClientFiles(setup.Name)
	if err != nil {
		return err
	}
	result := map[string]any{
		"relay":                   setup.Name,
		"container":               info.Name,
		"public_address":          setup.Host.PublicAddress,
		"rathole_server":          net.JoinHostPort(setup.Host.PublicAddress, strconv.Itoa(setup.ControlPort)),
		"rathole_ssh_port":        setup.SSHPort,
		"rathole_token_file":      filepath.Join(dir, "rathole.token"),
		"rathole_public_key_file": filepath.Join(dir, "noise.pub"),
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

func resolveRelayHostInput(ctx context.Context, setup *relayDeployment, flags *flag.FlagSet) error {
	set := map[string]bool{}
	if flags != nil {
		flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	}
	if setup.Host.Target == "" {
		saved, err := requiredRelayHost()
		if err != nil {
			return err
		}
		if !set["relay-port"] {
			setup.Host.Port = saved.Port
		}
		if !set["relay-identity"] {
			setup.Host.Identity = saved.Identity
		}
		if !set["relay-sudo"] {
			setup.Host.UseSudo = saved.UseSudo
		}
		if !set["public-address"] {
			setup.Host.PublicAddress = saved.PublicAddress
		}
		if !set["traefik-network"] && setup.TraefikNetwork == "" {
			setup.TraefikNetwork = saved.TraefikNetwork
		}
		setup.Host.Target = saved.Target
		setup.Host.TraefikNetwork = saved.TraefikNetwork
	}
	if setup.Host.Port == 0 {
		setup.Host.Port = 22
	}
	if err := setup.Host.validate(); err != nil {
		return err
	}
	var err error
	if setup.Host.Identity, err = storeIdentityInput(ctx, setup.Host.Identity, ""); err != nil {
		return fmt.Errorf("--relay-identity: %w", err)
	}
	if setup.Host.PublicAddress, err = setup.Host.resolvePublicAddress(ctx); err != nil {
		return err
	}
	if setup.TraefikNetwork == "" {
		setup.TraefikNetwork = setup.Host.TraefikNetwork
	}
	return nil
}

func provisionRelay(ctx context.Context, setup relayDeployment, identity string) (relayContainerInfo, error) {
	release, err := storeLock(ctx, "relay:"+setup.Name)
	if err != nil {
		return relayContainerInfo{}, err
	}
	defer release()
	state, err := loadRelayState(setup.Name, setup)
	if err != nil {
		return relayContainerInfo{}, err
	}
	if identity == "" {
		identity = state.Deployment.Host.Identity
	}
	return ensureRelay(ctx, state, identity)
}

func validRelayHostname(address string) bool {
	if len(address) == 0 || len(address) > 253 {
		return false
	}
	for _, part := range strings.Split(strings.ToLower(strings.TrimSuffix(address, ".")), ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}

func loadRelayState(name string, setup relayDeployment) (relayState, error) {
	state, err := savedRelay(name)
	if err == nil {
		previous := state.Deployment
		if previous.VM == "" && previous.VMID == "" {
			state.Deployment.VM, state.Deployment.VMID = setup.VM, setup.VMID
		}
		if setup.Host.Identity == "" {
			setup.Host.Identity = previous.Host.Identity
		}
		state.Deployment.Host.Identity = setup.Host.Identity
		if setup.TraefikNetwork == "" {
			setup.TraefikNetwork = previous.TraefikNetwork
		}
		if setup.Host.TraefikNetwork == "" {
			setup.Host.TraefikNetwork = previous.Host.TraefikNetwork
		}
		if state.Deployment != setup {
			return state, errors.New("relay inputs differ from the saved deployment; reuse the original inputs or choose a new VM name")
		}
		if previous != state.Deployment {
			return state, saveRelayState(state)
		}
		return state, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return state, err
	}
	if setup.Name != name {
		return state, errors.New("invalid relay name")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return state, err
	}
	randomness := make([]byte, 48)
	if _, err := rand.Read(randomness); err != nil {
		return state, err
	}
	state = relayState{
		Deployment: setup, ID: hex.EncodeToString(randomness[:16]),
		PrivateKey: key.Bytes(), Token: base64.RawURLEncoding.EncodeToString(randomness[16:]),
	}
	return state, saveRelayState(state)
}

func (s relayState) validate() error {
	id, _ := hex.DecodeString(s.ID)
	if !instanceName.MatchString(s.Deployment.Name) || len(id) != 16 || len(s.PrivateKey) != 32 || s.Token == "" {
		return errors.New("invalid saved relay state")
	}
	return nil
}

func saveRelayState(state relayState) error {
	if err := state.validate(); err != nil {
		return err
	}
	ctx := context.Background()
	return storeTx(ctx, func(tx *sql.Tx) error { return upsertRelayState(ctx, tx, state) }, "dns")
}

func upsertRelayState(ctx context.Context, tx execer, state relayState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO relays (name, state) VALUES (?, ?)
		ON CONFLICT(name) DO UPDATE SET state = excluded.state`, state.Deployment.Name, string(data))
	return err
}

// relayClientSecrets returns the service token and the Noise public key a VM's Rathole client uses.
func relayClientSecrets(state relayState) (token, publicKey string, err error) {
	key, err := ecdh.X25519().NewPrivateKey(state.PrivateKey)
	if err != nil {
		return "", "", errors.New("invalid saved Rathole Noise private key")
	}
	return state.Token, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// writeRelayClientFiles writes a relay's client token and public key as
// private files for the individual-command flow and returns their directory.
func writeRelayClientFiles(name string) (string, error) {
	state, err := savedRelay(name)
	if err != nil {
		return "", err
	}
	token, publicKey, err := relayClientSecrets(state)
	if err != nil {
		return "", err
	}
	home, err := stateHome()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".relays", name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	for _, file := range []struct{ name, data string }{{"rathole.token", token + "\n"}, {"noise.pub", publicKey + "\n"}} {
		if err := writePrivateState(filepath.Join(dir, file.name), []byte(file.data)); err != nil {
			return "", err
		}
		if err := os.Chmod(filepath.Join(dir, file.name), 0600); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func relayConfigPath(ctx context.Context, setup relayDeployment, identity string) (string, error) {
	home, err := relaySSH(ctx, setup.Host, identity, `printf '%s\n' "$HOME"`, nil)
	if err != nil {
		return "", err
	}
	hostHome := strings.TrimSpace(string(home))
	if !filepath.IsAbs(hostHome) || strings.ContainsAny(hostHome, ":$\x00\r\n") {
		return "", errors.New("relay SSH did not return a usable absolute home directory")
	}
	return filepath.Join(hostHome, ".config", "vm-studio", "relays", setup.Name, "server.toml"), nil
}

func ensureRelay(ctx context.Context, state relayState, identity string) (relayContainerInfo, error) {
	setup := state.Deployment
	container := relayContainerName(setup.Name)
	var info relayContainerInfo

	serverPath, err := relayConfigPath(ctx, setup, identity)
	if err != nil {
		return info, err
	}
	if _, _, err := relayClientSecrets(state); err != nil {
		return info, err
	}

	network := ""
	if setup.Domain != "" {
		network = setup.TraefikNetwork
		if network == "" {
			network = setup.Host.TraefikNetwork
		}
		if network == "" {
			detected, detectErr := detectTraefikNetwork(ctx, setup.Host, identity)
			if detectErr == nil && detected != "" {
				network = detected
			}
		}
	}

	key64 := base64.StdEncoding.EncodeToString(state.PrivateKey)
	_, server, err := renderRelay(setup.Name, setup.Domain, setup.Image, serverPath, network,
		setup.ControlPort, setup.SSHPort, key64, state.Token, state.ID)
	if err != nil {
		return info, err
	}

	existing, found, err := inspectRelayContainer(ctx, setup.Host, identity, container)
	if err != nil {
		return info, err
	}
	if found && existing.RelayID != state.ID {
		return info, fmt.Errorf("a different Docker container already uses relay name %q", container)
	}

	if _, err := relaySSH(ctx, setup.Host, identity, relayInstallScript(setup.Name), server); err != nil {
		return info, err
	}

	if found && existing.Status == "running" && existing.Image == setup.Image {
		existing.TraefikNetwork = network
		return existing, nil
	}
	if found {
		if _, err := relayDocker(ctx, setup.Host, identity, "rm", "-f", container); err != nil {
			return info, fmt.Errorf("replace stopped relay container %q: %w", container, err)
		}
	}

	labels := relayContainerLabels(setup.Name, setup.Domain, state.ID)
	runArgs := []string{
		"run", "-d",
		"--name", container,
		"--restart", "unless-stopped",
		"--cpus", "1",
		"--memory", "256m",
		"-p", fmt.Sprintf("%d:%d/tcp", setup.ControlPort, setup.ControlPort),
		"-p", fmt.Sprintf("%d:%d/tcp", setup.SSHPort, setup.SSHPort),
		"-v", serverPath + ":" + relayContainerConfig + ":ro",
	}
	if network != "" {
		runArgs = append(runArgs, "--network", network)
	}
	labelKeys := make([]string, 0, len(labels))
	for k := range labels {
		labelKeys = append(labelKeys, k)
	}
	slices.Sort(labelKeys)
	for _, k := range labelKeys {
		runArgs = append(runArgs, "--label", k+"="+labels[k])
	}
	runArgs = append(runArgs, setup.Image, "--server", relayContainerConfig)

	if _, err := relayDocker(ctx, setup.Host, identity, runArgs...); err != nil {
		return info, fmt.Errorf("start relay container %q: %w (retry the same command to resume)", container, err)
	}

	info, err = waitForRelayContainer(ctx, setup.Host, identity, container, state.ID)
	if err != nil {
		return info, err
	}
	info.TraefikNetwork = network
	return info, nil
}

func inspectRelayContainer(ctx context.Context, host relayHost, identity, container string) (relayContainerInfo, bool, error) {
	docker := "docker"
	if host.UseSudo {
		docker = "sudo -n docker"
	}
	script := fmt.Sprintf(`set -eu
if ! %s inspect --type container -- %s >/dev/null 2>&1; then
    printf 'ABSENT\n'
    exit 0
fi
%s inspect --type container --format '{{.State.Status}}	{{index .Config.Labels "%s"}}	{{.Config.Image}}' -- %s`,
		docker, shellArgs(container), docker, relayIDLabel, shellArgs(container))
	out, err := relaySSH(ctx, host, identity, script, nil)
	if err != nil {
		return relayContainerInfo{}, false, err
	}
	line := strings.TrimSpace(string(out))
	if line == "ABSENT" || line == "" {
		return relayContainerInfo{}, false, nil
	}
	parts := strings.SplitN(line, "\t", 3)
	if len(parts) < 3 {
		return relayContainerInfo{}, false, fmt.Errorf("unexpected Docker inspect output for %q", container)
	}
	return relayContainerInfo{
		Name:    container,
		Status:  strings.ToLower(strings.TrimSpace(parts[0])),
		RelayID: strings.TrimSpace(parts[1]),
		Image:   strings.TrimSpace(parts[2]),
	}, true, nil
}

func waitForRelayContainer(ctx context.Context, host relayHost, identity, container, relayID string) (relayContainerInfo, error) {
	deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		info, found, err := inspectRelayContainer(deadline, host, identity, container)
		if err != nil {
			return info, err
		}
		if !found {
			return info, fmt.Errorf("relay container %q disappeared after launch", container)
		}
		if info.RelayID != relayID {
			return info, fmt.Errorf("relay container %q belongs to another deployment", container)
		}
		switch info.Status {
		case "running":
			return info, nil
		case "created", "restarting":
		default:
			return info, fmt.Errorf("relay container %q has status %q", container, info.Status)
		}
		select {
		case <-deadline.Done():
			return info, fmt.Errorf("waiting for relay container %q: %w", container, deadline.Err())
		case <-time.After(time.Second):
		}
	}
}

func removeRelayContainer(ctx context.Context, state relayState, identity string) error {
	container := relayContainerName(state.Deployment.Name)
	info, found, err := inspectRelayContainer(ctx, state.Deployment.Host, identity, container)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if info.RelayID != state.ID {
		return fmt.Errorf("container %q does not belong to this relay", container)
	}
	_, err = relayDocker(ctx, state.Deployment.Host, identity, "rm", "-f", container)
	return err
}

func detectTraefikNetwork(ctx context.Context, host relayHost, identity string) (string, error) {
	docker := "docker"
	if host.UseSudo {
		docker = "sudo -n docker"
	}
	script := fmt.Sprintf(`set -eu
%s ps --filter status=running --format '{{.Names}}	{{.Image}}' | while IFS="$(printf '\t')" read -r cname cimage; do
    case "$cname $cimage" in
        *traefik*|*Traefik*)
            %s inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{"\n"}}{{end}}' -- "$cname"
            break
            ;;
    esac
done | awk '$0 != "" && $0 != "bridge" && $0 != "host" && $0 != "none" { print; exit }'`, docker, docker)
	out, err := relaySSH(ctx, host, identity, script, nil)
	if err != nil {
		return "", err
	}
	network := strings.TrimSpace(string(out))
	if network != "" && !dockerNetworkName.MatchString(network) {
		return "", nil
	}
	return network, nil
}

func relayDocker(ctx context.Context, host relayHost, identity string, args ...string) ([]byte, error) {
	cmd := append([]string{"docker"}, args...)
	if host.UseSudo {
		cmd = append([]string{"sudo", "-n"}, cmd...)
	}
	return relaySSH(ctx, host, identity, shellArgs(cmd...), nil)
}

func relaySSH(ctx context.Context, host relayHost, identity, command string, input []byte) ([]byte, error) {
	if identity == "" {
		identity = host.Identity
	}
	port := host.effectivePort()
	args := []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
		"-o", "ConnectTimeout=15", "-p", strconv.Itoa(port)}
	keyFile, err := identityFile(ctx, identity)
	if err != nil {
		return nil, err
	}
	if keyFile != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", keyFile)
	}
	knownHosts, err := relayKnownHostsFile(ctx, host.Target, port)
	if err != nil {
		return nil, err
	}
	if knownHosts != "" {
		args = append(args, "-o", "UserKnownHostsFile="+knownHosts)
	}
	cmd := exec.CommandContext(ctx, "ssh", append(args, host.Target, command)...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := capture(cmd)
	if err != nil {
		return nil, fmt.Errorf("relay host %s: %w", host.Target, err)
	}
	return out, nil
}

func relayInstallScript(name string) string {
	// name was validated as an instance identifier before reaching this command.
	return `set -eu
umask 077
dir="$HOME/.config/vm-studio/relays/` + name + `"
mkdir -p "$dir"
target="$dir/server.toml"
temp=$(mktemp "$dir/.server.XXXXXX")
trap 'unlink "$temp"' EXIT
cat > "$temp"
if [ ! -e "$target" ] && [ ! -L "$target" ]; then
    ln "$temp" "$target" 2>/dev/null || :
fi
if [ ! -f "$target" ] || [ -L "$target" ] || ! cmp -s "$temp" "$target"; then
    printf '%s\n' "A different Rathole configuration already uses this relay name." >&2
    exit 1
fi`
}
