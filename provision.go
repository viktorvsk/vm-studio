package main

import (
	"bytes"
	"context"
	"debug/elf"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

//go:embed guest/bootstrap.sh
var bootstrapGuest string

//go:embed guest/luks.sh
var luksGuest string

//go:embed guest/rathole.service
var ratholeUnit string

const ratholeServiceName = "vm-studio-rathole.service"

type provisionInputs struct {
	publicKey, vmKey, luksKey, relayConfig, bootstrap, cloudInit []byte
	ratholePath                                                  string
}

func readInputs(item lab, options upOptions) (provisionInputs, error) {
	var p provisionInputs
	var err error
	if options.publicKey == "" {
		return p, errors.New("--ssh-pub-key is required")
	}
	p.publicKey, err = readSSHPublicKeyFile(options.publicKey)
	if err != nil {
		return p, err
	}
	if item.VMKey {
		p.vmKey, err = privateFile(options.vmKey, true)
		if err != nil {
			return p, err
		}
	}
	if item.DataDisk != 0 {
		p.luksKey, err = privateFile(options.luksKey, false)
		if err != nil {
			return p, err
		}
	}
	p.cloudInit = defaultCloudInit
	if options.cloudInit != "" {
		input, err := stageLocalFile("cloud-init", options.cloudInit, false)
		if err != nil {
			return p, err
		}
		if _, err := parseCloudInit(input.data); err != nil {
			return p, err
		}
		p.cloudInit = input.data
	}
	if options.bootstrap != "" {
		p.bootstrap, err = os.ReadFile(localPath(options.bootstrap))
		if err != nil {
			return p, err
		}
	}
	if item.Relay != "" {
		p.ratholePath, err = readRatholeBinary(options.rathole)
		if err != nil {
			return p, err
		}
		token, err := privateFile(options.token, true)
		if err != nil {
			return p, err
		}
		publicKey, err := os.ReadFile(localPath(options.relayKey))
		if err != nil {
			return p, err
		}
		noiseKey := strings.TrimSpace(string(publicKey))
		decoded, err := base64.StdEncoding.DecodeString(noiseKey)
		if err != nil || len(decoded) != 32 {
			return p, errors.New("Rathole Noise public key must contain a base64-encoded X25519 key")
		}
		p.relayConfig = ratholeConfig(item, string(token), noiseKey)
	}
	return p, nil
}

func readRatholeBinary(path string) (string, error) {
	return readRatholeBinaryFor(path, runtime.GOARCH)
}

func readRatholeBinaryFor(path, arch string) (string, error) {
	path = localPath(path)
	bin, err := elf.Open(path)
	if err != nil {
		return "", fmt.Errorf("read guest Rathole executable: %w", err)
	}
	defer bin.Close()
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[arch]
	if want == elf.EM_NONE || bin.Machine != want || (bin.Type != elf.ET_EXEC && bin.Type != elf.ET_DYN) {
		return "", fmt.Errorf("Rathole executable must target Linux/%s", arch)
	}
	return path, nil
}

func sshPublicKey(data []byte) ([]byte, error) {
	line := strings.TrimSpace(string(data))
	fields := strings.Fields(line)
	if len(fields) < 2 || strings.ContainsAny(line, "\r\n\x00") ||
		(!strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-") && !strings.HasPrefix(fields[0], "sk-")) {
		return nil, errors.New("expected one OpenSSH public key")
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(raw) < 4+len(fields[0]) || string(raw[4:4+len(fields[0])]) != fields[0] {
		return nil, errors.New("invalid OpenSSH public key")
	}
	return []byte(fields[0] + " " + fields[1] + "\n"), nil
}

func ratholeConfig(item lab, token, key string) []byte {
	var config strings.Builder
	fmt.Fprintf(&config, "[client]\nremote_addr = %s\ndefault_token = %s\n\n", tomlString(item.Relay), tomlString(token))
	fmt.Fprintf(&config, "[client.transport]\ntype = \"noise\"\n\n[client.transport.noise]\nremote_public_key = %s\n", tomlString(key))
	for _, service := range []struct {
		name string
		port int
	}{{"ssh", 22}, {"http", item.HTTPPort}, {"https", item.TLSPort}} {
		if service.port == 0 {
			continue
		}
		fmt.Fprintf(&config, "\n[client.services.%s-%s]\ntype = \"tcp\"\nlocal_addr = \"127.0.0.1:%d\"\n", item.Name, service.name, service.port)
	}
	return []byte(config.String())
}

func tomlString(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, char := range value {
		switch char {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(char)
		default:
			if char < 0x20 || char == 0x7f {
				fmt.Fprintf(&b, "\\u%04X", char)
			} else {
				b.WriteRune(char)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func (m machine) provision(ctx context.Context, p provisionInputs) error {
	if m.lab.Backend == tartBackend {
		return m.provisionTart(ctx)
	}
	if err := m.waitForGuest(ctx); err != nil {
		return err
	}
	if err := m.waitCloudInit(ctx); err != nil {
		return err
	}
	// A guest made from a base image already has this cloud-config applied.
	if len(p.cloudInit) > 0 && m.lab.BaseImage == "" {
		if err := m.applyCloudInit(ctx, p.cloudInit); err != nil {
			return err
		}
	}
	if err := m.installGuestFile(ctx, "/etc/ssh/authorized_keys/"+m.lab.User, "0644", p.publicKey); err != nil {
		return err
	}
	if err := stream(m.guest(ctx, "bash", "-s", "--", m.lab.User), strings.NewReader(bootstrapGuest)); err != nil {
		return err
	}
	out, err := capture(m.guest(ctx, "cat", "/etc/ssh/ssh_host_ed25519_key.pub"))
	if err != nil {
		return err
	}
	hostKey, err := sshPublicKey(out)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(m.dir, "known_hosts"), append([]byte(m.lab.Name+" "), hostKey...), 0600); err != nil {
		return err
	}
	if m.lab.DataDisk != 0 {
		if err := m.installGuestFile(ctx, "/usr/local/sbin/vm-studio-luks", "0700", []byte(luksGuest)); err != nil {
			return err
		}
		if err := m.unlock(ctx, p.luksKey); err != nil {
			return err
		}
	}
	if m.lab.Relay != "" {
		if err := m.provisionRathole(ctx, p); err != nil {
			return err
		}
	}
	return m.runBootstrap(ctx, p.bootstrap)
}

func (m machine) runBootstrap(ctx context.Context, script []byte) error {
	path := filepath.Join(m.dir, "bootstrap.status")
	status, err := os.ReadFile(path)
	if err == nil {
		if string(status) == "completed\n" {
			return nil
		}
		return errors.New("the previous custom bootstrap did not report completion; inspect the guest before continuing")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(script) == 0 {
		return nil
	}
	if err := writePrivateState(path, []byte("started\n")); err != nil {
		return err
	}
	if err := stream(m.guest(ctx, "bash", "-se"), bytes.NewReader(script)); err != nil {
		return fmt.Errorf("custom bootstrap: %w", err)
	}
	return writePrivateState(path, []byte("completed\n"))
}

func (m machine) waitCloudInit(ctx context.Context) error {
	cmd := m.guest(ctx, "cloud-init", "status", "--wait", "--format", "json")
	output, err := cmd.Output()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if onlyCloudInitResizeFailed(output) {
		// Some Ubuntu guests grow the partition successfully and race a device reread
		// before resizing ext4. Retry the supported online grow after cloud-init exits.
		const resize = `set -eu
device=$(findmnt -n -o SOURCE /)
test "$(findmnt -n -o FSTYPE /)" = ext4
test -b "$device"
exec resize2fs "$device"`
		return stream(m.guest(ctx, "sh", "-c", resize), nil)
	}
	var status *exec.ExitError
	if errors.As(err, &status) && status.ExitCode() == 2 {
		return nil
	}
	return fmt.Errorf("cloud-init did not finish successfully: %w\n%s", err, strings.TrimSpace(string(output)))
}

func onlyCloudInitResizeFailed(output []byte) bool {
	var state struct {
		Stage  *string  `json:"stage"`
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(output, &state) != nil || state.Stage != nil || len(state.Errors) == 0 {
		return false
	}
	for _, failure := range state.Errors {
		if !strings.HasPrefix(failure, "('resizefs',") || !strings.Contains(failure, "resize2fs") {
			return false
		}
	}
	return true
}

func (m machine) installGuestFile(ctx context.Context, path, mode string, data []byte) error {
	// 'tee' would echo file contents. Stage the input in a private file and rename it.
	const install = `set -eu
umask 077
mkdir -p -m 0755 "$(dirname "$1")"
temp=$(mktemp "$(dirname "$1")/.vm-studio.XXXXXX")
trap 'rm -f "$temp"' EXIT
cat > "$temp"
chmod "$2" "$temp"
mv -fT "$temp" "$1"`
	return stream(m.guest(ctx, "sh", "-c", install, "install-file", path, mode), bytes.NewReader(data))
}

func (m machine) unlock(ctx context.Context, key []byte) error {
	if err := m.requireRunning(ctx); err != nil {
		return err
	}
	return stream(m.guest(ctx, "/usr/local/sbin/vm-studio-luks", strconv.Itoa(m.lab.DataDisk), m.lab.User), bytes.NewReader(key))
}

func (m machine) provisionRathole(ctx context.Context, p provisionInputs) error {
	data, err := os.ReadFile(p.ratholePath)
	if err != nil {
		return err
	}
	if err := m.installGuestFile(ctx, "/usr/local/bin/rathole", "0755", data); err != nil {
		return err
	}
	if err := stream(m.guest(ctx, "/usr/local/bin/rathole", "--version"), nil); err != nil {
		return err
	}
	if err := m.installGuestFile(ctx, "/etc/rathole/client.toml", "0600", p.relayConfig); err != nil {
		return err
	}
	if err := m.installGuestFile(ctx, "/etc/systemd/system/"+ratholeServiceName, "0644", []byte(ratholeUnit)); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"systemctl", "daemon-reload"},
		{"systemctl", "enable", "--now", ratholeServiceName},
		{"systemctl", "is-active", "--quiet", ratholeServiceName},
	} {
		if err := stream(m.guest(ctx, args...), nil); err != nil {
			return err
		}
	}
	return nil
}
