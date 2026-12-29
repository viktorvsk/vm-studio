package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func configuredHost(name string) (*remoteHost, error) {
	hosts, err := remoteHosts()
	if err != nil {
		return nil, err
	}
	for _, host := range hosts {
		if host.Name == name {
			return &host, nil
		}
	}
	return nil, fmt.Errorf("no configured host %q", name)
}

func (h *remoteHost) command(ctx context.Context, args ...string) *exec.Cmd {
	if h.Sudo {
		args = append([]string{"sudo", "-n"}, args...)
	}
	return exec.CommandContext(ctx, "ssh", append(h.sshArgs(), h.Target, shellArgs(args...))...)
}

func (h *remoteHost) platform(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	data, err := capture(h.command(ctx, "uname", "-sm"))
	if err != nil {
		return "", fmt.Errorf("%s: %w", h.Name, err)
	}
	switch strings.TrimSpace(string(data)) {
	case "Darwin arm64":
		return "darwin-arm64", nil
	case "Linux x86_64":
		return "linux-amd64", nil
	case "Linux aarch64", "Linux arm64":
		return "linux-arm64", nil
	default:
		return "", fmt.Errorf("unsupported VM host platform on %s: %s", h.Name, bytes.TrimSpace(data))
	}
}

const runRemoteWorker = `set -eu
umask 077
work=$(mktemp -d /tmp/vm-studio.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
cd "$work"
tar -xf -
export PATH="/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:$PATH"
export VM_STUDIO_HOME="$1" INCUS_PROJECT="$2" VM_STUDIO_CONSOLE_CHILD=1 VM_STUDIO_REMOTE_WORKER=1
shift 2
./worker "$@"
`

type stagedInput struct {
	name string
	mode int64
	data []byte
}

func bundleWorker(platform string, inputs []stagedInput) (*bytes.Reader, error) {
	worker, err := embeddedWorker(platform)
	if err != nil && platform == runtime.GOOS+"-"+runtime.GOARCH {
		var path string
		path, err = os.Executable()
		if err == nil {
			worker, err = os.ReadFile(path)
		}
	}
	if err != nil {
		return nil, err
	}
	var bundle bytes.Buffer
	archive := tar.NewWriter(&bundle)
	for _, input := range append([]stagedInput{{"worker", 0700, worker}}, inputs...) {
		if err := archive.WriteHeader(&tar.Header{Name: input.name, Mode: input.mode, Size: int64(len(input.data))}); err != nil {
			return nil, err
		}
		if _, err := archive.Write(input.data); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return bytes.NewReader(bundle.Bytes()), nil
}

func (h *remoteHost) runWorker(ctx context.Context, platform, home string, inputs []stagedInput, args ...string) error {
	bundle, err := bundleWorker(platform, inputs)
	if err != nil {
		return err
	}
	command := h.command(ctx, append([]string{"sh", "-c", runRemoteWorker, "vm-studio-ssh", home, h.IncusProject}, args...)...)
	// Let the SSH connection close cleanly on context cancellation, giving the host shell its cleanup trap.
	command.Cancel = func() error { return command.Process.Signal(os.Interrupt) }
	command.WaitDelay = 4 * time.Second
	if err := stream(command, bundle); err != nil {
		return fmt.Errorf("%s: %w", h.Name, err)
	}
	return nil
}

func stageLocalFile(name, path string, private bool) (stagedInput, error) {
	input := stagedInput{name: name, mode: 0600}
	var err error
	if private {
		input.data, err = privateFile(path, false)
		return input, err
	}
	f, err := os.Open(localPath(path))
	if err != nil {
		return input, err
	}
	defer f.Close()
	const limit = 64 << 20
	info, err := f.Stat()
	if err != nil {
		return input, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return input, fmt.Errorf("%s must be a regular file up to 64 MiB", path)
	}
	input.data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if len(input.data) > limit {
		return input, fmt.Errorf("%s exceeds 64 MiB", path)
	}
	return input, err
}

func stageFlags(flags *flag.FlagSet, files map[string]bool) ([]string, []stagedInput, error) {
	var args []string
	var inputs []stagedInput
	var err error
	flags.Visit(func(f *flag.Flag) {
		value := f.Value.String()
		if (f.Name == "host" || f.Name == "ssh-key") || err != nil {
			return
		}
		if private, isFile := files[f.Name]; isFile && value != "" {
			var input stagedInput
			var readErr error
			if f.Name == "ssh-pub-key" {
				input.name, input.mode = f.Name, 0600
				input.data, readErr = readSSHPublicKeyFile(value)
			} else {
				input, readErr = stageLocalFile(f.Name, value, private && f.Name != "cloud-init-file")
			}
			if readErr != nil {
				err = fmt.Errorf("--%s: %w", f.Name, readErr)
				return
			}
			if f.Name == "cloud-init-file" {
				if _, err = parseCloudInit(input.data); err != nil {
					return
				}
			}
			inputs = append(inputs, input)
			value = input.name
		}
		args = append(args, "--"+f.Name+"="+value)
	})
	return args, inputs, err
}

func runHostFlags(ctx context.Context, hostName, home, verb string, flags *flag.FlagSet, files map[string]bool) error {
	host, err := configuredHost(hostName)
	if err != nil {
		return err
	}
	args, inputs, err := stageFlags(flags, files)
	if err != nil {
		return err
	}
	platform, err := host.platform(ctx)
	if err != nil {
		return err
	}
	if home == "" {
		home = host.StateHomes[0]
	}
	return host.runWorker(ctx, platform, home, inputs, append([]string{verb}, args...)...)
}

// runHostCommand runs a command that needs no VM state or staged files on a remote host.
func runHostCommand(ctx context.Context, hostName string, flags *flag.FlagSet, command ...string) error {
	host, err := configuredHost(hostName)
	if err != nil {
		return err
	}
	args, _, err := stageFlags(flags, nil)
	if err != nil {
		return err
	}
	platform, err := host.platform(ctx)
	if err != nil {
		return err
	}
	return host.runWorker(ctx, platform, host.StateHomes[0], nil, append(command, args...)...)
}

func lifecycle(ctx context.Context, action string, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		return handleLab(ctx, action, args)
	}
	flags, opts := labFlags(action)
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	if action == "down" && !opts.confirmed {
		return errors.New("down permanently deletes the VM and its storage. Pass --yes to confirm")
	}
	cleanup := action == "down" && os.Getenv("VM_STUDIO_REMOTE_WORKER") != "1"
	if !cleanup {
		if name, ok := strings.CutPrefix(args[0], "local/"); ok {
			return handleLab(ctx, action, append([]string{name}, args[1:]...))
		}
		if !strings.Contains(args[0], "/") {
			hosts, err := remoteHosts()
			if err != nil {
				return err
			}
			if len(hosts) == 0 {
				return handleLab(ctx, action, args)
			}
		}
	}
	row, err := resolveVM(ctx, args[0])
	if err != nil {
		if action == "down" && errors.Is(err, errVMNotFound) {
			return nil
		}
		return err
	}
	if opts.expectID != "" && row.ID != opts.expectID {
		return errors.New("VM identity changed. Refresh the inventory before retrying")
	}
	if cleanup && row.Backend != tartBackend {
		unlock, err := lockVMNetwork(row)
		if err != nil {
			return err
		}
		defer unlock()
		if err := cleanupVMNetwork(ctx, row); err != nil {
			return fmt.Errorf("could not release VM networking: %w", err)
		}
	}
	if row.remote == nil {
		return handleLab(ctx, action, append([]string{row.Name}, args[1:]...))
	}
	// Pin the VM identity across the SSH hop, including name-only invocations.
	if err := flags.Set("expect-id", row.ID); err != nil {
		return err
	}
	workerArgs, files, err := stageFlags(flags, map[string]bool{"vm-key-file": true, "luks-key-file": true})
	if err != nil {
		return err
	}
	platform, err := row.remote.platform(ctx)
	if err != nil {
		return err
	}
	return row.remote.runWorker(ctx, platform, filepath.Dir(row.stateDir), files, append([]string{action, "local/" + row.Name}, workerArgs...)...)
}

func execVM(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return handleLab(ctx, "exec", args)
	}
	if name, ok := strings.CutPrefix(args[0], "local/"); ok {
		return handleLab(ctx, "exec", append([]string{name}, args[1:]...))
	}
	if !strings.Contains(args[0], "/") {
		home, err := stateHome()
		if err != nil {
			return err
		}
		if instanceName.MatchString(args[0]) {
			if _, err := loadLab(filepath.Join(home, args[0])); !errors.Is(err, os.ErrNotExist) {
				return handleLab(ctx, "exec", args)
			}
		}
	}
	flags, opts := labFlags("exec")
	args, command := cutArgs(args)
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	if len(command) == 0 {
		return errors.New("provide a guest command after --")
	}
	row, err := resolveVM(ctx, args[0])
	if err != nil {
		return err
	}
	if opts.expectID != "" && row.ID != opts.expectID {
		return errors.New("VM identity changed. Refresh the inventory")
	}
	if row.remote == nil {
		return handleLab(ctx, "exec", append(append([]string{row.Name}, args[1:]...), append([]string{"--"}, command...)...))
	}
	if row.Status != "running" {
		return fmt.Errorf("guest is %s", row.Status)
	}
	m := machine{dir: row.stateDir, lab: row.lab, remote: row.remote}
	return stream(m.guest(ctx, command...), os.Stdin)
}

func cutArgs(args []string) (options, command []string) {
	for i, arg := range args {
		if arg == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}
