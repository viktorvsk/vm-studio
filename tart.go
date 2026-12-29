package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	tartBackend      = "tart"
	defaultTartImage = "ghcr.io/cirruslabs/macos-tahoe-xcode:26.5"
)

func selectRequestedBackend(requested, mode string) (string, error) {
	switch requested {
	case "":
		return selectBackend(mode)
	case tartBackend:
		if mode != "vm" || runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
			return "", errors.New("Tart needs an Apple Silicon macOS host and --mode vm")
		}
		return tartBackend, nil
	default:
		return "", fmt.Errorf("unknown backend %q; omit --backend for Ubuntu or use --backend tart", requested)
	}
}

func tartOptions(flags *flag.FlagSet, item lab, timeout time.Duration) (lab, error) {
	var unsupported []string
	diskSet := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "backend", "host", "name", "mode", "image", "cpu", "memory", "timeout":
		case "disk":
			diskSet = true
		default:
			unsupported = append(unsupported, "--"+f.Name)
		}
	})
	if len(unsupported) != 0 {
		return lab{}, fmt.Errorf("Tart does not support %s; use the image's guest account and configure credentials inside the VM", strings.Join(unsupported, ", "))
	}
	if item.Mode != "vm" {
		return lab{}, errors.New("Tart only supports --mode vm")
	}
	if !diskSet {
		item.Disk = 120
	}
	if item.CPU < 2 || item.CPU > 65535 || item.Memory < 4 || item.Memory > 65535 ||
		item.Disk < 8 || item.Disk > 65535 || timeout <= 0 {
		return lab{}, errors.New("invalid Tart VM resources or timeout; provide at least 2 vCPUs, 4 GiB RAM and an 8 GiB disk")
	}
	if item.Image == "" {
		item.Image = defaultTartImage
	}
	if strings.HasPrefix(item.Image, "-") || strings.ContainsAny(item.Image, " \t\r\n") {
		return lab{}, errors.New("provide a Tart OCI image reference or local image name")
	}
	item.Backend, item.User = tartBackend, ""
	item.DataDisk, item.SSHPort, item.HTTPPort, item.TLSPort = 0, 0, 0, 0
	return item, nil
}

func upTart(ctx context.Context, host string, flags *flag.FlagSet, item lab, timeout time.Duration) error {
	item, err := tartOptions(flags, item, timeout)
	if err != nil {
		return err
	}
	if host != "" && host != "local" {
		row, err := resolveVM(ctx, host+"/"+item.Name)
		if err != nil && !errors.Is(err, errVMNotFound) {
			return err
		}
		var home string
		if row.remote != nil {
			home = filepath.Dir(row.stateDir)
		}
		return runHostFlags(ctx, host, home, "up", flags, nil)
	}
	if _, err := selectRequestedBackend(tartBackend, item.Mode); err != nil {
		return err
	}
	if _, err := exec.LookPath("tart"); err != nil {
		return errors.New("Tart is required on the macOS host; install it with brew install cirruslabs/cli/tart")
	}
	return upLab(ctx, item, provisionInputs{}, timeout)
}

func (m machine) tartName() string {
	return "vm-studio-" + m.lab.Name + "-" + m.lab.ID
}

func (m machine) tart(ctx context.Context, args ...string) *exec.Cmd {
	if m.remote != nil {
		return m.remote.command(ctx, append([]string{"env", "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "tart"}, args...)...)
	}
	return exec.CommandContext(ctx, "tart", args...)
}

func (m machine) tartStatus(ctx context.Context) (string, error) {
	out, err := capture(m.tart(ctx, "list", "--source", "local", "--format", "json"))
	if err != nil {
		return "", err
	}
	var vms []struct{ Name, State string }
	if err := json.Unmarshal(out, &vms); err != nil {
		return "", fmt.Errorf("read Tart inventory: %w", err)
	}
	if vms == nil {
		return "", errors.New("Tart inventory returned no list")
	}
	for _, vm := range vms {
		if vm.Name == m.tartName() {
			switch state := strings.ToLower(vm.State); state {
			case "running", "stopped", "suspended":
				return state, nil
			default:
				return "", fmt.Errorf("unrecognized Tart state %q", state)
			}
		}
	}
	return "missing", nil
}

func (m machine) createTart(ctx context.Context) error {
	status, err := m.tartStatus(ctx)
	if err != nil {
		return err
	}
	if status == "missing" {
		clone := m.tart(ctx, "clone", m.lab.Image, m.tartName())
		clone.Env = append(os.Environ(), "TART_NO_AUTO_PRUNE=")
		if err := stream(clone, nil); err != nil {
			return err
		}
	}
	out, err := capture(m.tart(ctx, "get", m.tartName(), "--format", "json"))
	if err != nil {
		return err
	}
	var image struct {
		OS   string
		Disk int
	}
	if err := json.Unmarshal(out, &image); err != nil {
		return fmt.Errorf("read Tart VM configuration: %w", err)
	}
	if image.OS != "darwin" || image.Disk <= 0 {
		return errors.New("--image must be a macOS Tart VM image with a boot disk")
	}
	args := []string{"set", m.tartName(), "--cpu", strconv.Itoa(m.lab.CPU), "--memory", strconv.Itoa(m.lab.Memory * 1024)}
	if image.Disk < m.lab.Disk {
		args = append(args, "--disk-size", strconv.Itoa(m.lab.Disk))
	}
	if err := stream(m.tart(ctx, args...), nil); err != nil {
		return err
	}
	return m.startTart(ctx)
}

func (m machine) startTart(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	logPath := filepath.Join(m.dir, "tart.log")
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	// Tart runs in the foreground. Give it its own session and no SSH or
	// worker file descriptors so the VM survives the operator command.
	cmd := exec.Command("tart", "run", "--no-graphics", m.tartName())
	cmd.Dir, cmd.Stdout, cmd.Stderr = m.dir, log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return fmt.Errorf("Tart exited before the VM was running (%v); see %s", err, logPath)
		case <-ctx.Done():
			_ = cmd.Process.Kill()
			return fmt.Errorf("waiting for Tart to start: %w; see %s", ctx.Err(), logPath)
		case <-ticker.C:
			probe, stop := context.WithTimeout(ctx, 3*time.Second)
			status, err := m.tartStatus(probe)
			stop()
			if err == nil && status == "running" {
				return nil
			}
		}
	}
}

func (m machine) stopTart(ctx context.Context, status string) error {
	if status == "running" {
		return stream(m.tart(ctx, "stop", m.tartName()), nil)
	}
	return nil
}

func (m machine) waitTartAgent(ctx context.Context) error {
	if err := m.waitBounded(ctx, guestStartWaitLimit); err != nil {
		return fmt.Errorf("Tart guest agent did not become ready; use a prepared macOS image with auto-login and the guest agent: %w", err)
	}
	return nil
}

func (m machine) provisionTart(ctx context.Context) error {
	if err := m.waitTartAgent(ctx); err != nil {
		return err
	}
	for _, command := range [][]string{
		{"/usr/bin/xcodebuild", "-checkFirstLaunchStatus"},
		{"/usr/bin/xcodebuild", "-version"},
		{"/usr/bin/xcrun", "--sdk", "iphoneos", "--show-sdk-version"},
		{"/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"},
	} {
		if _, err := capture(m.guest(ctx, command...)); err != nil {
			return fmt.Errorf("Tart image must have Xcode configured with iOS and macOS SDKs (%s): %w", strings.Join(command, " "), err)
		}
	}
	return nil
}

func (m machine) tartIP(ctx context.Context) (string, error) {
	out, err := capture(m.tart(ctx, "ip", m.tartName()))
	if err != nil {
		return "", err
	}
	address := net.ParseIP(strings.TrimSpace(string(out)))
	if address == nil {
		return "", errors.New("Tart has no guest IP yet")
	}
	return address.String(), nil
}
