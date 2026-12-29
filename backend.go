package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

const limaName = "lab"

type machine struct {
	dir    string
	lab    lab
	remote *remoteHost
}

func selectBackend(mode string) (string, error) {
	if mode != "vm" && mode != "container" {
		return "", errors.New("mode must be vm or container")
	}
	switch runtime.GOOS {
	case "linux":
		return "incus", nil
	case "darwin":
		if runtime.GOARCH == "arm64" && mode == "vm" {
			return "lima", nil
		}
	}
	return "", errors.New("supported hosts are Linux with Incus or Apple Silicon macOS with Lima in VM mode")
}

type hostReadiness struct {
	OS      string            `json:"os"`
	Arch    string            `json:"arch"`
	Backend string            `json:"backend"`
	CPUs    int               `json:"logical_cpus"`
	Checks  map[string]string `json:"checks"`
	Tools   map[string]string `json:"tools,omitempty"`
	// Storage is the Incus pool that up uses for new machines.
	Storage *storagePoolInfo `json:"storage,omitempty"`
	// Notes are hints that do not make the host unready.
	Notes []string `json:"notes,omitempty"`
	Ready bool     `json:"ready"`
}

func check(ctx context.Context, backend, mode string) error {
	report := hostReport(ctx, backend, mode)
	if err := printJSON(report); err != nil {
		return err
	}
	if !report.Ready {
		return errors.New("host prerequisites are incomplete")
	}
	return nil
}

func hostReport(ctx context.Context, backend, mode string) hostReadiness {
	report := hostReadiness{OS: runtime.GOOS, Arch: runtime.GOARCH, Backend: backend,
		CPUs: runtime.NumCPU(), Checks: make(map[string]string), Tools: make(map[string]string), Ready: true}
	record := func(name string, err error) {
		report.Checks[name] = "ok"
		if err != nil {
			report.Checks[name] = err.Error()
			report.Ready = false
		}
	}
	_, err := exec.LookPath("ssh")
	record("ssh", err)
	if backend == "lima" || backend == tartBackend {
		command := "limactl"
		if backend == tartBackend {
			command = "tart"
		}
		version, err := capture(exec.CommandContext(ctx, command, "--version"))
		record(command, err)
		if err == nil {
			report.Tools[backend] = strings.TrimSpace(string(version))
			if backend == tartBackend {
				_, err := capture(exec.CommandContext(ctx, "tart", "exec", "--help"))
				record("tart_guest_exec", err)
			}
		}
		if backend == "lima" {
			report.Tools["colima"] = "Not installed (optional)"
			if _, err := exec.LookPath("colima"); err == nil {
				report.Tools["colima"] = "Installed (optional)"
			}
		}
		support, err := capture(exec.CommandContext(ctx, "/usr/sbin/sysctl", "-n", "kern.hv_support"))
		if err == nil && strings.TrimSpace(string(support)) != "1" {
			err = errors.New("hardware virtualization unavailable")
		}
		record("virtualization", err)
	} else {
		if mode == "vm" {
			info, err := os.Stat("/dev/kvm")
			if err == nil && info.Mode()&os.ModeCharDevice == 0 {
				err = errors.New("/dev/kvm is not a character device")
			}
			record("kvm", err)
		}
		project := os.Getenv("INCUS_PROJECT")
		_, err := capture(incus(ctx, project, "list", "local:", "--format=json"))
		record("incus_daemon", err)
		pools, err := storagePools(ctx)
		record("incus_storage", err)
		// up prefers the pool made by storage create over the profile's own.
		use := storagePool
		profiles, err := capture(incus(ctx, project, "profile", "list", "local:", "name=default", "--format=json"))
		if err == nil {
			var configs []struct {
				Devices map[string]map[string]string
			}
			if err = json.Unmarshal(profiles, &configs); err == nil {
				var root string
				var network bool
				if len(configs) == 1 {
					for _, device := range configs[0].Devices {
						if device["type"] == "disk" && device["path"] == "/" && device["pool"] != "" {
							root = device["pool"]
						}
						network = network || device["type"] == "nic"
					}
				}
				if pools[use] == nil {
					use = root
				}
				if use == "" || !network {
					err = errors.New("default Incus profile needs a network device and, unless vm-studio storage create made a pool, a root disk")
				}
			}
		}
		record("incus_default_profile", err)
		if pool := pools[use]; pool != nil {
			// The sizes are extra detail. The report is useful without them.
			_ = pool.measure(ctx)
			report.Storage = pool
			if pool.Driver == "dir" {
				report.Notes = append(report.Notes, fmt.Sprintf("Storage pool %s uses the dir driver, so every machine stores a full copy of its image. Run vm-studio storage create --size GiB to let machines share one copy.", pool.Name))
			}
		}
	}
	return report
}

func incus(ctx context.Context, project string, args ...string) *exec.Cmd {
	if project == "" {
		project = "default"
	}
	return exec.CommandContext(ctx, "incus", append([]string{"--project", project}, args...)...)
}

func (m machine) incus(ctx context.Context, args ...string) *exec.Cmd {
	return incus(ctx, m.lab.IncusProject, args...)
}

func (m machine) lima(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "limactl", args...)
	cmd.Env = append(os.Environ(), "LIMA_HOME="+filepath.Join(m.dir, "vm"))
	return cmd
}

func (m machine) create(ctx context.Context, key []byte) error {
	if m.lab.Backend == tartBackend {
		return m.createTart(ctx)
	}
	if m.lab.Backend == "lima" {
		if err := os.MkdirAll(filepath.Join(m.dir, "vm"), 0700); err != nil {
			return err
		}
		if m.lab.VMKey {
			if _, err := os.Stat(m.imagePath()); errors.Is(err, os.ErrNotExist) {
				size := strconv.Itoa(m.lab.Disk+20) + "g"
				cmd := exec.CommandContext(ctx, "/usr/bin/hdiutil", "create", "-quiet", "-type", "SPARSEBUNDLE",
					"-fs", "APFS", "-volname", m.lab.Name, "-size", size, "-encryption", "AES-256",
					"-stdinpass", m.imagePath())
				if err := stream(cmd, diskPassword(key)); err != nil {
					return err
				}
			} else if err != nil {
				return err
			}
			mounted, err := m.mounted()
			if err != nil {
				return err
			}
			if !mounted {
				if err := m.attach(ctx, key); err != nil {
					return err
				}
			}
		}
		return stream(m.lima(ctx, "start", "--tty=false", "--plain", "--vm-type=vz", "--name="+limaName,
			"--cpus="+strconv.Itoa(m.lab.CPU), "--memory="+strconv.Itoa(m.lab.Memory),
			"--disk="+strconv.Itoa(m.lab.Disk), "--set=.ssh.loadDotSSHPubKeys = false", m.lab.Image), nil)
	}
	image := m.lab.Image
	if m.lab.BaseImage != "" {
		image = "local:" + m.lab.BaseImage
	}
	return stream(m.incus(ctx, m.incusLaunch(image, "user.vm-studio-id="+m.lab.ID, true)...), nil)
}

// incusLaunch lists the arguments that start this guest from an image. The
// owner setting marks the instance as made by vm-studio.
func (m machine) incusLaunch(image, owner string, rootSize bool) []string {
	args := []string{"launch", image, "local:" + m.lab.Name,
		"-c", owner,
		"-c", "limits.cpu=" + strconv.Itoa(m.lab.CPU),
		"-c", fmt.Sprintf("limits.memory=%dGiB", m.lab.Memory)}
	if rootSize {
		args = append(args, "-d", fmt.Sprintf("root,size=%dGiB", m.lab.Disk))
	}
	if m.lab.StoragePool != "" {
		args = append(args, "--storage", m.lab.StoragePool)
	}
	if m.lab.Mode == "vm" {
		return append(args, "--vm")
	}
	return append(args, "-c", "security.nesting=true")
}

// launch creates the guest. On Incus it first settles which storage pool and
// base image the guest uses and records both with the VM.
func (m *machine) launch(ctx context.Context, p provisionInputs) error {
	if m.lab.Backend == "incus" {
		if err := m.chooseStoragePool(ctx); err != nil {
			return err
		}
		var err error
		if m.lab.BaseImage, err = m.ensureBase(ctx, p); err != nil {
			return fmt.Errorf("prepare the base image: %w", err)
		}
		if err := saveLab(m.dir, m.lab); err != nil {
			return err
		}
	}
	return m.create(ctx, p.vmKey)
}

func diskPassword(key []byte) *bytes.Reader {
	return bytes.NewReader(append(append([]byte(nil), key...), 0))
}

func (m machine) imagePath() string {
	return filepath.Join(m.dir, "disk.sparsebundle")
}

func (m machine) mounted() (bool, error) {
	root, err := os.Stat(m.dir)
	if err != nil {
		return false, err
	}
	volume, err := os.Stat(filepath.Join(m.dir, "vm"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return root.Sys().(*syscall.Stat_t).Dev != volume.Sys().(*syscall.Stat_t).Dev, nil
}

func (m machine) attach(ctx context.Context, key []byte) error {
	if len(key) == 0 {
		return errors.New("provide --vm-key-file to mount encrypted VM storage")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/hdiutil", "attach", "-quiet", "-nobrowse", "-owners", "off",
		"-stdinpass", "-mountpoint", filepath.Join(m.dir, "vm"), m.imagePath())
	if err := stream(cmd, diskPassword(key)); err != nil {
		return err
	}
	mounted, err := m.mounted()
	if err == nil && !mounted {
		return errors.New("encrypted image did not mount at the VM directory")
	}
	return err
}

func (m machine) status(ctx context.Context) (string, error) {
	if m.lab.Backend == tartBackend {
		return m.tartStatus(ctx)
	}
	if m.lab.Backend == "lima" {
		if m.lab.VMKey {
			mounted, err := m.mounted()
			if err != nil || !mounted {
				return "locked", err
			}
		}
		if _, err := os.Stat(filepath.Join(m.dir, "vm", limaName, "lima.yaml")); errors.Is(err, os.ErrNotExist) {
			return "missing", nil
		} else if err != nil {
			return "", err
		}
		out, err := capture(m.lima(ctx, "list", "--format={{.Status}}", limaName))
		return strings.ToLower(strings.TrimSpace(string(out))), err
	}
	target, err := m.incusInstance(ctx)
	return strings.ToLower(target.Status), err
}

type incusInstance struct {
	Name   string
	Status string
	Config map[string]string
}

func (m machine) incusInstance(ctx context.Context) (incusInstance, error) {
	out, err := capture(m.incus(ctx, "list", "local:", "name="+m.lab.Name, "--format=json"))
	if err != nil {
		return incusInstance{}, err
	}
	var items []incusInstance
	if err := json.Unmarshal(out, &items); err != nil {
		return incusInstance{}, err
	}
	for _, item := range items {
		if item.Name != m.lab.Name {
			continue
		}
		if item.Config["user.vm-studio-id"] != m.lab.ID {
			return incusInstance{}, fmt.Errorf("Incus instance %q belongs to another VM or operator", item.Name)
		}
		return item, nil
	}
	return incusInstance{Status: "missing"}, nil
}

func (m machine) start(ctx context.Context, key []byte) error {
	status, err := m.status(ctx)
	if err != nil {
		return err
	}
	if status == "locked" {
		if err := m.attach(ctx, key); err != nil {
			return err
		}
		status, err = m.status(ctx)
		if err != nil {
			return err
		}
	}
	if status == "missing" {
		return errors.New("there is no guest to start")
	}
	if m.lab.Backend == tartBackend {
		if status != "running" {
			if err := m.startTart(ctx); err != nil {
				return err
			}
		}
		if m.lab.Ready {
			return m.waitTartAgent(ctx)
		}
		return nil
	}
	if m.lab.Backend == "lima" {
		if status == "running" {
			return nil
		}
		return stream(m.lima(ctx, "start", "--tty=false", limaName), nil)
	}
	if status != "running" {
		if err := stream(m.incus(ctx, "start", "local:"+m.lab.Name), nil); err != nil {
			return err
		}
	}
	// The guest agent comes up a little after the instance does.
	if err := m.waitBounded(ctx, guestStartWaitLimit); err != nil {
		return fmt.Errorf("%s was started but did not answer within %s; check it with vm-studio describe or vm-studio exec: %w", m.lab.Name, guestStartWaitLimit, err)
	}
	return nil
}

func (m machine) stop(ctx context.Context) error {
	status, err := m.status(ctx)
	if err != nil {
		return err
	}
	if status == "locked" {
		return nil
	}
	if m.lab.Backend == tartBackend {
		return m.stopTart(ctx, status)
	}
	if m.lab.Backend == "lima" {
		if status != "missing" && status != "stopped" {
			if err := stream(m.lima(ctx, "stop", limaName), nil); err != nil {
				return err
			}
		}
		if m.lab.VMKey {
			return stream(exec.CommandContext(ctx, "/usr/bin/hdiutil", "detach", "-quiet", filepath.Join(m.dir, "vm")), nil)
		}
	} else if status != "missing" && status != "stopped" {
		return m.stopIncus(ctx, m.status)
	}
	return nil
}

// Stopping an Incus machine never waits without a limit: each request for a
// clean shutdown is bounded, requests repeat until incusStopWait has passed,
// and a machine that is still up then is powered off.
const (
	incusStopAttempt = 60 * time.Second
	incusStopWait    = 5 * time.Minute
)

// incusStopWaitLimit and incusStopPause are variables so that tests can shorten them.
var (
	incusStopWaitLimit = incusStopWait
	incusStopPause     = 2 * time.Second
)

// stopIncus asks the machine to shut down, asks again while it is still
// running, and powers it off once incusStopWaitLimit has passed. A stopped or
// missing machine needs no command. state reads the machine's status.
func (m machine) stopIncus(ctx context.Context, state func(context.Context) (string, error)) error {
	status, err := state(ctx)
	if err != nil {
		return err
	}
	if status == "missing" || status == "stopped" {
		return nil
	}
	bounded, cancel := context.WithTimeout(ctx, incusStopWaitLimit)
	defer cancel()
	for {
		// The command itself is bounded too, a little beyond the shutdown request.
		attempt, release := context.WithTimeout(bounded, incusStopAttempt+15*time.Second)
		// A failed attempt's output is kept in the error, not shown: it only matters if the stop fails in the end.
		_, err = capture(m.incus(attempt, "stop", "--timeout", strconv.Itoa(int(incusStopAttempt/time.Second)), "local:"+m.lab.Name))
		release()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		if status, serr := state(ctx); serr == nil && (status == "stopped" || status == "missing") {
			return nil
		}
		if bounded.Err() != nil {
			break
		}
		select {
		case <-bounded.Done():
		case <-time.After(incusStopPause):
		}
	}
	fmt.Fprintf(os.Stderr, "%s did not shut down cleanly within %s and was powered off\n", m.lab.Name, incusStopWaitLimit)
	_, err = capture(m.incus(ctx, "stop", "--force", "local:"+m.lab.Name))
	return err
}

func (m machine) remove(ctx context.Context) error {
	if m.lab.Backend == "lima" && m.lab.VMKey {
		return m.stop(ctx)
	}
	status, err := m.status(ctx)
	if err != nil || status == "missing" {
		return err
	}
	if m.lab.Backend == tartBackend {
		if err := m.stopTart(ctx, status); err != nil {
			return err
		}
		return stream(m.tart(ctx, "delete", m.tartName()), nil)
	}
	if m.lab.Backend == "lima" {
		return stream(m.lima(ctx, "delete", "--force", limaName), nil)
	}
	return stream(m.incus(ctx, "delete", "--force", "local:"+m.lab.Name), nil)
}

func (m machine) guest(ctx context.Context, args ...string) *exec.Cmd {
	if m.lab.Backend == tartBackend {
		return m.tart(ctx, append([]string{"exec", "-i", m.tartName()}, args...)...)
	}
	if m.lab.Backend == "lima" {
		command := append([]string{"shell", "--workdir=/", "--", limaName, "sudo", "-n", "--"}, args...)
		if m.remote != nil {
			return m.remote.command(ctx, append([]string{"env", "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LIMA_HOME=" + filepath.Join(m.dir, "vm"), "limactl"}, command...)...)
		}
		return m.lima(ctx, command...)
	}
	command := append([]string{"exec", "local:" + m.lab.Name, "--force-noninteractive", "--"}, args...)
	if m.remote != nil {
		project := m.lab.IncusProject
		if project == "" {
			project = "default"
		}
		return m.remote.command(ctx, append([]string{"incus", "--project", project}, command...)...)
	}
	return m.incus(ctx, command...)
}

// guestStartWait bounds how long start waits for a guest to answer.
const guestStartWait = 5 * time.Minute

// guestStartWaitLimit is the limit in effect; a variable so that tests can shorten it.
var guestStartWaitLimit = guestStartWait

// guestProbeInterval is the pause between guest probes.
var guestProbeInterval = 2 * time.Second

// waitBounded waits for the guest to answer, for at most limit and no longer
// than the caller's own deadline allows.
func (m machine) waitBounded(ctx context.Context, limit time.Duration) error {
	bounded, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return m.waitForGuest(bounded)
}

func (m machine) waitForGuest(ctx context.Context) error {
	var err error
	for ctx.Err() == nil {
		probe, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err = capture(m.guest(probe, "true"))
		cancel()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(guestProbeInterval):
		}
	}
	return fmt.Errorf("waiting for guest management connection: %w (%v)", ctx.Err(), err)
}

func (m machine) requireRunning(ctx context.Context) error {
	status, err := m.status(ctx)
	if err != nil {
		return err
	}
	if status != "running" {
		return fmt.Errorf("guest is %s", status)
	}
	return nil
}

func (m machine) ssh(ctx context.Context, identity, user, relayHost string, port int, viaRelay bool, remote []string) error {
	if m.lab.Backend == tartBackend {
		return errors.New("use vm-studio exec to run commands in a Tart guest, or configure SSH inside the image")
	}
	if user == "" {
		user = m.lab.User
	}
	if !userName.MatchString(user) {
		return errors.New("invalid SSH user")
	}
	var address string
	switch {
	case viaRelay:
		if m.lab.Relay == "" {
			return errors.New("there is no Rathole relay configured")
		}
		address = relayHost
		if address == "" {
			address, _, _ = net.SplitHostPort(m.lab.Relay)
		}
		if port == 0 {
			port = m.lab.SSHPort
		}
	case relayHost != "":
		return errors.New("--rathole-host requires --via-rathole")
	default:
		if err := m.requireRunning(ctx); err != nil {
			return err
		}
		if m.lab.Backend == "lima" {
			data, err := capture(m.lima(ctx, "list", "--format={{.SSHLocalPort}}", limaName))
			if err != nil {
				return err
			}
			address = "127.0.0.1"
			if port == 0 {
				port, _ = strconv.Atoi(strings.TrimSpace(string(data)))
			}
		} else {
			var err error
			address, err = m.guestIP(ctx)
			if err != nil {
				return err
			}
			if port == 0 {
				port = 22
			}
		}
	}
	if address == "" || !validPort(strconv.Itoa(port)) || strings.HasPrefix(address, "-") ||
		strings.ContainsAny(address, " \t\r\n/@") {
		return errors.New("no valid SSH target available")
	}
	knownHosts := filepath.Join(m.dir, "known_hosts")
	if _, err := os.Stat(knownHosts); err != nil {
		return fmt.Errorf("guest SSH host key unavailable: %w", err)
	}
	args := []string{"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "HostKeyAlias=" + m.lab.Name, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "UpdateHostKeys=no", "-p", strconv.Itoa(port)}
	if identity != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", localPath(identity))
	}
	args = append(args, user+"@"+address)
	if len(remote) > 0 {
		for i, arg := range remote {
			remote[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
		}
		args = append(args, strings.Join(remote, " "))
	}
	return stream(exec.CommandContext(ctx, "ssh", args...), os.Stdin)
}

func (m machine) guestIP(ctx context.Context) (string, error) {
	if m.lab.Backend == tartBackend {
		return m.tartIP(ctx)
	}
	out, err := capture(m.guest(ctx, "ip", "-4", "route", "get", "1.1.1.1"))
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	for i, field := range fields[:max(0, len(fields)-1)] {
		if field == "src" && net.ParseIP(fields[i+1]).To4() != nil {
			return fields[i+1], nil
		}
	}
	return "", errors.New("guest has no IPv4 route")
}
