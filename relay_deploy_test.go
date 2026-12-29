package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeRelayServer installs fake ssh, docker, sudo, and ss executables on PATH
// so SSH+Docker relay operations run locally against an isolated fake remote
// HOME and fake Docker container registry without touching the network.
type fakeRelayEnv struct {
	root       string
	remoteHome string
	dockerDir  string
	dockerLog  string
	sudoLog    string
}

func setupFakeRelayServer(t *testing.T, traefikNetwork string) fakeRelayEnv {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	remoteHome := filepath.Join(root, "remote-home")
	dockerDir := filepath.Join(root, "docker-containers")
	for _, d := range []string{bin, remoteHome, dockerDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	env := fakeRelayEnv{
		root:       root,
		remoteHome: remoteHome,
		dockerDir:  dockerDir,
		dockerLog:  filepath.Join(root, "docker.log"),
		sudoLog:    filepath.Join(root, "sudo.log"),
	}

	// Fake ssh runs the remote command argument in a subshell with HOME=remoteHome.
	sshStub := `#!/bin/sh
set -eu
if [ "$1" = "-G" ]; then
    exit 1
fi
# The last argument is the remote command string.
for last; do :; done
HOME="$FAKE_RELAY_HOME" PATH="$FAKE_RELAY_BIN:$PATH" sh -c "$last"
`
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(sshStub), 0700); err != nil {
		t.Fatal(err)
	}

	// Fake sudo records invocation and executes the wrapped command.
	sudoStub := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$FAKE_SUDO_LOG"
if [ "$1" = "-n" ]; then shift; fi
exec "$@"
`
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte(sudoStub), 0700); err != nil {
		t.Fatal(err)
	}

	// Fake ss reports busy ports from FAKE_SS_OUTPUT.
	ssStub := `#!/bin/sh
printf '%s\n' "${FAKE_SS_OUTPUT:-}"
`
	if err := os.WriteFile(filepath.Join(bin, "ss"), []byte(ssStub), 0700); err != nil {
		t.Fatal(err)
	}

	// Fake docker persists container state files (status, relay_id, image, network)
	// inside FAKE_DOCKER_DIR and appends every call to FAKE_DOCKER_LOG.
	dockerStub := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$FAKE_DOCKER_LOG"
cmd="$1"
shift
case "$cmd" in
  version)
    printf '27.3.1\n'
    ;;
  ps)
    if [ -n "${FAKE_TRAEFIK_NET:-}" ]; then
      printf 'traefik\ttraefik:v3.2\n'
    fi
    ;;
  inspect)
    format=""
    target=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --type) shift 2 ;;
        --format) format="$2"; shift 2 ;;
        --) shift; target="$1"; break ;;
        *) target="$1"; shift ;;
      esac
    done
    if [ "$target" = "traefik" ] && [ -n "${FAKE_TRAEFIK_NET:-}" ]; then
      printf '%s\n' "$FAKE_TRAEFIK_NET"
      exit 0
    fi
    cdir="$FAKE_DOCKER_DIR/$target"
    if [ ! -d "$cdir" ]; then
      exit 1
    fi
    if [ -z "$format" ]; then
      printf '{}\n'
      exit 0
    fi
    printf '%s\t%s\t%s\n' "$(cat "$cdir/status")" "$(cat "$cdir/relay_id")" "$(cat "$cdir/image")"
    ;;
  run)
    name=""
    relay_id=""
    network=""
    image=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -d) shift ;;
        --name) name="$2"; shift 2 ;;
        --restart|--cpus|--memory|-p|-v) shift 2 ;;
        --network) network="$2"; shift 2 ;;
        --label)
          case "$2" in
            io.vm-studio.relay-id=*) relay_id="${2#io.vm-studio.relay-id=}" ;;
          esac
          shift 2
          ;;
        --server) shift 2 ;;
        -*) shift ;;
        *)
          if [ -z "$image" ]; then image="$1"; fi
          shift
          ;;
      esac
    done
    cdir="$FAKE_DOCKER_DIR/$name"
    mkdir -p "$cdir"
    printf 'running' > "$cdir/status"
    printf '%s' "$relay_id" > "$cdir/relay_id"
    printf '%s' "$image" > "$cdir/image"
    printf '%s' "$network" > "$cdir/network"
    printf 'container-%s\n' "$name"
    ;;
  rm)
    while [ $# -gt 0 ]; do
      case "$1" in
        -f|--force) shift ;;
        *) rm -rf "$FAKE_DOCKER_DIR/$1"; shift ;;
      esac
    done
    ;;
  *)
    exit 2
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(dockerStub), 0700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("FAKE_RELAY_HOME", remoteHome)
	t.Setenv("FAKE_RELAY_BIN", bin)
	t.Setenv("FAKE_DOCKER_DIR", dockerDir)
	t.Setenv("FAKE_DOCKER_LOG", env.dockerLog)
	t.Setenv("FAKE_SUDO_LOG", env.sudoLog)
	t.Setenv("FAKE_TRAEFIK_NET", traefikNetwork)
	t.Setenv("HOME", filepath.Join(root, "local-home"))
	if err := os.MkdirAll(filepath.Join(root, "local-home"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return env
}

func TestRelayHostCLISetShowCheckClear(t *testing.T) {
	useTestStore(t)
	setupFakeRelayServer(t, "proxy")

	if err := relayHostCommand(context.Background(), []string{
		"set", "ubuntu@203.0.113.10", "--port", "2200", "--sudo",
	}); err != nil {
		t.Fatalf("relay-host set failed: %v", err)
	}
	saved, err := readRelayHost()
	if err != nil {
		t.Fatal(err)
	}
	if saved.Target != "ubuntu@203.0.113.10" || saved.Port != 2200 || !saved.UseSudo || saved.PublicAddress != "203.0.113.10" {
		t.Fatalf("unexpected saved relay host: %+v", saved)
	}

	report := checkRelayHost(context.Background(), saved)
	if !report.Ready || report.DockerVersion != "27.3.1" || report.TraefikNetwork != "proxy" ||
		report.Checks["ssh"] != "ok" || report.Checks["docker"] != "ok" || report.Checks["ss"] != "ok" {
		t.Fatalf("unexpected relay host check report: %+v", report)
	}

	if err := relayHostCommand(context.Background(), []string{"clear"}); err != nil {
		t.Fatal(err)
	}
	cleared, err := readRelayHost()
	if err != nil || cleared.Target != "" {
		t.Fatalf("relay host was not cleared: %+v, %v", cleared, err)
	}
}

func TestDeployAndDeleteRelaySSHOnlyOverSSHDocker(t *testing.T) {
	useTestStore(t)
	t.Setenv("VM_STUDIO_HOME", t.TempDir())
	env := setupFakeRelayServer(t, "proxy")
	setTestRelayHost(t, relayHost{Target: "ubuntu@203.0.113.10", Port: 22, PublicAddress: "203.0.113.10"})

	ctx := context.Background()
	if err := deployRelay(ctx, []string{"--name", "dev-box", "--control-port", "2333", "--ssh-port", "2222"}); err != nil {
		t.Fatalf("deploy-relay SSH-only failed: %v", err)
	}

	// Verify server.toml on remote relay host has 0600 permissions and only SSH service.
	serverPath := filepath.Join(env.remoteHome, ".config", "vm-studio", "relays", "dev-box", "server.toml")
	info, err := os.Stat(serverPath)
	if err != nil {
		t.Fatalf("server.toml not written on relay host: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("server.toml permissions = %o, want 0600", info.Mode().Perm())
	}
	serverBytes, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	serverConf := string(serverBytes)
	for _, want := range []string{
		`bind_addr = "0.0.0.0:2333"`,
		`type = "noise"`,
		`[server.services.dev-box-ssh]`,
		`bind_addr = "0.0.0.0:2222"`,
	} {
		if !strings.Contains(serverConf, want) {
			t.Errorf("server.toml missing %q:\n%s", want, serverConf)
		}
	}
	if strings.Contains(serverConf, "-http]") || strings.Contains(serverConf, "-https]") {
		t.Fatalf("SSH-only server.toml included HTTP/HTTPS services:\n%s", serverConf)
	}

	// Verify docker run arguments: SSH-only must disable Traefik and skip --network.
	dockerCalls, err := os.ReadFile(env.dockerLog)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(dockerCalls)
	for _, want := range []string{
		"run -d --name vm-studio-relay-dev-box",
		"-p 2333:2333/tcp -p 2222:2222/tcp",
		"--label traefik.enable=false",
		"--label io.vm-studio.relay-name=dev-box",
		"--label io.vm-studio.relay-id=",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("docker log missing %q:\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "--network") {
		t.Fatalf("SSH-only relay attached to a Docker network:\n%s", calls)
	}

	// Verify client token and Noise public key were written locally with 0600.
	home, _ := stateHome()
	for _, f := range []string{"rathole.token", "noise.pub"} {
		st, err := os.Stat(filepath.Join(home, ".relays", "dev-box", f))
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("client file %s missing or wrong mode: %v", f, err)
		}
	}

	// Re-running deploy-relay with identical inputs is idempotent and does not re-launch docker run.
	beforeRuns := strings.Count(calls, "\nrun ") + func() int {
		if strings.HasPrefix(calls, "run ") {
			return 1
		}
		return 0
	}()
	if err := deployRelay(ctx, []string{"--name", "dev-box", "--control-port", "2333", "--ssh-port", "2222"}); err != nil {
		t.Fatalf("idempotent re-deploy failed: %v", err)
	}
	afterCalls, _ := os.ReadFile(env.dockerLog)
	afterRuns := strings.Count(string(afterCalls), "run -d --name vm-studio-relay-dev-box")
	if afterRuns != beforeRuns {
		t.Fatalf("idempotent re-deploy launched container again (%d vs %d)", afterRuns, beforeRuns)
	}

	// delete-relay removes container, server.toml, DB row, and local client files.
	if err := omitRelay(ctx, []string{"dev-box", "--yes"}); err != nil {
		t.Fatalf("delete-relay failed: %v", err)
	}
	if _, err := os.Stat(serverPath); !os.IsNotExist(err) {
		t.Fatalf("server.toml was not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.dockerDir, "vm-studio-relay-dev-box")); !os.IsNotExist(err) {
		t.Fatalf("relay container was not removed: %v", err)
	}
	if _, err := savedRelay("dev-box"); err == nil {
		t.Fatal("relay remained in SQLite after delete-relay")
	}
	if _, err := os.Stat(filepath.Join(home, ".relays", "dev-box")); !os.IsNotExist(err) {
		t.Fatal("local client files remained after delete-relay")
	}
}

func TestDeployRelayDomainAutoDetectsTraefikNetworkAndSudo(t *testing.T) {
	useTestStore(t)
	t.Setenv("VM_STUDIO_HOME", t.TempDir())
	env := setupFakeRelayServer(t, "traefik-net")
	setTestRelayHost(t, relayHost{Target: "ubuntu@203.0.113.10", Port: 22, UseSudo: true, PublicAddress: "203.0.113.10"})

	if err := deployRelay(context.Background(), []string{
		"--name", "web-vm", "--domain", "app.example.org", "--control-port", "2340", "--ssh-port", "2230",
	}); err != nil {
		t.Fatalf("domain deploy-relay failed: %v", err)
	}

	dockerCalls, err := os.ReadFile(env.dockerLog)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(dockerCalls)
	for _, want := range []string{
		"run -d --name vm-studio-relay-web-vm",
		"--network traefik-net",
		"--label traefik.enable=true",
		"traefik.tcp.routers.web-vm-https.rule=HostSNI(`app.example.org`)",
		"traefik.tcp.routers.web-vm-https.tls.passthrough=true",
		"traefik.tcp.routers.web-vm-wildcard-https.rule=HostSNIRegexp(`^[^.]+[.]app[.]example[.]org$`)",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("docker log missing %q:\n%s", want, calls)
		}
	}
	sudoBytes, err := os.ReadFile(env.sudoLog)
	if err != nil || !strings.Contains(string(sudoBytes), "docker run") {
		t.Fatalf("expected sudo -n docker to be used: %v, %q", err, string(sudoBytes))
	}

	serverBytes, err := os.ReadFile(filepath.Join(env.remoteHome, ".config", "vm-studio", "relays", "web-vm", "server.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"[server.services.web-vm-ssh]",
		"[server.services.web-vm-http]",
		"[server.services.web-vm-https]",
	} {
		if !strings.Contains(string(serverBytes), want) {
			t.Errorf("domain server.toml missing %q", want)
		}
	}
}

func TestRelayOwnershipProtectsForeignDockerContainer(t *testing.T) {
	useTestStore(t)
	t.Setenv("VM_STUDIO_HOME", t.TempDir())
	env := setupFakeRelayServer(t, "")
	setTestRelayHost(t, relayHost{Target: "ubuntu@203.0.113.10", Port: 22, PublicAddress: "203.0.113.10"})

	// Pre-create an unrelated container using the same name.
	foreign := filepath.Join(env.dockerDir, "vm-studio-relay-busy")
	if err := os.MkdirAll(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(foreign, "status"), []byte("running"), 0600)
	_ = os.WriteFile(filepath.Join(foreign, "relay_id"), []byte("some-other-owner"), 0600)
	_ = os.WriteFile(filepath.Join(foreign, "image"), []byte(relayImage), 0600)

	err := deployRelay(context.Background(), []string{"--name", "busy"})
	if err == nil || !strings.Contains(err.Error(), "different Docker container") {
		t.Fatalf("expected foreign container refusal on deploy, got: %v", err)
	}
	// delete-relay must also refuse to delete the foreign container.
	err = omitRelay(context.Background(), []string{"busy", "--yes"})
	if err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("expected foreign container refusal on delete, got: %v", err)
	}
	if _, statErr := os.Stat(foreign); statErr != nil {
		t.Fatal("foreign container was removed!")
	}
}

func TestAllocateRelayPortsParsesSSAndSkipsManagedRelays(t *testing.T) {
	useTestStore(t)
	setupFakeRelayServer(t, "")
	t.Setenv("FAKE_SS_OUTPUT", strings.Join([]string{
		"LISTEN 0 4096 0.0.0.0:2333 0.0.0.0:*",
		"LISTEN 0 4096 [::]:2222 [::]:*",
		"LISTEN 0 4096 127.0.0.1:80 0.0.0.0:*",
	}, "\n"))

	setup := relayDeployment{
		Name: "new-vm",
		Host: relayHost{Target: "ubuntu@203.0.113.10", Port: 22, PublicAddress: "203.0.113.10"},
	}
	existing := []managedRelay{
		{
			relayDeployment: relayDeployment{
				Name:        "old-vm",
				ControlPort: 2334,
				SSHPort:     2223,
				Host:        relayHost{Target: "ubuntu@203.0.113.10", PublicAddress: "203.0.113.10"},
			},
		},
	}
	if err := allocateRelayPorts(context.Background(), &setup, existing); err != nil {
		t.Fatalf("allocateRelayPorts failed: %v", err)
	}
	if setup.ControlPort != 2335 || setup.SSHPort != 2224 {
		t.Fatalf("allocated ports = (%d, %d), want (2335, 2224)", setup.ControlPort, setup.SSHPort)
	}

	// Ensure relayHost JSON round-trips cleanly without leaking internal fields.
	raw, err := json.Marshal(setup.Host)
	if err != nil {
		t.Fatal(err)
	}
	var decoded relayHost
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded.Target != setup.Host.Target {
		t.Fatalf("relayHost JSON round-trip failed: %+v, %v", decoded, err)
	}
}
