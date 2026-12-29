package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReusedGuestIdentityMatchesLocalPublicKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	useTestStore(t)
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(dir, "company_key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", identity).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	key, err := readSSHPublicKeyFile(identity + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(identity+".pub", 0644); err != nil {
		t.Fatal(err)
	}
	if got := guestIdentity(sshKeyDigest(key)); got != identity {
		t.Fatalf("selected %q, want %q", got, identity)
	}
	flags := flag.NewFlagSet("up", flag.ContinueOnError)
	flags.String("ssh-pub-key", "", "")
	if err := flags.Set("ssh-pub-key", identity); err != nil {
		t.Fatal(err)
	}
	_, inputs, err := stageFlags(flags, map[string]bool{"ssh-pub-key": false})
	if err == nil || len(inputs) != 0 {
		t.Fatal("the remote worker must only receive public SSH keys")
	}
}

func TestCloudInitDefaultsCanBeOverriddenAndReset(t *testing.T) {
	useTestStore(t)
	data, custom, err := configuredCloudInit()
	if err != nil || custom || !bytes.Equal(data, defaultCloudInit) {
		t.Fatal("expected bundled cloud config")
	}
	if _, err := parseCloudInit(data); err != nil {
		t.Fatal(err)
	}
	override := []byte("#cloud-config\ntimezone: Europe/Warsaw\npackages: [git]\n")
	if err := saveCloudInit(override, false); err != nil {
		t.Fatal(err)
	}
	if err := saveCloudInit([]byte("#cloud-config\nusers: []\n"), false); err == nil {
		t.Fatal("expected the settings editor to reject unsupported boot keys")
	}
	data, custom, err = configuredCloudInit()
	if err != nil || !custom || !bytes.Equal(data, override) {
		t.Fatal("an invalid edit should leave the existing override in place")
	}
	if err := saveCloudInit(nil, true); err != nil {
		t.Fatal(err)
	}
	data, custom, err = configuredCloudInit()
	if err != nil || custom || !bytes.Equal(data, defaultCloudInit) {
		t.Fatal("reset did not restore the bundled config")
	}
}

func TestCloudInitReloadsDockerOnlyWhenItsUnitExists(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VM_STUDIO_TEST_CALLS", log)
	const lima = `#!/bin/sh
shift 7
case "$1 $2" in
    'sh -c') cat >/dev/null ;;
    'systemctl show') printf '%s\n' "$VM_STUDIO_TEST_DOCKER_STATE" ;;
    'systemctl try-restart')
        printf '%s\n' "$3" >> "$VM_STUDIO_TEST_CALLS"
        if [ "$3" = docker.service ] && [ "$VM_STUDIO_TEST_DOCKER_STATE" = not-found ]; then
            exit 5
        fi ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "limactl"), []byte(lima), 0700); err != nil {
		t.Fatal(err)
	}
	m := machine{dir: dir, lab: lab{Backend: "lima"}}
	for _, state := range []string{"not-found", "loaded"} {
		t.Setenv("VM_STUDIO_TEST_DOCKER_STATE", state)
		if err := os.WriteFile(log, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := m.applyCloudInit(context.Background(), defaultCloudInit); err != nil {
			t.Fatal(err)
		}
		calls, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		want := "systemd-journald.service\n"
		if state == "loaded" {
			want = "docker.service\n" + want
		}
		if string(calls) != want {
			t.Fatalf("Docker unit %s: restarted %q, want %q", state, calls, want)
		}
	}
}

func TestSSHHandoffExportsOnlyRequestedLocalKey(t *testing.T) {
	root := t.TempDir()
	useTestStore(t)
	t.Setenv("VM_STUDIO_HOME", filepath.Join(root, "lab"))
	publicFile, err := generateGuestSSHKey(context.Background(), "guest")
	if err != nil {
		t.Fatal(err)
	}
	rawPublic, err := os.ReadFile(publicFile)
	if err != nil {
		t.Fatal(err)
	}
	key, err := sshPublicKey(rawPublic)
	if err != nil {
		t.Fatal(err)
	}
	vm := lab{Name: "guest", ID: "expected-id", User: "labuser", Backend: "lima", Ready: true,
		SSHKeyID: sshKeyDigest(key), Relay: "relay.example.org:2333", SSHPort: 2222}
	if managedGuestIdentity(vm.SSHKeyID) == "" {
		t.Fatal("no local private key for generated guest")
	}
	dir := filepath.Join(root, "lab", vm.Name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveLab(dir, vm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "known_hosts"), append([]byte("guest "), key...), 0600); err != nil {
		t.Fatal(err)
	}

	console := vmConsole{}
	handler, err := console.handler("127.0.0.1:7742")
	if err != nil {
		t.Fatal(err)
	}
	call := func(origin, id string, includeKey bool) *httptest.ResponseRecorder {
		payload, err := json.Marshal(map[string]any{"host": "local", "name": "guest", "vm_id": id, "include_key": includeKey})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7742/api/ssh-handoff", bytes.NewReader(payload))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	const local = "http://127.0.0.1:7742"
	if result := call("http://different.example.org", vm.ID, true); result.Code != http.StatusForbidden {
		t.Fatalf("cross-origin key request got HTTP %d", result.Code)
	}
	if result := call(local, "old-id", true); result.Code != http.StatusConflict {
		t.Fatalf("stale VM key request got HTTP %d", result.Code)
	}
	for _, export := range []bool{false, true} {
		result := call(local, vm.ID, export)
		var data sshHandoff
		if result.Code != http.StatusOK || json.Unmarshal(result.Body.Bytes(), &data) != nil ||
			data.User != "labuser" || data.Relay == nil || data.Relay.Host != "relay.example.org" || data.Relay.Port != 2222 ||
			!strings.HasPrefix(data.Fingerprint, "SHA256:") || strings.Contains(data.PrivateKey, "BEGIN OPENSSH PRIVATE KEY") != export ||
			result.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unexpected SSH handoff")
		}
	}
}

func TestSSHHandoffSeparatesGuestForwardAndPublicSSH(t *testing.T) {
	vm := inventoryRow{
		lab: lab{User: "labuser", Backend: "lima", Relay: "relay.example.org:2333", SSHPort: 2228},
		IP:  "192.168.5.15", SSHHost: "127.0.0.1", GuestSSHPort: 62918,
	}
	info := handoffForVM(vm)
	if info.Direct == nil || *info.Direct != (sshEndpoint{Host: "192.168.5.15", Port: 22}) {
		t.Fatal("expected a private guest endpoint on port 22")
	}
	if info.HostForward == nil || *info.HostForward != (sshEndpoint{Host: "127.0.0.1", Port: 62918}) {
		t.Fatal("expected the Lima forward and its own SSH port")
	}
	if info.Relay == nil || *info.Relay != (sshEndpoint{Host: "relay.example.org", Port: 2228}) {
		t.Fatal("expected the relay SSH port, not the Rathole control port")
	}
	if public := publicSSHForVM(vm); public == nil || public.Command != "ssh -p 2228 labuser@relay.example.org" {
		t.Fatalf("unexpected public SSH connection: %+v", public)
	}
	for _, privateRelay := range []string{"", "192.168.5.10:2333"} {
		vm.Relay = privateRelay
		if public := publicSSHForVM(vm); public != nil {
			t.Fatalf("private address offered as public SSH: %+v", public)
		}
	}
	vm.IP, vm.Backend, vm.Relay = "8.8.8.8", "incus", ""
	info = handoffForVM(vm)
	if info.Direct == nil || !info.Direct.Public || info.HostForward != nil || info.Relay != nil {
		t.Fatal("expected a direct public endpoint without a Lima forward or relay")
	}
	if public := publicSSHForVM(vm); public == nil || public.Command != "ssh -p 22 labuser@8.8.8.8" {
		t.Fatalf("unexpected direct SSH connection: %+v", public)
	}
}

func TestBootstrapScriptIsValidShell(t *testing.T) {
	if out, err := exec.Command("bash", "-n", "guest/bootstrap.sh").CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v\n%s", err, out)
	}
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Log("shellcheck is not installed; checked the syntax only")
		return
	}
	if out, err := exec.Command("shellcheck", "guest/bootstrap.sh").CombinedOutput(); err != nil {
		t.Fatalf("shellcheck: %v\n%s", err, out)
	}
}
