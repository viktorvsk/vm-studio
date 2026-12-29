package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generateTestKey(t *testing.T, path string) (private, public []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	private, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	public, err = os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

func writeTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func captureStdout(t *testing.T, run func() error) (string, error) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = write
	done := make(chan []byte)
	go func() {
		data, _ := io.ReadAll(read)
		done <- data
	}()
	runErr := run()
	os.Stdout = saved
	_ = write.Close()
	return string(<-done), runErr
}

// legacyLayout writes a file layout with every kind of record and
// returns the secrets that must never appear in output.
func legacyLayout(t *testing.T, root string) (args []string, secrets []string) {
	t.Helper()
	config, state, sshDir := filepath.Join(root, "config"), filepath.Join(root, "state"), filepath.Join(root, "ssh")
	hostKey, _ := generateTestKey(t, filepath.Join(sshDir, "host_key"))
	guestKey, _ := generateTestKey(t, filepath.Join(root, "keys", "guest"))
	relayKey, _ := generateTestKey(t, filepath.Join(sshDir, "relay_key"))
	_, serverPublic := generateTestKey(t, filepath.Join(root, "server", "ssh_host_ed25519_key"))
	known := "[compute.example.org]:2200 " + strings.TrimSpace(strings.Join(strings.Fields(string(serverPublic))[:2], " ")) + "\n" +
		"relay.example.org " + strings.Join(strings.Fields(string(serverPublic))[:2], " ") + "\n"
	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(known), 0600); err != nil {
		t.Fatal(err)
	}
	writeTestJSON(t, filepath.Join(config, "hosts.json"), []remoteHost{{
		Name: "compute", Target: "operator@compute.example.org", Port: 2200, Identity: "~/.ssh/host_key",
		StateHomes: []string{"/srv/labs"}, Sudo: true,
		GuestIdentities: map[string]string{"dev": filepath.Join(root, "keys", "guest")},
	}})
	writeTestJSON(t, filepath.Join(config, "relay-host.json"), relayHost{
		Target: "ubuntu@relay.example.org", Port: 22, Identity: "~/.ssh/relay_key",
		PublicAddress: "relay.example.org", TraefikNetwork: "proxy",
	})
	if err := os.WriteFile(filepath.Join(config, "cloud-init.yml"), []byte("#cloud-config\ntimezone: UTC\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, savedPublic := generateTestKey(t, filepath.Join(root, "saved", "laptop"))
	if err := os.MkdirAll(filepath.Join(config, "ssh-public-keys"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config, "ssh-public-keys", "laptop.pub"), savedPublic, 0600); err != nil {
		t.Fatal(err)
	}
	managedPrivate, managedPublic := generateTestKey(t, filepath.Join(root, "managed", "id_ed25519"))
	key, _ := sshPublicKey(managedPublic)
	managedDir := filepath.Join(config, "guest-keys", sshKeyDigest(key))
	if err := os.MkdirAll(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"id_ed25519": managedPrivate, "id_ed25519.pub": managedPublic} {
		if err := os.WriteFile(filepath.Join(managedDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	const dnsSecret = "fixture-dns-secret"
	writeTestJSON(t, filepath.Join(config, "dns", "profiles", "zone.json"), dnsProfile{
		dnsProfileInfo: dnsProfileInfo{Name: "zone", Provider: "digitalocean", Zone: "example.org"},
		Env:            map[string]string{"DO_AUTH_TOKEN": dnsSecret}})
	writeTestJSON(t, filepath.Join(config, "dns", "domains.json"), []assignedDomain{
		{Domain: "dev.example.org", VM: "compute/dev", VMID: "vm-id", Target: "203.0.113.9", Profile: "zone", Ready: true}})
	relay := relayState{Deployment: relayDeployment{Name: "dev", Domain: "dev.example.org",
		Image: relayImage, ControlPort: 2333, SSHPort: 2222, TraefikNetwork: "proxy",
		Host: relayHost{Target: "ubuntu@relay.example.org", Port: 22, Identity: "~/.ssh/relay_key", PublicAddress: "relay.example.org"}},
		ID: strings.Repeat("ab", 16), PrivateKey: bytes.Repeat([]byte{7}, 32), Token: "fixture-relay-token"}
	writeTestJSON(t, filepath.Join(state, ".relays", "dev", "state.json"), relay)
	secrets = []string{"PRIVATE KEY", dnsSecret, "fixture-relay-token",
		strings.Fields(string(hostKey))[4], strings.Fields(string(guestKey))[4], strings.Fields(string(relayKey))[4]}
	return []string{"--config-dir", config, "--state-home", state, "--ssh-dir", sshDir}, secrets
}

func countRows(t *testing.T, tables ...string) map[string]int {
	t.Helper()
	db, err := store()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, table := range tables {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		counts[table] = n
	}
	return counts
}

var controllerTables = []string{"ssh_identities", "hosts", "host_guest_identities", "ssh_known_hosts", "relay_host",
	"vm_defaults", "ssh_public_keys", "guest_keys", "dns_profiles", "domains", "relays"}

func TestImportConfigIsIdempotentAndPrintsNoSecrets(t *testing.T) {
	root := t.TempDir()
	isolateSSH(t)
	useTestStore(t)
	args, secrets := legacyLayout(t, root)
	ctx := context.Background()
	var first map[string]int
	for run := range 2 {
		out, err := captureStdout(t, func() error { return importConfigCommand(ctx, args) })
		if err != nil {
			t.Fatalf("run %d: %v\n%s", run, err, out)
		}
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Fatal("import-config printed key or credential material")
			}
		}
		if !strings.Contains(out, "Hosts            1 (compute)") || !strings.Contains(out, "Relays           1 (dev)") {
			t.Fatalf("unexpected summary:\n%s", out)
		}
		counts := countRows(t, controllerTables...)
		if first == nil {
			first = counts
		} else if !equalCounts(first, counts) {
			t.Fatalf("second import changed counts: %v then %v", first, counts)
		}
	}
	want := map[string]int{"ssh_identities": 3, "hosts": 1, "host_guest_identities": 1, "ssh_known_hosts": 1, "relay_host": 1,
		"vm_defaults": 1, "ssh_public_keys": 1, "guest_keys": 1, "dns_profiles": 1, "domains": 1, "relays": 1}
	if !equalCounts(first, want) {
		t.Fatalf("imported %v, want %v", first, want)
	}
	hosts, err := remoteHosts()
	if err != nil || len(hosts) != 1 {
		t.Fatalf("hosts = %v, %v", hosts, err)
	}
	host := hosts[0]
	if !strings.HasPrefix(host.Identity, storedIdentityPrefix) || !strings.Contains(host.knownHosts, "[compute.example.org]:2200 ssh-ed25519 ") {
		t.Fatal("the host's key or host key was not imported")
	}
	sshArgs := strings.Join(host.sshArgs(), " ")
	if !strings.Contains(sshArgs, "StrictHostKeyChecking=yes") || !strings.Contains(sshArgs, "UserKnownHostsFile=") ||
		!strings.Contains(sshArgs, "-i "+host.identityPath) {
		t.Fatalf("ssh arguments do not use the stored key and host keys: %s", sshArgs)
	}
	shown, err := listHostRecords(ctx)
	if err != nil || shown[0].Identity != "~/.ssh/host_key" {
		t.Fatalf("host list should show the key's source file: %+v %v", shown, err)
	}
	if relay, err := readRelayHost(); err != nil || relay.display(ctx).Identity != "~/.ssh/relay_key" {
		t.Fatalf("relay host = %+v, %v", relay, err)
	}
}

func equalCounts(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if b[key] != value {
			return false
		}
	}
	return true
}

func TestBundleRoundTripsThroughAFreshDatabase(t *testing.T) {
	root := t.TempDir()
	isolateSSH(t)
	useTestStore(t)
	args, secrets := legacyLayout(t, root)
	ctx := context.Background()
	if _, err := captureStdout(t, func() error { return importConfigCommand(ctx, args) }); err != nil {
		t.Fatal(err)
	}
	if _, err := trackCLIForTest(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "bundle.json")
	if err := exportCommand(ctx, []string{"--output", file}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("bundle mode: %v %v", info, err)
	}
	first, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(first), `"activity"`) || strings.Contains(string(first), "admins") {
		t.Fatal("the bundle must not contain activity or sign-in data")
	}

	fresh := useTestStore(t)
	for range 2 {
		out, err := captureStdout(t, func() error { return importCommand(ctx, []string{"--file", file}) })
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Fatal("import printed key or credential material")
			}
		}
	}
	revisions, err := storeRevisions(ctx, fresh)
	if err != nil || revisions["hosts"] != 2 || revisions["dns"] != 2 || revisions["ssh_keys"] != 2 || revisions["defaults"] != 2 {
		t.Fatalf("import revisions = %v, %v", revisions, err)
	}
	again, err := exportBundle(ctx, fresh)
	if err != nil {
		t.Fatal(err)
	}
	second, err := json.MarshalIndent(again, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if string(append(second, '\n')) != string(first) {
		t.Fatal("export after import differs from the original export")
	}
	if _, err := importBundle(ctx, fresh, strings.NewReader(`{"format":"vm-studio-bundle","version":2}`)); err == nil ||
		!strings.Contains(err.Error(), "newer") {
		t.Fatalf("expected a newer bundle to be refused, got %v", err)
	}
	if _, err := importBundle(ctx, fresh, io.LimitReader(zeroReader{}, bundleLimit+2)); err == nil {
		t.Fatal("expected an oversized bundle to be refused")
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func trackCLIForTest() (string, error) {
	finish := trackCLI([]string{"stop", "compute/dev"})
	finish(nil)
	return "", nil
}

func TestMaterialisedKeysArePrivateAndRemoved(t *testing.T) {
	cleanupRuntime()
	base := t.TempDir()
	t.Setenv("VM_STUDIO_RUNTIME_DIR", base)
	stale := filepath.Join(base, runtimePrefix+"999999-stale")
	if err := os.Mkdir(stale, 0700); err != nil {
		t.Fatal(err)
	}
	useTestStore(t)
	isolateSSH(t)
	private, _ := generateTestKey(t, filepath.Join(t.TempDir(), "id"))
	path := filepath.Join(t.TempDir(), "host_key")
	if err := os.WriteFile(path, private, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := saveHost(ctx, hostChange{Host: remoteHost{Name: "compute", Target: "operator@compute.example.org",
		Identity: path, StateHomes: []string{"/srv/labs"}}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	hosts, err := remoteHosts()
	if err != nil || len(hosts) != 1 {
		t.Fatalf("hosts = %v, %v", hosts, err)
	}
	key := hosts[0].identityPath
	file, err := os.Stat(key)
	if err != nil || file.Mode().Perm() != 0600 {
		t.Fatalf("materialised key mode: %v, %v", file, err)
	}
	dir, err := os.Stat(filepath.Dir(key))
	if err != nil || dir.Mode().Perm() != 0700 || filepath.Dir(filepath.Dir(key)) != base {
		t.Fatalf("runtime directory: %v, %v", dir, err)
	}
	if data, err := os.ReadFile(key); err != nil || !bytes.Equal(data, private) {
		t.Fatal("materialised key differs from the stored key")
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a runtime directory of a finished process was not removed")
	}
	// The original file is gone; editing with the shown path keeps the stored key.
	if _, err := saveHost(ctx, hostChange{Edit: true, Host: remoteHost{Name: "compute", Target: "operator@compute.example.org",
		Port: 2222, Identity: path, StateHomes: []string{"/srv/labs"}}}); err != nil {
		t.Fatal(err)
	}
	cleanupRuntime()
	if _, err := os.Stat(filepath.Dir(key)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cleanup left materialised keys behind")
	}
}

func TestWritesBumpTheirRevisionArea(t *testing.T) {
	db := useTestStore(t)
	t.Setenv("VM_STUDIO_CONSOLE_CHILD", "")
	ctx := context.Background()
	_, public := generateTestKey(t, filepath.Join(t.TempDir(), "id"))
	steps := []struct {
		area string
		run  func() error
	}{
		{"ssh_keys", func() error { _, err := saveSSHPublicKey("laptop", string(public)); return err }},
		{"defaults", func() error { return saveCloudInit([]byte("#cloud-config\ntimezone: UTC\n"), false) }},
		{"dns", func() error {
			return saveDNSProfile(dnsProfile{dnsProfileInfo: dnsProfileInfo{Name: "zone", Provider: "digitalocean", Zone: "example.org"},
				Env: map[string]string{"DO_AUTH_TOKEN": "fixture"}})
		}},
		{"activity", func() error { trackCLI([]string{"stop", "compute/dev"})(nil); return nil }},
		{"vms", func() error { trackCLI([]string{"start", "compute/dev"})(nil); return nil }},
	}
	for _, step := range steps {
		before, err := storeRevisions(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		if err := step.run(); err != nil {
			t.Fatalf("%s: %v", step.area, err)
		}
		after, err := storeRevisions(ctx, db)
		if err != nil || after[step.area] <= before[step.area] {
			t.Fatalf("%s revision did not change: %v -> %v (%v)", step.area, before, after, err)
		}
	}
	work := readCLIWork(ctx)
	if len(work) != 2 || work[0].Label != "Start VM" || work[0].Status != "succeeded" || work[1].Target != "compute/dev" {
		t.Fatalf("activity = %+v", work)
	}
}

func TestStoreLeaseExcludesOthersAndExpires(t *testing.T) {
	db := useTestStore(t)
	ctx := context.Background()
	release, err := storeLock(ctx, "dns")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storeLock(ctx, "dns"); !errors.Is(err, errStoreLockHeld) {
		t.Fatalf("second holder got %v", err)
	}
	other, err := storeLock(ctx, "relays")
	if err != nil {
		t.Fatal(err)
	}
	other()
	release()
	release, err = storeLock(ctx, "dns")
	if err != nil {
		t.Fatal(err)
	}
	release()
	// A holder that died stops renewing; its lease expires.
	if _, err := db.Exec(`INSERT INTO locks (name, token, expires_at) VALUES ('stale', 'x', ?)`, time.Now().Add(-time.Second).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	release, err = storeLock(ctx, "stale")
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestRemoteWorkerNeverOpensTheDatabase(t *testing.T) {
	t.Setenv("VM_STUDIO_DB", filepath.Join(t.TempDir(), "worker.db"))
	t.Setenv("VM_STUDIO_REMOTE_WORKER", "1")
	if _, err := store(); err == nil {
		t.Fatal("a remote worker opened the controller database")
	}
	if hosts, err := remoteHosts(); err != nil || hosts != nil {
		t.Fatalf("remote worker hosts = %v, %v", hosts, err)
	}
	path, _ := storePath()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a remote worker created a database")
	}
}

func TestConsoleImportsAnUploadedExport(t *testing.T) {
	root := t.TempDir()
	isolateSSH(t)
	useTestStore(t)
	args, secrets := legacyLayout(t, root)
	ctx := context.Background()
	if _, err := captureStdout(t, func() error { return importConfigCommand(ctx, args) }); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "bundle.json")
	if err := exportCommand(ctx, []string{"--output", file}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	fresh := useTestStore(t)
	handler, err := (&vmConsole{}).handler("127.0.0.1:7742")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:7742/api/import", strings.NewReader(string(body)))
	request.Header.Set("Origin", "http://127.0.0.1:7742")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("import: %d %s", response.Code, response.Body)
	}
	for _, secret := range secrets {
		if strings.Contains(response.Body.String(), secret) {
			t.Fatal("the import response contains key or credential material")
		}
	}
	again, err := exportBundle(ctx, fresh)
	if err != nil {
		t.Fatal(err)
	}
	second, _ := json.MarshalIndent(again, "", "  ")
	if string(append(second, '\n')) != string(body) {
		t.Fatal("the uploaded export did not arrive intact")
	}
}

func TestImportRefusesMismatchedGuestKeysAndMovedDNSProfiles(t *testing.T) {
	root := t.TempDir()
	isolateSSH(t)
	db := useTestStore(t)
	args, _ := legacyLayout(t, root)
	ctx := context.Background()
	if _, err := captureStdout(t, func() error { return importConfigCommand(ctx, args) }); err != nil {
		t.Fatal(err)
	}
	original, err := exportBundle(ctx, db)
	if err != nil || len(original.GuestKeys) == 0 || len(original.DNSProfiles) == 0 {
		t.Fatalf("fixture bundle: %v guest=%d dns=%d", err, len(original.GuestKeys), len(original.DNSProfiles))
	}
	encode := func(b controllerBundle) *strings.Reader {
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		return strings.NewReader(string(data))
	}

	other := filepath.Join(root, "other")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	private, err := os.ReadFile(other)
	if err != nil {
		t.Fatal(err)
	}
	mismatched := original
	mismatched.GuestKeys = append([]bundleGuestKey(nil), original.GuestKeys...)
	mismatched.GuestKeys[0].PrivateKey = string(private)
	if _, err := importBundle(ctx, db, encode(mismatched)); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected a mismatched guest key to be refused, got %v", err)
	}

	moved := original
	moved.DNSProfiles = append([]dnsProfile(nil), original.DNSProfiles...)
	moved.DNSProfiles[0].Zone = "other.example.org"
	if _, err := importBundle(ctx, db, encode(moved)); err == nil || !strings.Contains(err.Error(), "another provider or zone") {
		t.Fatalf("expected a moved DNS profile to be refused, got %v", err)
	}

	after, err := exportBundle(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(original)
	now, _ := json.Marshal(after)
	if string(before) != string(now) {
		t.Fatal("a refused import changed the database")
	}
}

func TestPublicURLDropsTheDefaultPort(t *testing.T) {
	for raw, want := range map[string]string{
		"https://vm.example.org:443":  "vm.example.org",
		"https://vm.example.org":      "vm.example.org",
		"https://vm.example.org:8443": "vm.example.org:8443",
		"http://localhost:80":         "localhost",
	} {
		public, err := parsePublicURL(raw)
		if err != nil || public.Host != want {
			t.Fatalf("%s: %v %v", raw, public, err)
		}
	}
}
