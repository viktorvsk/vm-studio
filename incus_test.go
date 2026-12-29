package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeIncusStub logs one line per call into "calls" and answers from the JSON
// files next to it. A launch records the new instance and a delete forgets it,
// so that a caller can look up what it made. A "fail-WORD" file fails that step.
const fakeIncusStub = `#!/bin/sh
dir=$(dirname "$0")
printf '%s\n' "$(printf '%s' "$*" | tr '\n' ' ')" >> "$dir/calls"
if [ "$1" = --project ]; then shift 2; fi
case "$1" in
  query)
    case "$2" in
      'local:/1.0/storage-pools?recursion=1') cat "$dir/pools.json" ;;
      local:/1.0/storage-pools/vm-studio) cat "$dir/pool.json" ;;
      local:/1.0/storage-pools/*/resources) printf '{"space":{"used":1024,"total":4096}}\n' ;;
      *) exit 2 ;;
    esac ;;
  storage)
    case "$2" in
      create) printf '[{"name":"vm-studio","driver":"btrfs"}]\n' > "$dir/pools.json" ;;
      delete) ;;
      volume) [ "$3" = delete ] || exit 2 ;;
      *) exit 2 ;;
    esac ;;
  image)
    case "$2" in
      list) cat "$dir/images.json" ;;
      delete) ;;
      *) exit 2 ;;
    esac ;;
  profile) cat "$dir/profiles.json" ;;
  list) cat "$dir/instances.json" ;;
  launch)
    printf '[{"name":"%s","status":"Running","config":{"%s":"%s"}}]\n' "${3#local:}" "${5%%=*}" "${5#*=}" > "$dir/instances.json"
    [ ! -e "$dir/fail-launch" ] ;;
  delete)
    printf '[]\n' > "$dir/instances.json" ;;
  stop|publish) [ ! -e "$dir/fail-$1" ] ;;
  exec)
    cat > /dev/null
    shift 4
    [ ! -e "$dir/fail-$1" ] || exit 1
    case "$1 $2" in
      'cat /etc/ssh/ssh_host_ed25519_key.pub') cat "$dir/host-key.pub" ;;
      'systemctl show') echo not-found ;;
    esac ;;
  *) exit 2 ;;
esac
`

const (
	fakeProfileWithRoot = `[{"name":"default","devices":{"eth0":{"type":"nic"},"root":{"type":"disk","path":"/","pool":"default"}}}]`
	fakeOwnPool         = `[{"name":"default","driver":"dir"},{"name":"vm-studio","driver":"btrfs"}]`
	fakeDirPool         = `[{"name":"default","driver":"dir"}]`
)

// fakeIncus puts the stub first on PATH and returns its directory.
func fakeIncus(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	algorithm := "ssh-ed25519"
	raw := binary.BigEndian.AppendUint32(nil, uint32(len(algorithm)))
	raw = append(raw, algorithm...)
	raw = binary.BigEndian.AppendUint32(raw, 32)
	raw = append(raw, make([]byte, 32)...)
	for name, content := range map[string]string{
		"incus": fakeIncusStub, "calls": "", "pools.json": fakeDirPool, "images.json": "[]", "instances.json": "[]",
		"profiles.json": fakeProfileWithRoot,
		"host-key.pub":  algorithm + " " + base64.StdEncoding.EncodeToString(raw) + " root@guest\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VM_STUDIO_HOME", filepath.Join(dir, "labs"))
	return dir
}

func setFake(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func incusCalls(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// callsWith returns the logged calls that contain every given part.
func callsWith(calls []string, parts ...string) []string {
	var found []string
	for _, call := range calls {
		matches := true
		for _, part := range parts {
			matches = matches && strings.Contains(call, part)
		}
		if matches {
			found = append(found, call)
		}
	}
	return found
}

func testLab() lab {
	return lab{Name: "demo-box", ID: "owner", Backend: "incus", IncusProject: "demo-project", Mode: "vm",
		Image: "images:ubuntu/24.04/cloud", User: "labuser", CPU: 2, Memory: 8, Disk: 50}
}

func TestLabWithoutPoolOrBaseLaunchesAsBefore(t *testing.T) {
	dir := fakeIncus(t)
	if err := (machine{dir: dir, lab: testLab()}).create(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	const want = "--project demo-project launch images:ubuntu/24.04/cloud local:demo-box -c user.vm-studio-id=owner " +
		"-c limits.cpu=2 -c limits.memory=8GiB -d root,size=50GiB --vm"
	if calls := incusCalls(t, dir); len(calls) != 1 || calls[0] != want {
		t.Fatalf("launch changed for a VM without a pool or base:\n%s", strings.Join(calls, "\n"))
	}
}

func TestLaunchUsesOwnPoolOnlyWhenItExists(t *testing.T) {
	for _, tc := range []struct {
		name, pools, storage, pool string
	}{
		{"own-pool", fakeOwnPool, "--storage vm-studio ", "vm-studio"},
		{"profile-pool", fakeDirPool, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := fakeIncus(t)
			item := testLab()
			item.Mode = "container"
			_, alias, _ := testBase(item, defaultCloudInit)
			setFake(t, dir, "pools.json", tc.pools)
			setFake(t, dir, "images.json", `[{"aliases":[{"name":"`+alias+`"}],"size":1}]`)
			m := machine{dir: dir, lab: item}
			if err := m.launch(context.Background(), provisionInputs{cloudInit: defaultCloudInit}); err != nil {
				t.Fatal(err)
			}
			calls := incusCalls(t, dir)
			want := "--project demo-project launch local:" + alias + " local:demo-box -c user.vm-studio-id=owner " +
				"-c limits.cpu=2 -c limits.memory=8GiB -d root,size=50GiB " + tc.storage + "-c security.nesting=true"
			if launches := callsWith(calls, " launch "); len(launches) != 1 || launches[0] != want {
				t.Fatalf("unexpected launch:\n%s\nwant:\n%s", strings.Join(calls, "\n"), want)
			}
			if m.lab.StoragePool != tc.pool || m.lab.BaseImage != alias || m.lab.Image != item.Image {
				t.Fatalf("VM records pool %q and base %q for image %q", m.lab.StoragePool, m.lab.BaseImage, m.lab.Image)
			}
			var saved lab
			data, err := os.ReadFile(filepath.Join(dir, "state.json"))
			if err != nil || json.Unmarshal(data, &saved) != nil || saved != m.lab {
				t.Fatalf("the pool and base were not saved with the VM: %v", err)
			}
			requested := item
			requested.ID = ""
			saved.SSHKeyID = sshKeyDigest(nil)
			if !matchesLabRequest(saved, requested, nil) {
				t.Fatal("a repeated up no longer matches a VM that records its pool and base")
			}
		})
	}
}

func TestStorageCreateMakesOnePoolAndLeavesAnExistingOne(t *testing.T) {
	dir := fakeIncus(t)
	if err := createStoragePool(context.Background(), 200); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"query local:/1.0/storage-pools?recursion=1",
		"storage create local:vm-studio btrfs size=200GiB",
		"query local:/1.0/storage-pools?recursion=1",
		"query local:/1.0/storage-pools/vm-studio/resources",
	}
	if calls := incusCalls(t, dir); strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("unexpected calls:\n%s", strings.Join(calls, "\n"))
	}
	setFake(t, dir, "calls", "")
	if err := createStoragePool(context.Background(), 500); err != nil {
		t.Fatalf("an existing pool must not be an error: %v", err)
	}
	if calls := incusCalls(t, dir); len(calls) != 3 || len(callsWith(calls, "storage create")) != 0 {
		t.Fatalf("changed an existing pool:\n%s", strings.Join(calls, "\n"))
	}
}

func TestStorageCreateNeedsPositiveSize(t *testing.T) {
	dir := fakeIncus(t)
	for _, args := range [][]string{
		{"storage", "create"}, {"storage", "create", "--size", "0"}, {"storage", "create", "--size=-5"},
		{"storage", "create", "--size", "ten"}, {"storage"}, {"storage", "resize", "--size", "10"},
	} {
		if err := run(context.Background(), args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	if calls := incusCalls(t, dir); calls[0] != "" {
		t.Fatalf("an invalid request reached Incus:\n%s", strings.Join(calls, "\n"))
	}
	if runtime.GOOS != "linux" {
		err := run(context.Background(), []string{"storage", "create", "--size", "10"})
		if err == nil || !strings.Contains(err.Error(), "Incus") || incusCalls(t, dir)[0] != "" {
			t.Fatalf("a host without Incus did not get a clear refusal: %v", err)
		}
	}
}

func TestCheckAcceptsOwnPoolAndNotesFullCopies(t *testing.T) {
	const profileWithoutRoot = `[{"name":"default","devices":{"eth0":{"type":"nic"}}}]`
	for _, tc := range []struct {
		name, profile, pools, pool, driver string
		ready, note                        bool
	}{
		{"own-pool-without-profile-disk", profileWithoutRoot, fakeOwnPool, "vm-studio", "btrfs", true, false},
		{"own-pool-preferred", fakeProfileWithRoot, fakeOwnPool, "vm-studio", "btrfs", true, false},
		{"profile-dir-pool", fakeProfileWithRoot, fakeDirPool, "default", "dir", true, true},
		{"no-disk-anywhere", profileWithoutRoot, fakeDirPool, "", "", false, false},
		{"own-pool-without-network", `[{"name":"default","devices":{}}]`, fakeOwnPool, "vm-studio", "btrfs", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := fakeIncus(t)
			t.Setenv("INCUS_PROJECT", "demo-project")
			setFake(t, dir, "profiles.json", tc.profile)
			setFake(t, dir, "pools.json", tc.pools)
			report := hostReport(context.Background(), "incus", "container")
			if report.Ready != tc.ready || (report.Checks["incus_default_profile"] == "ok") != tc.ready {
				t.Fatalf("ready = %t with checks %v", report.Ready, report.Checks)
			}
			if tc.pool == "" {
				if report.Storage != nil {
					t.Fatalf("reported pool %+v for a host without one", report.Storage)
				}
			} else if report.Storage == nil || *report.Storage != (storagePoolInfo{tc.pool, tc.driver, 1024, 4096}) {
				t.Fatalf("unexpected storage report %+v", report.Storage)
			}
			if noted := len(report.Notes) == 1 && strings.Contains(report.Notes[0], "storage create"); noted != tc.note || len(report.Notes) > 1 {
				t.Fatalf("notes = %q, want a full-copy note: %t", report.Notes, tc.note)
			}
			for name, result := range report.Checks {
				if strings.Contains(result, "dir driver") {
					t.Errorf("the note is in check %s, where it marks the host as not ready", name)
				}
			}
		})
	}
}

func TestStorageAndBaseCommandsRunOnRemoteHosts(t *testing.T) {
	system := map[string]string{"darwin/arm64": "Darwin arm64", "linux/amd64": "Linux x86_64", "linux/arm64": "Linux aarch64"}[runtime.GOOS+"/"+runtime.GOARCH]
	if system == "" {
		t.Skip("no worker for this platform")
	}
	dir := t.TempDir()
	const ssh = `#!/bin/sh
dir=$(dirname "$0")
for last; do :; done
case "$last" in
  *"'uname'"*) printf '%s\n' "$FAKE_UNAME" ;;
  *) cat > /dev/null; printf '%s\n' "$(printf '%s' "$last" | tr '\n' ' ')" >> "$dir/commands" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(ssh), 0700); err != nil {
		t.Fatal(err)
	}
	useTestStore(t)
	setTestHosts(t, remoteHost{Name: "bighost", Target: "operator@bighost", StateHomes: []string{"/srv/labs"}, IncusProject: "demo-project"})
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_UNAME", system)
	const base = "vm-studio-base-0123456789abcdef"
	var want []string
	for _, tc := range []struct{ args, worker []string }{
		{[]string{"storage", "create", "--host", "bighost", "--size", "200"}, []string{"storage", "create", "--size=200"}},
		{[]string{"storage", "show", "--host=bighost"}, []string{"storage", "show"}},
		{[]string{"storage", "remove", "--host", "bighost", "--yes"}, []string{"storage", "remove", "--yes=true"}},
		{[]string{"base", "list", "--host", "bighost"}, []string{"base", "list"}},
		{[]string{"base", "remove", base, "--host", "bighost"}, []string{"base", "remove", base}},
		{[]string{"base", "remove", "--host", "bighost", "--all"}, []string{"base", "remove", "--all=true"}},
	} {
		if err := run(context.Background(), tc.args); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		want = append(want, shellArgs(append([]string{"vm-studio-ssh", "/srv/labs", "demo-project"}, tc.worker...)...))
	}
	data, err := os.ReadFile(filepath.Join(dir, "commands"))
	if err != nil {
		t.Fatal(err)
	}
	commands := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(commands) != len(want) {
		t.Fatalf("ran %d remote workers, want %d", len(commands), len(want))
	}
	for i, command := range commands {
		if !strings.HasSuffix(command, " "+want[i]) {
			t.Errorf("remote worker %d does not end in %s:\n%s", i, want[i], command)
		}
	}
}

func fakePoolUsedBy(t *testing.T, dir string, usedBy ...string) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"name": "vm-studio", "used_by": append([]string{}, usedBy...)})
	if err != nil {
		t.Fatal(err)
	}
	setFake(t, dir, "pools.json", fakeOwnPool)
	setFake(t, dir, "pool.json", string(data))
}

func deletions(calls []string) []string {
	var found []string
	for _, call := range calls {
		if strings.Contains(call, " delete") {
			found = append(found, call)
		}
	}
	return found
}

func TestStorageRemoveNeedsYesAndAnExistingPool(t *testing.T) {
	dir := fakeIncus(t)
	fakePoolUsedBy(t, dir)
	err := run(context.Background(), []string{"storage", "remove"})
	if err == nil || !strings.Contains(err.Error(), "--yes") || !strings.Contains(err.Error(), "permanently") {
		t.Fatalf("expected a confirmation error, got %v", err)
	}
	if calls := incusCalls(t, dir); calls[0] != "" {
		t.Fatalf("an unconfirmed removal reached Incus:\n%s", strings.Join(calls, "\n"))
	}
	setFake(t, dir, "pools.json", fakeDirPool)
	err = removeStoragePool(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no vm-studio storage pool") {
		t.Fatalf("expected a missing pool error, got %v", err)
	}
	if d := deletions(incusCalls(t, dir)); len(d) != 0 {
		t.Fatalf("deleted something without a pool:\n%s", strings.Join(d, "\n"))
	}
}

func TestStorageRemoveRefusesWhileAnythingElseUsesThePool(t *testing.T) {
	const fp = "8cab78c8efa23136b38ef2e216834a465f9bf4d5be4025f1059b3333f0440d76"
	for _, tc := range []struct {
		name   string
		usedBy []string
		want   []string
	}{
		{"instance-project", []string{"/1.0/instances/cow-a?project=ci-buildbox"}, []string{"cow-a", "ci-buildbox", "vm-studio down NAME --yes"}},
		{"instance-default", []string{"/1.0/instances/cow-b"}, []string{"cow-b", "project default"}},
		{"profile", []string{"/1.0/profiles/default?project=some-project"}, []string{"/1.0/profiles/default?project=some-project"}},
		{"unrecognised", []string{"/1.0/storage-pools/vm-studio/volumes/custom/data"}, []string{"volumes/custom/data"}},
		{"bad-fingerprint", []string{"/1.0/images/not-hex"}, []string{"/1.0/images/not-hex"}},
		{"mixed", []string{"/1.0/images/" + fp + "?project=p", "/1.0/instances/cow-c"}, []string{"cow-c"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := fakeIncus(t)
			fakePoolUsedBy(t, dir, tc.usedBy...)
			err := removeStoragePool(context.Background())
			if err == nil {
				t.Fatal("removed a pool that is in use")
			}
			for _, part := range tc.want {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error does not mention %q: %v", part, err)
				}
			}
			if d := deletions(incusCalls(t, dir)); len(d) != 0 {
				t.Fatalf("deleted something:\n%s", strings.Join(d, "\n"))
			}
		})
	}
}

func TestStorageRemoveDeletesImageCopiesThenThePool(t *testing.T) {
	const a = "8cab78c8efa23136b38ef2e216834a465f9bf4d5be4025f1059b3333f0440d76"
	const b = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	dir := fakeIncus(t)
	fakePoolUsedBy(t, dir, "/1.0/images/"+a+"?project=ci-buildbox", "/1.0/images/"+b)
	if err := removeStoragePool(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--project ci-buildbox storage volume delete local:vm-studio image/" + a,
		"--project default storage volume delete local:vm-studio image/" + b,
		"storage delete local:vm-studio",
	}
	if got := deletions(incusCalls(t, dir)); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("unexpected deletions:\n%s", strings.Join(got, "\n"))
	}
	if len(callsWith(incusCalls(t, dir), "image delete")) != 0 {
		t.Fatal("deleted an image from the image store")
	}
}

func TestStorageRemoveOfAnEmptyPoolOnlyDeletesThePool(t *testing.T) {
	dir := fakeIncus(t)
	fakePoolUsedBy(t, dir)
	if err := removeStoragePool(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := deletions(incusCalls(t, dir)); len(got) != 1 || got[0] != "storage delete local:vm-studio" {
		t.Fatalf("unexpected deletions: %v", got)
	}
}

func TestUpDiskMinimumDependsOnTheBackend(t *testing.T) {
	for _, tc := range []struct {
		backend, mode string
		disk          int
		ok            bool
	}{
		{"incus", "vm", minIncusVMDisk - 1, false}, {"incus", "vm", minIncusVMDisk, true},
		{"incus", "container", 8, true}, {"lima", "vm", 8, true}, {"tart", "vm", 8, true},
	} {
		item := testLab()
		item.Backend, item.Mode, item.Disk = tc.backend, tc.mode, tc.disk
		err := validateUp(item, upOptions{timeout: 1})
		if tc.ok && err != nil {
			t.Errorf("%s %s %d GiB: %v", tc.backend, tc.mode, tc.disk, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "at least --disk 10 GiB")) {
			t.Errorf("%s %s %d GiB: expected the minimum disk error, got %v", tc.backend, tc.mode, tc.disk, err)
		}
	}
}
