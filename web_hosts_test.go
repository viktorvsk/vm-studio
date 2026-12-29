package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestConsoleCreatesTartVMThroughExistingCLI(t *testing.T) {
	input := consoleRequest{Action: "up", Host: "macstudio", Name: "apple-build",
		Mode: "vm", Backend: tartBackend, Image: "trusted-macos", CPU: 4, Memory: 16, Disk: 120}
	commands, err := input.commands()
	want := []string{"up", "--name=apple-build", "--mode=vm", "--cpu=4", "--memory=16", "--disk=120",
		"--host=macstudio", "--backend=tart", "--timeout=45m", "--image=trusted-macos"}
	if err != nil || len(commands) != 1 || !slices.Equal(commands[0], want) {
		t.Fatalf("Tart create command = %v, %v", commands, err)
	}
	for _, invalid := range []struct {
		name   string
		change func(*consoleRequest)
	}{
		{"container", func(r *consoleRequest) { r.Mode = "container" }},
		{"low memory", func(r *consoleRequest) { r.Memory = 2 }},
		{"Ubuntu guest SSH key", func(r *consoleRequest) { r.SSHKey = "laptop" }},
		{"Ubuntu networking", func(r *consoleRequest) { r.Network = &consoleNetwork{Relay: true} }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			request := input
			invalid.change(&request)
			if _, err := request.commands(); err == nil {
				t.Fatal("accepted the unsupported Tart request")
			}
		})
	}
}

func TestConsoleWipeRequiresQualifiedConfirmation(t *testing.T) {
	input := consoleRequest{Action: "wipe", Host: "macstudio", Name: "test-vm", VMID: "current"}
	for _, confirmation := range []string{"", "test-vm", "big-server/test-vm"} {
		input.Confirm = confirmation
		if _, err := input.args(); err == nil {
			t.Fatalf("accepted confirmation %q for the wrong VM", confirmation)
		}
	}
	input.Confirm = "macstudio/test-vm"
	args, err := input.args()
	if err != nil || !slices.Equal(args, []string{"down", "macstudio/test-vm", "--expect-id=current", "--yes"}) {
		t.Fatalf("wipe command = %v, %v", args, err)
	}
}

func TestDownRefusesRecreatedVMBeforeDeletingState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("VM_STUDIO_HOME", home)
	dir := filepath.Join(home, "test-vm")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveLab(dir, lab{Name: "test-vm", ID: "replacement"}); err != nil {
		t.Fatal(err)
	}
	err := handleLab(context.Background(), "down", []string{"test-vm", "--expect-id=previous", "--yes"})
	if err == nil || !strings.Contains(err.Error(), "VM identity changed") {
		t.Fatalf("stale wipe returned %v", err)
	}
	if _, err := loadLab(dir); err != nil {
		t.Fatalf("replacement VM state was touched: %v", err)
	}
}

func TestAbsentVMCanBeWipedAgain(t *testing.T) {
	t.Setenv("VM_STUDIO_HOME", t.TempDir())
	useTestStore(t)
	for i := 0; i < 2; i++ {
		if err := lifecycle(context.Background(), "down", []string{"local/test-vm", "--expect-id=previous", "--yes"}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConsoleHostEditPreservesGuestIdentity(t *testing.T) {
	useTestStore(t)
	isolateSSH(t)
	original := remoteHost{Name: "macstudio", Target: "host", StateHomes: []string{"/state"},
		GuestIdentities: map[string]string{"vm": "~/.ssh/guest"}}
	setTestHosts(t, original)
	c := vmConsole{activity: consoleActivity{Status: "idle"}}
	r := httptest.NewRequest(http.MethodPost, "/api/hosts", strings.NewReader(`{
		"host":{"name":"macstudio","target":"operator@host","port":2222,"state_homes":["/state"]},"edit":true
	}`))
	w := httptest.NewRecorder()
	c.saveHost(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("edit returned %d: %s", w.Code, w.Body)
	}
	hosts, err := remoteHosts()
	if err != nil || len(hosts) != 1 || hosts[0].Target != "operator@host" || hosts[0].Port != 2222 ||
		hosts[0].GuestIdentities["vm"] != "~/.ssh/guest" {
		t.Fatalf("saved hosts = %+v, %v", hosts, err)
	}
	path, _ := storePath()
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("the database needs mode 0600: %v, %v", info, err)
	}
}
