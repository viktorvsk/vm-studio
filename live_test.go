package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestConsoleStreamsCLIAndConfigChanges(t *testing.T) {
	useTestStore(t)
	t.Setenv("VM_STUDIO_CONSOLE_CHILD", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	console := &vmConsole{ctx: ctx, activity: consoleActivity{Status: "idle"}}
	console.watchState(ctx)
	server := httptest.NewUnstartedServer(nil)
	handler, err := console.handler(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.Start()
	defer server.Close()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/live"

	foreign := http.Header{"Origin": []string{"https://example.test"}}
	rejected, response, err := websocket.DefaultDialer.Dial(endpoint, foreign)
	if rejected != nil {
		_ = rejected.Close()
	}
	if err == nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatal("foreign WebSocket origin was not refused")
	}
	defer response.Body.Close()
	conn, _, err := websocket.DefaultDialer.Dial(endpoint, http.Header{"Origin": []string{server.URL}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	readUntil := func(wanted func(liveSnapshot) bool) {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		for {
			var frame liveSnapshot
			if err := conn.ReadJSON(&frame); err != nil {
				t.Fatal(err)
			}
			if wanted(frame) {
				return
			}
		}
	}
	readUntil(func(f liveSnapshot) bool { return f.Activity.Status == "idle" })
	finish := trackCLI([]string{"up", "--name", "test-vm", "--ssh-pub-key", "/private/fixture"})
	readUntil(func(f liveSnapshot) bool {
		return len(f.CLI) > 0 && f.CLI[0].Label == "Create VM" && f.CLI[0].Target == "test-vm" && f.CLI[0].Status == "running"
	})
	finish(errors.New("private output"))
	readUntil(func(f liveSnapshot) bool {
		return len(f.CLI) > 0 && f.CLI[0].Status == "failed" && f.Revision.VMs > 0
	})
	setTestHosts(t, remoteHost{Name: "macstudio", Target: "operator@macstudio", StateHomes: []string{"/tmp/vms"}})
	readUntil(func(f liveSnapshot) bool { return f.Revision.Hosts > 0 })
	console.mu.Lock()
	console.activity.Status = "running"
	console.notifyLocked()
	console.mu.Unlock()
	_, _ = console.Write([]byte("browser output"))
	readUntil(func(f liveSnapshot) bool {
		return f.Activity.Status == "running" && f.Activity.Output == "browser output"
	})
}

func TestManagedNetworkChoices(t *testing.T) {
	db := useTestStore(t)
	profile := dnsProfile{dnsProfileInfo: dnsProfileInfo{Name: "fleet", Provider: "digitalocean", Zone: "example.org"},
		Env: map[string]string{"DO_AUTH_TOKEN": "fixture"}}
	if err := saveDNSProfile(profile); err != nil {
		t.Fatal(err)
	}
	req := consoleRequest{Action: "up", Host: "macstudio", Name: "dev", Mode: "vm", CPU: 2, Memory: 4, Disk: 20,
		PublicKey: "key.pub", Network: &consoleNetwork{Domain: "example.org", DNSProfile: "fleet", Target: "203.0.113.8"}}
	commands, err := req.commands()
	if err != nil || len(commands) != 2 || strings.Join(commands[1], " ") != "network macstudio/dev --domain=example.org --dns-profile=fleet --public-target=203.0.113.8" {
		t.Fatalf("public root command: %v, %v", commands, err)
	}
	req.Network = &consoleNetwork{Relay: true}
	if _, err := req.commands(); err == nil {
		t.Fatal("expected a configured public relay host")
	}
	setTestRelayHost(t, relayHost{Target: "ubuntu@203.0.113.8", Port: 22, PublicAddress: "203.0.113.8"})
	commands, err = req.commands()
	if err != nil || len(commands) != 2 || strings.Join(commands[1], " ") != "network macstudio/dev --rathole" {
		t.Fatalf("SSH-only relay command: %v, %v", commands, err)
	}
	req.Network.Domain = "alice.custom.example"
	commands, err = req.commands()
	if err != nil || len(commands) != 2 || strings.Join(commands[1], " ") != "network macstudio/dev --rathole --domain=alice.custom.example" {
		t.Fatalf("manual DNS relay command: %v, %v", commands, err)
	}
	compose, server, err := renderRelay("dev", "", relayImage, "/path/server.toml", "", 2333, 2222, "key", "token", "owner")
	if err != nil || strings.Contains(string(compose), "HostSNI") || !strings.Contains(string(compose), "2222:2222/tcp") ||
		strings.Contains(string(server), "services.dev-http") || !strings.Contains(string(server), "services.dev-ssh") {
		t.Fatal("SSH-only relay included web routes or missed SSH")
	}
	if _, err := db.Exec(`DELETE FROM relay_host`); err != nil {
		t.Fatal(err)
	}
}
