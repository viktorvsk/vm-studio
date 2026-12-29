package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestPrivateFileSeparatesPassphrasesFromBinaryKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("passphrase\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		singleLine bool
		want       string
	}{{true, "passphrase"}, {false, "passphrase\r\n"}} {
		got, err := privateFile(path, tc.singleLine)
		if err != nil || string(got) != tc.want {
			t.Fatalf("privateFile(%t) did not preserve the expected bytes: %v", tc.singleLine, err)
		}
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := privateFile(path, true); err == nil {
		t.Fatal("accepted group/world-readable key")
	}
}

func TestCloudInitRetryIsLimitedToCompletedExt4ResizeFailure(t *testing.T) {
	for _, tc := range []struct {
		status string
		retry  bool
	}{
		{`{"stage":null,"errors":["('resizefs', ProcessExecutionError(resize2fs))"]}`, true},
		{`{"stage":"init","errors":["('resizefs', ProcessExecutionError(resize2fs))"]}`, false},
		{`{"stage":null,"errors":["('resizefs', ProcessExecutionError(resize2fs))","other failure"]}`, false},
	} {
		if retry := onlyCloudInitResizeFailed([]byte(tc.status)); retry != tc.retry {
			t.Errorf("resize retry for %s = %t, want %t", tc.status, retry, tc.retry)
		}
	}
}

func TestRatholeConfigUsesNamedServicesAndNoise(t *testing.T) {
	sshOnly := lab{Name: "demo-box", Relay: "[2001:db8::1]:2333", SSHPort: 2222}
	sshConfig := string(ratholeConfig(sshOnly, "quote\"\\token", "public"))
	for _, expected := range []string{
		`remote_addr = "[2001:db8::1]:2333"`, `default_token = "quote\"\\token"`,
		`type = "noise"`, `remote_public_key = "public"`,
		"[client.services.demo-box-ssh]", `local_addr = "127.0.0.1:22"`,
	} {
		if !strings.Contains(sshConfig, expected) {
			t.Errorf("missing %s", expected)
		}
	}
	if strings.Contains(sshConfig, "-http]") || strings.Contains(sshConfig, "-https]") {
		t.Fatal("SSH-only Rathole config included HTTP/HTTPS services")
	}

	withWeb := lab{Name: "demo-box", Relay: "[2001:db8::1]:2333", SSHPort: 2222, HTTPPort: 80, TLSPort: 443, Domain: "vm.example.org"}
	webConfig := string(ratholeConfig(withWeb, "token", "public"))
	for _, expected := range []string{
		"[client.services.demo-box-ssh]", `local_addr = "127.0.0.1:22"`,
		"[client.services.demo-box-http]", `local_addr = "127.0.0.1:80"`,
		"[client.services.demo-box-https]", `local_addr = "127.0.0.1:443"`,
	} {
		if !strings.Contains(webConfig, expected) {
			t.Errorf("missing %s", expected)
		}
	}
}

func TestDomainRelaySeparatesApexAndWildcard(t *testing.T) {
	for _, tc := range []struct {
		name, domain, network string
		control, ssh          int
	}{
		{"demo-box", "vm.example.org", "proxy", 2333, 2222},
		{"build-node", "ci-vm.example.org", "", 2334, 2223},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compose, server, err := renderRelay(tc.name, tc.domain, relayImage, "/relay/server.toml", tc.network,
				tc.control, tc.ssh, "key", "secret", "relay-id-1")
			if err != nil {
				t.Fatal(err)
			}
			var spec struct {
				Services map[string]struct {
					ContainerName string            `json:"container_name"`
					Labels        map[string]string `json:"labels"`
					Networks      []string          `json:"networks"`
				} `json:"services"`
				Networks map[string]struct {
					External bool `json:"external"`
				} `json:"networks"`
			}
			if err := json.Unmarshal(compose, &spec); err != nil {
				t.Fatal(err)
			}
			svc := spec.Services["relay"]
			if svc.ContainerName != "vm-studio-relay-"+tc.name {
				t.Fatalf("unexpected container name: %s", svc.ContainerName)
			}
			labels := svc.Labels
			if labels["traefik.enable"] != "true" || labels[relayIDLabel] != "relay-id-1" {
				t.Fatalf("unexpected labels: %v", labels)
			}
			apex := labels["traefik.tcp.routers."+tc.name+"-https.rule"]
			if apex != "HostSNI(`"+tc.domain+"`)" {
				t.Fatalf("unexpected apex rule: %s", apex)
			}
			if labels["traefik.tcp.routers."+tc.name+"-https.tls.passthrough"] != "true" {
				t.Fatal("missing TLS passthrough on apex router")
			}
			rule := labels["traefik.tcp.routers."+tc.name+"-wildcard-https.rule"]
			pattern, ok := strings.CutPrefix(rule, "HostSNIRegexp(`")
			if !ok || !strings.HasSuffix(pattern, "`)") {
				t.Fatalf("unexpected wildcard rule: %s", rule)
			}
			match := regexp.MustCompile(strings.TrimSuffix(pattern, "`)"))
			if !match.MatchString("app."+tc.domain) || match.MatchString(tc.domain) ||
				match.MatchString("too.deep."+tc.domain) || match.MatchString("app.other.example.org") {
				t.Fatalf("wildcard matches the wrong hosts: %s", rule)
			}
			if labels["traefik.tcp.services."+tc.name+"-https.loadbalancer.server.port"] != "18443" ||
				labels["traefik.http.services."+tc.name+"-http.loadbalancer.server.port"] != "18080" {
				t.Fatalf("unexpected backend ports: %v", labels)
			}
			if tc.network != "" {
				if len(svc.Networks) != 1 || svc.Networks[0] != tc.network || !spec.Networks[tc.network].External {
					t.Fatalf("expected external Traefik network %q: %+v", tc.network, spec)
				}
			} else if len(svc.Networks) != 0 || len(spec.Networks) != 0 {
				t.Fatalf("unexpected networks without traefik_network: %+v", spec)
			}
			for _, want := range []string{
				"[server.services." + tc.name + "-ssh]\nbind_addr = \"0.0.0.0:",
				"[server.services." + tc.name + "-http]\nbind_addr = \"0.0.0.0:18080\"",
				"[server.services." + tc.name + "-https]\nbind_addr = \"0.0.0.0:18443\"",
			} {
				if !strings.Contains(string(server), want) {
					t.Errorf("server.toml missing %q", want)
				}
			}
			if strings.Contains(string(compose), "secret") {
				t.Fatal("relay token leaked into Compose")
			}
		})
	}
}

func TestSSHOnlyRelayPublishesTCPWithoutHTTPExposure(t *testing.T) {
	compose, server, err := renderRelay("rust-runner", "", relayImage, "/path/server.toml", "",
		2333, 2222, "key", "secret", "owner-id")
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"traefik.http.routers", "traefik.tcp.routers", "HostSNI", `"networks"`} {
		if strings.Contains(string(compose), invalid) {
			t.Errorf("SSH-only relay contains an HTTP exposure field: %s", invalid)
		}
	}
	for _, required := range []string{`"traefik.enable": "false"`, "2333:2333/tcp", "2222:2222/tcp", "vm-studio-relay-rust-runner"} {
		if !strings.Contains(string(compose), required) {
			t.Errorf("SSH-only relay is missing %s", required)
		}
	}
	if !strings.Contains(string(server), "[server.services.rust-runner-ssh]") ||
		strings.Contains(string(server), "-http]") || strings.Contains(string(server), "-https]") {
		t.Fatal("expected only the SSH tunnel")
	}
}

func TestSSHPublicKeyStripsCommentsAndRejectsMultipleEntries(t *testing.T) {
	algorithm := "ssh-ed25519"
	raw := binary.BigEndian.AppendUint32(nil, uint32(len(algorithm)))
	raw = append(raw, algorithm...)
	raw = binary.BigEndian.AppendUint32(raw, 32)
	raw = append(raw, make([]byte, 32)...)
	key := algorithm + " " + base64.StdEncoding.EncodeToString(raw)
	if got, err := sshPublicKey([]byte(key + " comment\n")); err != nil || string(got) != key+"\n" {
		t.Fatalf("could not normalize key: %v", err)
	}
	if _, err := sshPublicKey([]byte(key + "\n" + key)); err == nil {
		t.Fatal("accepted more than one authorized key")
	}
}

func TestUnownedIncusGuestIsNeverDeleted(t *testing.T) {
	for _, tc := range []struct {
		name       string
		id         string
		project    string
		wantDelete bool
	}{
		{"different-owner", "different-owner", "demo-project", false},
		{"named-project", "registered-owner", "demo-project", true},
		{"legacy-default-project", "registered-owner", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("TEST_REMOTE_OWNER", tc.id)
			project := tc.project
			if project == "" {
				project = "default"
			}
			t.Setenv("TEST_REMOTE_PROJECT", project)
			t.Setenv("INCUS_PROJECT", "other-project")
			log := filepath.Join(dir, "delete-called")
			t.Setenv("TEST_DELETE_LOG", log)
			stub := `#!/bin/sh
[ "$1" = --project ] && [ "$2" = "$TEST_REMOTE_PROJECT" ] || exit 3
case "$3" in
  list) printf '[{"name":"demo-box","status":"Running","config":{"user.vm-studio-id":"%s"}}]\n' "$TEST_REMOTE_OWNER" ;;
  delete) : > "$TEST_DELETE_LOG" ;;
  *) exit 2 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "incus"), []byte(stub), 0700); err != nil {
				t.Fatal(err)
			}
			host := machine{dir: dir, lab: lab{Name: "demo-box", Backend: "incus", ID: "registered-owner", IncusProject: tc.project}}
			err := host.remove(context.Background())
			_, statErr := os.Stat(log)
			if tc.wantDelete && (err != nil || statErr != nil) {
				t.Fatalf("owned instance was not deleted: %v, %v", err, statErr)
			}
			if !tc.wantDelete && (err == nil || !os.IsNotExist(statErr)) {
				t.Fatalf("unowned instance deletion was not refused: %v, %v", err, statErr)
			}
		})
	}
}
