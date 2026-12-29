package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
)

const testVMDomain = "vm1.example.org"

var testDNSRecords = []dnsRecord{{Type: "A", Value: "203.0.113.5"}}

func TestCloudflareDomainAssignment(t *testing.T) {
	var posts int
	existing := []map[string]any{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("missing DNS authorization")
		}
		if r.URL.Path == "/zones" {
			if r.URL.Query().Get("name") != "example.org" {
				t.Error("wrong zone")
			}
			_, _ = io.WriteString(w, `{"success":true,"result":[{"id":"z1","name":"example.org","status":"active"}]}`)
			return
		}
		if r.Method == "POST" {
			posts++
			var batch struct{ Posts []map[string]any }
			if r.URL.Path != "/zones/z1/dns_records/batch" || json.NewDecoder(r.Body).Decode(&batch) != nil || len(batch.Posts) != 2 {
				t.Error("expected one base and wildcard batch")
			}
			for i, name := range []string{testVMDomain, "*." + testVMDomain} {
				if i >= len(batch.Posts) || batch.Posts[i]["name"] != name || batch.Posts[i]["proxied"] != false || batch.Posts[i]["content"] != "203.0.113.5" {
					t.Errorf("missing DNS-only record for %s", name)
				}
			}
			existing = batch.Posts
			_, _ = io.WriteString(w, `{"success":true}`)
			return
		}
		matches := []map[string]any{}
		for _, record := range existing {
			if record["name"] == r.URL.Query().Get("name.exact") {
				matches = append(matches, record)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": matches})
	}))
	defer server.Close()
	client := apiDNSZone{client: server.Client(), baseURL: server.URL, token: "fixture-token", name: "example.org", provider: "cloudflare"}
	zone, err := client.cloudflareZone(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := fixturePublishDNS(context.Background(), zone, testVMDomain, testDNSRecords); err != nil {
			t.Fatal(err)
		}
	}
	if posts != 1 {
		t.Fatalf("got %d writes after retry, want 1", posts)
	}
}

func TestDigitalOceanDomainAssignmentAfterPartialWrite(t *testing.T) {
	var created []string
	var conflict = true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/domains/example.org/records" {
			t.Error("wrong DigitalOcean domain")
		}
		if r.Method == "POST" {
			var row struct{ Name, Type, Data string }
			if json.NewDecoder(r.Body).Decode(&row) != nil || row.Type != "A" || row.Data != "203.0.113.5" {
				t.Error("unexpected DigitalOcean record")
			}
			created = append(created, row.Name)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"domain_record":{"id":17,"ttl":300}}`)
			return
		}
		switch r.URL.Query().Get("name") {
		case "vm1.example.org":
			_, _ = io.WriteString(w, `{"domain_records":[{"name":"vm1","type":"A","data":"203.0.113.5"}]}`)
		case "*.vm1.example.org":
			if conflict {
				_, _ = io.WriteString(w, `{"domain_records":[{"name":"*.vm1","type":"A","data":"203.0.113.99"}]}`)
			} else {
				_, _ = io.WriteString(w, `{"domain_records":[]}`)
			}
		default:
			t.Error("DigitalOcean requires fully qualified record filters")
		}
	}))
	defer server.Close()
	zone := apiDNSZone{client: server.Client(), baseURL: server.URL, provider: "digitalocean", name: "example.org", path: "/domains/example.org/records"}
	if err := fixturePublishDNS(context.Background(), zone, testVMDomain, testDNSRecords); err == nil || !strings.Contains(err.Error(), "conflicting A record") || len(created) != 0 {
		t.Fatalf("conflicting wildcard must prevent writes, got %v and %v", err, created)
	}
	conflict = false
	if err := fixturePublishDNS(context.Background(), zone, testVMDomain, testDNSRecords); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(created, []string{"*.vm1"}) {
		t.Errorf("created %v, want only the missing wildcard", created)
	}
}

func TestRoute53DomainAssignment(t *testing.T) {
	var posts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			t.Error("missing Route 53 signing")
		}
		w.Header().Set("Content-Type", "application/xml")
		switch {
		case strings.HasSuffix(r.URL.Path, "/hostedzone/Z123"):
			_, _ = io.WriteString(w, `<GetHostedZoneResponse><HostedZone><Id>/hostedzone/Z123</Id><Name>example.org.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone></GetHostedZoneResponse>`)
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/rrset"):
			_, _ = io.WriteString(w, `<ListResourceRecordSetsResponse><ResourceRecordSets></ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`)
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/rrset"):
			posts++
			var request struct {
				Changes []struct {
					Action string
					Set    struct {
						Name   string
						Values []string `xml:"ResourceRecords>ResourceRecord>Value"`
					} `xml:"ResourceRecordSet"`
				} `xml:"ChangeBatch>Changes>Change"`
			}
			if err := xml.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			if len(request.Changes) != 2 {
				t.Errorf("want two Route 53 record sets, got %+v", request.Changes)
			}
			for i, change := range request.Changes {
				wantName := testVMDomain + "."
				if i == 1 {
					wantName = "*." + wantName
				}
				if change.Action != "CREATE" || change.Set.Name != wantName || len(change.Set.Values) != 2 {
					t.Errorf("wrong Route 53 change: %+v", change)
				}
			}
			_, _ = io.WriteString(w, `<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C123</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>`)
		default:
			t.Errorf("unexpected Route 53 request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client := route53.NewFromConfig(aws.Config{
		Region: "us-east-1", HTTPClient: server.Client(),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "fixture-key", SecretAccessKey: "fixture-secret"}, nil
		}),
	}, func(o *route53.Options) { o.BaseEndpoint = aws.String(server.URL) })
	zone, err := route53ZoneFor(context.Background(), client, "example.org", "Z123")
	if err != nil {
		t.Fatal(err)
	}
	records := []dnsRecord{{Type: "A", Value: "203.0.113.5"}, {Type: "A", Value: "203.0.113.6"}}
	if err := fixturePublishDNS(context.Background(), zone, testVMDomain, records); err != nil {
		t.Fatal(err)
	}
	if posts != 1 {
		t.Fatalf("expected a single atomic record batch, got %d", posts)
	}
}

func TestDomainRegistryAndPrivateProfile(t *testing.T) {
	db := useTestStore(t)
	c := &vmConsole{}
	handler, err := c.handler("127.0.0.1:7742")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "http://127.0.0.1:7742/api/dns-profiles", bytes.NewBufferString(
		`{"name":"example","provider":"digitalocean","zone":"example.org","credentials":{"DO_AUTH_TOKEN":"fixture-secret"}}`))
	request.Header.Set("Origin", "http://127.0.0.1:7742")
	request.Header.Set("Content-Type", "application/json")
	for _, req := range []*http.Request{request, httptest.NewRequest("GET", "http://127.0.0.1:7742/api/dns-profiles", nil)} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "fixture-secret") {
			t.Fatalf("profile API must return metadata only, status %d", response.Code)
		}
	}
	var credentials string
	if err := db.QueryRow(`SELECT credentials FROM dns_profiles WHERE name = 'example'`).Scan(&credentials); err != nil ||
		!strings.Contains(credentials, "fixture-secret") {
		t.Fatal("DNS credentials were not stored in the database")
	}
	if path, _ := storePath(); func() bool { stat, err := os.Stat(path); return err != nil || stat.Mode().Perm() != 0600 }() {
		t.Fatal("the database holding DNS credentials must be private")
	}
	binding := assignedDomain{Domain: testVMDomain, VM: "studio/vm", VMID: "guest-id", Target: "203.0.113.5", Profile: "example"}
	if err := changeAssignedDomain(binding, func(saved *assignedDomain) error { saved.Ready = true; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, change := range []assignedDomain{
		{Domain: testVMDomain, VM: binding.VM, VMID: "replaced-guest", Target: binding.Target, Profile: binding.Profile},
		{Domain: "child." + testVMDomain, VM: "studio/other", VMID: "another-guest", Target: binding.Target, Profile: binding.Profile},
	} {
		if err := changeAssignedDomain(change, func(*assignedDomain) error { t.Fatal("unexpected assignment"); return nil }); err == nil {
			t.Errorf("accepted conflicting assignment for %s", change.Domain)
		}
	}
}

func TestManagedDNSConsoleCommands(t *testing.T) {
	req := consoleRequest{Action: "assign-domain", Host: "macstudio", Name: "vm1", VMID: "identity", Domain: &consoleDomain{
		Name: testVMDomain, DNSProfile: "example", Contact: "ops@example.org",
	}}
	commands, err := req.commands()
	want := [][]string{{"domain", "assign", "macstudio/vm1", testVMDomain, "--dns-profile=example", "--expect-id=identity",
		"--acme-email=ops@example.org"}}
	if err != nil || !reflect.DeepEqual(commands, want) {
		t.Fatalf("got %v, %v, want %v", commands, err, want)
	}
}

func fixturePublishDNS(ctx context.Context, zone dnsZone, domain string, desired []dnsRecord) error {
	changes, err := planDNS(ctx, zone, domain, desired, false)
	if err != nil || len(changes) == 0 {
		return err
	}
	_, err = zone.create(ctx, changes)
	return err
}

func TestApexAssignmentAndOwnedRecordRelease(t *testing.T) {
	var deleted []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted = append(deleted, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		switch r.URL.Query().Get("name") {
		case "example.org":
			_, _ = io.WriteString(w, `{"domain_records":[{"name":"@","type":"NS","data":"ns1.example.net."},{"id":1,"name":"@","type":"A","data":"203.0.113.5","ttl":300}]}`)
		case "*.example.org":
			_, _ = io.WriteString(w, `{"domain_records":[{"id":2,"name":"*","type":"A","data":"203.0.113.6","ttl":300}]}`)
		default:
			t.Error("expected a root or wildcard DNS lookup")
		}
	}))
	defer server.Close()
	zone := apiDNSZone{client: server.Client(), baseURL: server.URL, provider: "digitalocean", name: "example.org", path: "/records"}
	owned := []dnsChange{
		{Name: "example.org", dnsRecord: dnsRecord{Type: "A", Value: "203.0.113.5", ID: "1", TTL: 300}},
		{Name: "*.example.org", dnsRecord: dnsRecord{Type: "A", Value: "203.0.113.5", ID: "2", TTL: 300}},
	}
	if _, err := planDNS(context.Background(), zone, "example.org", testDNSRecords, true); err == nil || !strings.Contains(err.Error(), "*.example.org") {
		t.Fatalf("want wildcard address conflict after accepting the apex NS record, got %v", err)
	}
	if err := zone.remove(context.Background(), owned); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(deleted, []string{"/records/1"}) {
		t.Fatalf("must only remove the unchanged record, got %v", deleted)
	}
}

func TestManualDNSPlan(t *testing.T) {
	useTestStore(t)
	profile := dnsProfile{dnsProfileInfo: dnsProfileInfo{Name: "validation", Provider: "digitalocean", Zone: "managed.example"},
		Env: map[string]string{"DO_AUTH_TOKEN": "fixture"}}
	if err := saveDNSProfile(profile); err != nil {
		t.Fatal(err)
	}
	setTestRelayHost(t, relayHost{
		Target: "ubuntu@203.0.113.8", Port: 22, PublicAddress: "203.0.113.8",
	})
	network := &consoleNetwork{Relay: true, Domain: "app.custom.example", Validation: profile.Name, Contact: "ops@example.org"}
	target, records, err := manualDNSRecords(context.Background(), network.Domain, "203.0.113.8", profile)
	want := []dnsChange{
		{Name: network.Domain, dnsRecord: dnsRecord{Type: "A", Value: target}},
		{Name: "*." + network.Domain, dnsRecord: dnsRecord{Type: "A", Value: target}},
		challengeRecord(network.Domain, profile.Zone),
	}
	if err != nil || target != "203.0.113.8" || !reflect.DeepEqual(records, want) ||
		records[2].Name != "_acme-challenge.app.custom.example" || !strings.HasSuffix(records[2].Value, ".managed.example") {
		t.Fatalf("unexpected manual DNS plan: %s %v %v", target, records, err)
	}
}
