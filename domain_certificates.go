package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"
)

const guestTLS = "/opt/vm-studio/tls"

//go:embed guest/tls-renew.sh
var tlsRenewScript []byte

//go:embed guest/vm-tls.service
var vmTLSService []byte

//go:embed guest/vm-tls.timer
var vmTLSTimer []byte

type dnsSettings struct {
	Email    string            `json:"email"`
	Provider string            `json:"provider"`
	Env      map[string]string `json:"env"`
	HTTPPort int               `json:"http_port,omitempty"`
}

type guestFile struct {
	name, mode string
	data       []byte
}

func challengeRecord(domain, zone string) dnsChange {
	sum := sha256.Sum256([]byte(domain))
	return dnsChange{Name: "_acme-challenge." + domain, dnsRecord: dnsRecord{
		Type: "CNAME", Value: fmt.Sprintf("vm-studio-%x.%s", sum[:8], zone),
	}}
}

func manualDNSRecords(ctx context.Context, domain, target string, validation dnsProfile) (string, []dnsChange, error) {
	changes := []dnsChange{}
	if target != "" {
		normalized, records, err := domainTarget(ctx, target, domain)
		if err != nil {
			return "", nil, err
		}
		target = normalized
		for _, name := range []string{domain, "*." + domain} {
			for _, record := range records {
				changes = append(changes, dnsChange{Name: name, dnsRecord: record})
			}
		}
	}
	if validation.Name != "" {
		changes = append(changes, challengeRecord(domain, validation.Zone))
	}
	return target, changes, nil
}

func saveManualDomain(ctx context.Context, binding assignedDomain, validation dnsProfile, wait bool) (assignedDomain, error) {
	target, records, err := manualDNSRecords(ctx, binding.Domain, binding.Target, validation)
	if err != nil {
		return binding, err
	}
	binding.Target = target
	fmt.Fprintln(os.Stderr, "Create these DNS records with your DNS provider:")
	for _, record := range records {
		fmt.Fprintf(os.Stderr, "%s  %s  %s\n", record.Name, record.Type, record.Value)
	}
	err = changeAssignedDomain(binding, func(saved *assignedDomain) error {
		if saved.Validation != binding.Validation {
			saved.Certificate = false
		}
		saved.Validation = binding.Validation
		saved.Contact = binding.Contact
		binding = *saved
		return nil
	})
	if err != nil {
		return binding, err
	}
	if wait {
		if err := waitDeploymentDNS(ctx, binding.Domain, binding.Target); err != nil {
			return binding, err
		}
		binding.Ready = true
	} else {
		binding.Ready = deploymentDNSMatches(ctx, binding.Domain, binding.Target)
		if !binding.Ready {
			fmt.Fprintln(os.Stderr, "DNS is pending. Save networking again after publishing the records to check them.")
		}
	}
	err = changeAssignedDomain(binding, func(saved *assignedDomain) error {
		saved.Ready = binding.Ready
		binding = *saved
		return nil
	})
	return binding, err
}

func waitChallengeDelegation(ctx context.Context, domain string, validation dnsProfile) error {
	record := challengeRecord(domain, validation.Zone)
	for {
		check, cancel := context.WithTimeout(ctx, 10*time.Second)
		found, err := net.DefaultResolver.LookupCNAME(check, record.Name+".")
		cancel()
		if err == nil && dnsName(found) == record.Value {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s CNAME %s: %w", record.Name, record.Value, ctx.Err())
		case <-time.After(5 * time.Second):
		}
	}
}

func (m machine) installDomainCertificate(ctx context.Context, binding assignedDomain, profile dnsProfile) error {
	config, err := json.Marshal(dnsSettings{Provider: profile.Provider, Env: profile.Env, Email: binding.Contact})
	if err != nil {
		return err
	}
	for _, file := range []guestFile{
		{guestTLS + "/renew.sh", "0700", tlsRenewScript},
		{"/etc/systemd/system/vm-studio-tls.service", "0644", vmTLSService},
		{"/etc/systemd/system/vm-studio-tls.timer", "0644", vmTLSTimer},
	} {
		if err := m.installGuestFile(ctx, file.name, file.mode, file.data); err != nil {
			return err
		}
	}
	// The timer and manual issuance share the same lock as the configuration update.
	const configure = `set -eu
umask 077
cd /opt/vm-studio/tls
exec 9> certificate.lock
flock 9
printf '%s\n' "$1" > domain
cat > dns.json`
	if err := stream(m.guest(ctx, "sh", "-c", configure, "configure-certificate", binding.Domain), bytes.NewReader(config)); err != nil {
		return err
	}
	for _, command := range [][]string{
		{"sh", "-ec", "if ! test -x /usr/bin/lego; then apt-get -q update && DEBIAN_FRONTEND=noninteractive apt-get -qy install lego; fi"},
		{"systemctl", "daemon-reload"},
		{guestTLS + "/renew.sh", guestTLS, "wildcard"},
		{"systemctl", "enable", "--now", "vm-studio-tls.timer"},
	} {
		if err := stream(m.guest(ctx, command...), nil); err != nil {
			return err
		}
	}
	return nil
}

func (m machine) stopDomainCertificate(ctx context.Context) error {
	const disable = `set -eu
test -f /etc/systemd/system/vm-studio-tls.timer || exit 0
cd /opt/vm-studio/tls
systemctl disable --now vm-studio-tls.timer
systemctl stop vm-studio-tls.service
exec 9> certificate.lock
flock 9
rm -f dns.json`
	return stream(m.guest(ctx, "sh", "-c", disable), nil)
}
