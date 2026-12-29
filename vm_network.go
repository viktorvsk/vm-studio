package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type consoleNetwork struct {
	Relay      bool   `json:"relay"`
	Domain     string `json:"domain"`
	DNSProfile string `json:"dns_profile"`
	Validation string `json:"validation_dns_profile"`
	Contact    string `json:"acme_email"`
	Target     string `json:"target"`
}

func (n consoleNetwork) validate() (dnsProfile, error) {
	if n.Domain == "" && n.DNSProfile == "" && n.Validation == "" && n.Contact == "" {
		return dnsProfile{}, nil
	}
	domain, err := normalizeDomain(n.Domain)
	if err != nil {
		return dnsProfile{}, err
	}
	if n.DNSProfile != "" && n.Validation != "" {
		return dnsProfile{}, errors.New("choose managed DNS or a separate certificate validation zone")
	}
	if n.Contact != "" && (!mailbox(n.Contact) || n.DNSProfile == "" && n.Validation == "") {
		return dnsProfile{}, errors.New("provide a valid ACME email and a DNS profile for automatic certificates")
	}
	if n.Validation != "" {
		if n.Contact == "" {
			return dnsProfile{}, errors.New("provide the ACME email for automatic certificates")
		}
		return readDNSProfile(n.Validation)
	}
	if n.DNSProfile == "" {
		return dnsProfile{}, nil
	}
	profile, err := readDNSProfile(n.DNSProfile)
	if err != nil {
		return dnsProfile{}, err
	}
	return profile, profile.allows(domain)
}

func (n consoleNetwork) command(host, name, vmID string) []string {
	if host == "" {
		host = "local"
	}
	args := []string{"network", host + "/" + name}
	if vmID != "" {
		args = append(args, "--expect-id="+vmID)
	}
	if n.Relay {
		args = append(args, "--rathole")
	}
	if n.Domain != "" {
		args = append(args, "--domain="+n.Domain)
	}
	if n.DNSProfile != "" {
		args = append(args, "--dns-profile="+n.DNSProfile)
	}
	if n.Validation != "" {
		args = append(args, "--validation-dns-profile="+n.Validation)
	}
	if n.Contact != "" {
		args = append(args, "--acme-email="+n.Contact)
	}
	if n.Target != "" {
		args = append(args, "--public-target="+n.Target)
	}
	return args
}

func (h relayHost) args() []string {
	args := []string{"--relay-target=" + h.Target}
	if h.Port > 0 && h.Port != 22 {
		args = append(args, "--relay-port="+strconv.Itoa(h.Port))
	}
	if h.Identity != "" {
		args = append(args, "--relay-identity="+h.Identity)
	}
	if h.UseSudo {
		args = append(args, "--relay-sudo")
	}
	if h.PublicAddress != "" {
		args = append(args, "--public-address="+h.PublicAddress)
	}
	if h.TraefikNetwork != "" {
		args = append(args, "--traefik-network="+h.TraefikNetwork)
	}
	return args
}

func requiredRelayHost() (relayHost, error) {
	host, err := readRelayHost()
	if err == nil && host.Target == "" {
		err = errors.New("configure a public relay host first with 'vm-studio relay-host set user@host' or in Settings")
	}
	return host, err
}

func lockVMNetwork(row inventoryRow) (func(), error) {
	id := sha256.Sum256([]byte(row.Host + "/" + row.Name + "/" + row.ID))
	return storeLock(context.Background(), fmt.Sprintf("vm-network:%x", id[:12]))
}

func cleanupVMNetwork(ctx context.Context, row inventoryRow) error {
	domains, err := listAssignedDomains()
	if err != nil {
		return err
	}
	name := row.Host + "/" + row.Name
	for _, binding := range domains {
		if binding.VM == name && binding.VMID == domainOwner(row) {
			if err := releaseDomain(ctx, binding); err != nil {
				return err
			}
		}
	}
	relays, err := managedRelays()
	if err != nil {
		return err
	}
	for _, relay := range relays {
		if relay.VM == name && relay.VMID == domainOwner(row) {
			if err := omitRelay(ctx, []string{relay.Name, "--expect-id=" + relay.ID, "--yes"}); err != nil {
				return err
			}
		}
	}
	return nil
}

func releaseDomain(ctx context.Context, binding assignedDomain) error {
	unlock, err := storeLock(ctx, "dns")
	if err != nil {
		return err
	}
	defer unlock()
	saved, err := listAssignedDomains()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(saved, func(d assignedDomain) bool {
		return d.Domain == binding.Domain && d.VM == binding.VM && d.VMID == binding.VMID
	})
	if i < 0 {
		return nil
	}
	binding = saved[i]
	if len(binding.Owned) != 0 {
		profile, err := readDNSProfile(binding.Profile)
		if err != nil {
			return err
		}
		zone, err := dnsAPI(ctx, profile)
		if err != nil {
			return err
		}
		if binding.ZoneID != zone.identity() {
			return errors.New("the DNS profile now points to a different DNS zone")
		}
		if err := zone.remove(ctx, binding.Owned); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "Released %s and its wildcard.\n", binding.Domain)
	return storeTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM domains WHERE domain = ?`, binding.Domain)
		return err
	}, "dns")
}

func checkDNSReplacement(ctx context.Context, binding assignedDomain) error {
	profile, err := readDNSProfile(binding.Profile)
	if err != nil {
		return err
	}
	zone, err := dnsAPI(ctx, profile)
	if err != nil {
		return err
	}
	if binding.ZoneID != zone.identity() {
		return errors.New("the existing DNS records are managed outside vm-studio")
	}
	for _, name := range []string{binding.Domain, "*." + binding.Domain} {
		rows, err := zone.records(ctx, name)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if row.Type != "A" && row.Type != "AAAA" && row.Type != "CNAME" {
				continue
			}
			if !slices.ContainsFunc(binding.Owned, func(owned dnsChange) bool {
				return owned.Name == name && row.ID == owned.ID && row.TTL == owned.TTL && row.matches(owned.dnsRecord)
			}) {
				return fmt.Errorf("%s has a DNS record managed outside vm-studio", name)
			}
		}
	}
	return nil
}

func waitDeploymentDNS(ctx context.Context, domain, target string) error {
	for {
		if deploymentDNSMatches(ctx, domain, target) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for %s and *.%s to resolve to %s: %w", domain, domain, target, ctx.Err())
		case <-time.After(5 * time.Second):
		}
	}
}

func deploymentDNSMatches(ctx context.Context, domain, target string) bool {
	var probe [6]byte
	if _, err := rand.Read(probe[:]); err != nil {
		return false
	}
	// Avoid caching an NXDOMAIN for the wildcard probe while DNS is being set up.
	wildcard := "vm-studio-" + hex.EncodeToString(probe[:]) + "." + domain
	check, cancel := context.WithTimeout(ctx, 10*time.Second)
	expected, err := net.DefaultResolver.LookupIPAddr(check, target)
	ok := err == nil && len(expected) != 0
	for _, name := range []string{domain, wildcard} {
		if ok {
			addresses, err := net.DefaultResolver.LookupIPAddr(check, name)
			ok = err == nil && dnsAddressesMatch(addresses, expected)
		}
	}
	cancel()
	return ok
}

func dnsAddressesMatch(actual, expected []net.IPAddr) bool {
	if len(actual) == 0 {
		return false
	}
	for _, address := range actual {
		match := false
		for _, target := range expected {
			match = match || address.IP.Equal(target.IP)
		}
		if !match {
			return false
		}
	}
	return true
}

func networkCommand(ctx context.Context, args []string) error {
	var input consoleNetwork
	flags := flag.NewFlagSet("network HOST/VM", flag.ContinueOnError)
	flags.BoolVar(&input.Relay, "rathole", false, "enable Rathole on the saved public relay host")
	flags.StringVar(&input.Domain, "domain", "", "publish a base domain and its wildcard")
	flags.StringVar(&input.DNSProfile, "dns-profile", "", "saved DNS profile for the domain")
	flags.StringVar(&input.Validation, "validation-dns-profile", "", "issue certificates through a DNS-01 CNAME to this saved profile")
	flags.StringVar(&input.Contact, "acme-email", "", "issue and renew a certificate for the base and wildcard domain")
	flags.StringVar(&input.Target, "public-target", "", "public guest ingress IP or name for a VM without Rathole")
	vmID := flags.String("expect-id", "", "only act on this VM identity")
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		flags.Usage()
		if len(args) == 0 {
			return flag.ErrHelp
		}
		return nil
	}
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	if input.Domain != "" {
		var err error
		input.Domain, err = normalizeDomain(input.Domain)
		if err != nil {
			return err
		}
	}
	profile, err := input.validate()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	row, err := resolveVM(ctx, args[0])
	if err != nil {
		return err
	}
	if *vmID != "" && row.ID != *vmID {
		return errors.New("VM identity changed. Refresh the inventory")
	}
	if row.Backend == tartBackend {
		return errors.New("managed networking is available only for Ubuntu guests")
	}
	unlock, err := lockVMNetwork(row)
	if err != nil {
		return err
	}
	defer unlock()
	selector := row.Host + "/" + row.Name
	fresh, err := resolveVM(ctx, selector)
	if err != nil {
		return err
	}
	if fresh.ID != row.ID {
		return errors.New("VM identity changed. Refresh the inventory")
	}
	row = fresh
	domains, err := listAssignedDomains()
	if err != nil {
		return err
	}
	own := func(d assignedDomain) bool { return d.VM == selector && d.VMID == domainOwner(row) }
	i := slices.IndexFunc(domains, own)
	var previous assignedDomain
	if i >= 0 {
		previous = domains[i]
	}
	if input.Domain != "" {
		for _, d := range domains {
			if !own(d) && (d.Domain == input.Domain || strings.HasSuffix(d.Domain, "."+input.Domain) || strings.HasSuffix(input.Domain, "."+d.Domain)) {
				return fmt.Errorf("%s overlaps the domain already assigned to %s", input.Domain, d.VM)
			}
		}
	}
	relays, err := managedRelays()
	if err != nil {
		return err
	}
	var relay *managedRelay
	if index := slices.IndexFunc(relays, func(r managedRelay) bool { return r.VM == selector && r.VMID == row.ID }); index >= 0 {
		relay = &relays[index]
	}
	if row.Relay != "" && relay == nil && (!input.Relay || input.Domain != row.Domain) {
		return errors.New("this VM's relay was configured outside vm-studio and cannot be changed here")
	}
	replaceRelay := relay != nil && (!input.Relay || relay.Domain != input.Domain)
	newRelay := input.Relay && (replaceRelay || row.Relay == "")
	if newRelay && (row.Status != "running" || !row.Ready) {
		return errors.New("start the VM before changing its relay")
	}
	var dest relayHost
	var publicRelayHost *relayHost
	target := input.Target
	if input.Relay {
		if relay != nil {
			dest = relay.Host
		} else if row.Relay != "" {
			target, _, err = net.SplitHostPort(row.Relay)
			if err != nil {
				return err
			}
		} else {
			dest, err = requiredRelayHost()
			if err != nil {
				return err
			}
		}
		if newRelay {
			addr, err := dest.resolvePublicAddress(ctx)
			if err != nil {
				return err
			}
			dest.PublicAddress = addr
			publicRelayHost = &dest
			target = dest.PublicAddress
		} else if dest.PublicAddress != "" {
			target = dest.PublicAddress
		}
	} else if target == "" {
		target = row.IP
	}
	if input.Domain != "" {
		var records []dnsRecord
		if target == "" {
			return errors.New("the VM has no public IP. Connect it through Rathole")
		}
		target, records, err = domainTarget(ctx, target, input.Domain)
		if err != nil {
			return err
		}
		// Check a new name before releasing a working route.
		if input.DNSProfile != "" && (previous.Domain != input.Domain || previous.Target == target) {
			zone, err := dnsAPI(ctx, profile)
			if err != nil {
				return err
			}
			if _, err := planDNS(ctx, zone, input.Domain, records, input.Domain == profile.Zone); err != nil {
				return err
			}
		}
	}
	m := machine{dir: row.stateDir, lab: row.lab, remote: row.remote}
	stopCertificate := previous.Contact != "" && (previous.Domain != input.Domain || input.Contact == "" || previous.Profile != input.DNSProfile || previous.Validation != input.Validation)
	if (stopCertificate || input.Contact != "") && (row.Status != "running" || !row.Ready) {
		return errors.New("start the VM before changing its certificate settings")
	}
	replaceDomain := previous.Domain != "" && (previous.Domain != input.Domain || previous.Target != target || previous.Profile != input.DNSProfile)
	if replaceDomain && previous.Profile != "" && previous.Domain == input.Domain && previous.Target != target {
		if err := checkDNSReplacement(ctx, previous); err != nil {
			return err
		}
	}
	if stopCertificate {
		if err := m.stopDomainCertificate(ctx); err != nil {
			return err
		}
	}
	if replaceDomain {
		if err := releaseDomain(ctx, previous); err != nil {
			return err
		}
	}
	if replaceRelay {
		if err := omitRelay(ctx, []string{relay.Name, "--expect-id=" + relay.ID, "--yes"}); err != nil {
			return err
		}
	}
	if newRelay {
		attachArgs := append([]string{selector, "--expect-id=" + row.ID}, dest.args()...)
		if input.Domain != "" {
			attachArgs = append(attachArgs, "--domain="+input.Domain)
		}
		if err := attachRelayOnHost(ctx, attachArgs, publicRelayHost, input.Domain == ""); err != nil {
			return err
		}
	} else if input.Relay && relay != nil && row.Status == "running" {
		// The guest can have saved its configuration before the last public
		// probe completed. Confirm the route before reporting a successful retry.
		if err := verifyRelaySSH(ctx, row, relay.relayDeployment); err != nil {
			return err
		}
	}
	if input.Domain == "" {
		return nil
	}
	binding := assignedDomain{
		Domain: input.Domain, VM: selector, VMID: row.ID, Target: target, Profile: input.DNSProfile,
		Validation: input.Validation, Contact: input.Contact,
	}
	if input.DNSProfile != "" {
		binding, err = publishAssignedDomain(ctx, profile, binding)
	} else {
		binding, err = saveManualDomain(ctx, binding, profile, input.Contact != "")
	}
	if err != nil {
		return err
	}
	if input.Contact == "" {
		return printJSON(binding)
	}
	if input.Validation != "" {
		if err := waitChallengeDelegation(ctx, input.Domain, profile); err != nil {
			return err
		}
	}
	if err := m.installDomainCertificate(ctx, binding, profile); err != nil {
		return fmt.Errorf("issuing or renewing the VM's certificate: %w", err)
	}
	err = changeAssignedDomain(binding, func(saved *assignedDomain) error {
		saved.Certificate = true
		binding = *saved
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Certificate and private key are available inside the VM at %s/certs. Configure your workload to use them.\n", guestTLS)
	return printJSON(binding)
}
