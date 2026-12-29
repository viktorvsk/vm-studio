package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

type dnsProfileInfo struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Zone     string `json:"zone"`
}

type dnsProfile struct {
	dnsProfileInfo
	Env map[string]string `json:"credentials"`
}

func (p *dnsProfile) validate() error {
	if !instanceName.MatchString(p.Name) {
		return errors.New("use a lowercase DNS profile name with up to 30 letters, numbers or hyphens")
	}
	zone, err := normalizeDomain(p.Zone)
	if err != nil || strings.Contains(p.Zone, "*") {
		return errors.New("enter the DNS zone, such as example.org")
	}
	p.Zone = zone
	return p.validateCredentials()
}

func (p *dnsProfile) validateCredentials() error {
	var required, optional []string
	switch p.Provider {
	case "route53":
		required = []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}
		optional = []string{"AWS_SESSION_TOKEN", "AWS_REGION", "AWS_HOSTED_ZONE_ID"}
		if p.Env != nil && p.Env["AWS_REGION"] == "" {
			p.Env["AWS_REGION"] = "us-east-1"
		}
		if id := p.Env["AWS_HOSTED_ZONE_ID"]; id != "" && !hostedZoneID.MatchString(id) {
			return errors.New("invalid Route 53 hosted zone ID")
		}
	case "cloudflare":
		required = []string{"CF_DNS_API_TOKEN"}
		optional = []string{"CF_ZONE_API_TOKEN"}
	case "digitalocean":
		required = []string{"DO_AUTH_TOKEN"}
	default:
		return errors.New("choose Route 53, Cloudflare or DigitalOcean")
	}
	for name, value := range p.Env {
		if (!slices.Contains(required, name) && !slices.Contains(optional, name)) || len(value) > 2048 ||
			strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("invalid DNS profile credentials")
		}
		if value == "" && slices.Contains(optional, name) {
			delete(p.Env, name)
		}
	}
	for _, name := range required {
		if p.Env[name] == "" {
			return fmt.Errorf("DNS profile requires %s", name)
		}
	}
	if data, err := json.MarshalIndent(p, "", "  "); err != nil || len(data) >= 4096 {
		return errors.New("DNS credentials exceed the profile size limit")
	}
	return nil
}

var hostedZoneID = regexp.MustCompile(`^[A-Z0-9]{1,32}$`)

func saveDNSProfile(profile dnsProfile) error {
	if err := profile.validate(); err != nil {
		return err
	}
	ctx := context.Background()
	return storeTx(ctx, func(tx *sql.Tx) error {
		old, err := readDNSProfileFrom(ctx, tx, profile.Name)
		if err == nil && (old.Provider != profile.Provider || old.Zone != profile.Zone) {
			return errors.New("use a new profile name for a different provider or zone")
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil && profile.Provider == "route53" && profile.Env["AWS_HOSTED_ZONE_ID"] == "" && old.Env["AWS_HOSTED_ZONE_ID"] != "" {
			profile.Env["AWS_HOSTED_ZONE_ID"] = old.Env["AWS_HOSTED_ZONE_ID"]
		}
		return upsertDNSProfile(ctx, tx, profile)
	}, "dns")
}

func upsertDNSProfile(ctx context.Context, tx execer, profile dnsProfile) error {
	credentials, err := json.Marshal(profile.Env)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO dns_profiles (name, provider, zone, credentials) VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET provider = excluded.provider, zone = excluded.zone, credentials = excluded.credentials`,
		profile.Name, profile.Provider, profile.Zone, string(credentials))
	return err
}

// readDNSProfile returns a saved profile; a missing one is os.ErrNotExist.
func readDNSProfile(name string) (dnsProfile, error) {
	db, err := store()
	if err != nil {
		return dnsProfile{}, err
	}
	return readDNSProfileFrom(context.Background(), db, name)
}

func readDNSProfileFrom(ctx context.Context, q querier, name string) (dnsProfile, error) {
	var profile dnsProfile
	if !instanceName.MatchString(name) {
		return profile, errors.New("select a DNS profile")
	}
	var credentials string
	err := q.QueryRowContext(ctx, `SELECT name, provider, zone, credentials FROM dns_profiles WHERE name = ?`, name).
		Scan(&profile.Name, &profile.Provider, &profile.Zone, &credentials)
	if errors.Is(err, sql.ErrNoRows) {
		return profile, fmt.Errorf("DNS profile %s: %w", name, os.ErrNotExist)
	}
	if err != nil {
		return profile, err
	}
	if json.Unmarshal([]byte(credentials), &profile.Env) != nil {
		return dnsProfile{}, errors.New("invalid saved DNS profile")
	}
	if err := profile.validate(); err != nil {
		return dnsProfile{}, err
	}
	return profile, nil
}

func dnsProfiles() ([]dnsProfileInfo, error) {
	db, err := store()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(context.Background(), `SELECT name, provider, zone FROM dns_profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []dnsProfileInfo{}
	for rows.Next() {
		var info dnsProfileInfo
		if err := rows.Scan(&info.Name, &info.Provider, &info.Zone); err != nil {
			return nil, err
		}
		result = append(result, info)
	}
	return result, rows.Err()
}

func dnsProfileCommand(args []string) error {
	if len(args) == 1 && args[0] == "list" {
		profiles, err := dnsProfiles()
		if err != nil {
			return err
		}
		return printJSON(profiles)
	}
	flags := flag.NewFlagSet("dns-profile save", flag.ContinueOnError)
	var profile dnsProfile
	flags.StringVar(&profile.Name, "name", "", "DNS profile name")
	flags.StringVar(&profile.Provider, "provider", "", "route53, cloudflare or digitalocean")
	flags.StringVar(&profile.Zone, "zone", "", "authoritative DNS zone, such as example.org")
	file := flags.String("credentials-file", "", "private JSON credentials file or - for stdin")
	if len(args) == 0 || args[0] != "save" {
		fmt.Fprintln(os.Stderr, "Use dns-profile list or dns-profile save:")
		flags.PrintDefaults()
		return flag.ErrHelp
	}
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	var data []byte
	var err error
	if *file == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 4097))
	} else {
		data, err = privateFile(*file, false)
	}
	if err != nil {
		return err
	}
	if len(data) > 4096 || json.Unmarshal(data, &profile.Env) != nil {
		return errors.New("enter DNS credentials as a JSON object")
	}
	if err := saveDNSProfile(profile); err != nil {
		return err
	}
	return printJSON(profile.dnsProfileInfo)
}

func (p dnsProfile) allows(domain string) error {
	if domain != p.Zone && !strings.HasSuffix(domain, "."+p.Zone) {
		return fmt.Errorf("choose %s or one of its subdomains for DNS profile %s", p.Zone, p.Name)
	}
	return nil
}

type assignedDomain struct {
	Domain      string      `json:"domain"`
	VM          string      `json:"vm"`
	VMID        string      `json:"vm_id"`
	Target      string      `json:"target"`
	Profile     string      `json:"dns_profile"`
	Ready       bool        `json:"dns_ready"`
	HTTPS       bool        `json:"https_ready"`
	Owned       []dnsChange `json:"owned,omitempty"`
	ZoneID      string      `json:"zone_id,omitempty"`
	Validation  string      `json:"validation_dns_profile,omitempty"`
	Contact     string      `json:"acme_email,omitempty"`
	Certificate bool        `json:"certificate_ready,omitempty"`
}

func readAssignedDomains(ctx context.Context, db rowsQuerier) ([]assignedDomain, error) {
	rows, err := db.QueryContext(ctx, `SELECT binding FROM domains ORDER BY rowid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	domains := []assignedDomain{}
	for rows.Next() {
		var data string
		var binding assignedDomain
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &binding); err != nil {
			return nil, errors.New("invalid saved domain")
		}
		domains = append(domains, binding)
	}
	return domains, rows.Err()
}

func listAssignedDomains() ([]assignedDomain, error) {
	db, err := store()
	if err != nil {
		return nil, err
	}
	return readAssignedDomains(context.Background(), db)
}

func saveAssignedDomain(ctx context.Context, tx execer, binding assignedDomain) error {
	data, err := json.Marshal(binding)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO domains (domain, binding) VALUES (?, ?)
		ON CONFLICT(domain) DO UPDATE SET binding = excluded.binding`, binding.Domain, string(data))
	return err
}

// changeAssignedDomain updates one binding while holding the DNS lease, which
// keeps DNS API changes and their records in step across processes.
func changeAssignedDomain(binding assignedDomain, update func(*assignedDomain) error) error {
	ctx := context.Background()
	unlock, err := storeLock(ctx, "dns")
	if err != nil {
		return err
	}
	defer unlock()
	domains, err := listAssignedDomains()
	if err != nil {
		return err
	}
	for i, saved := range domains {
		if saved.Domain == binding.Domain {
			if saved.VM != binding.VM || saved.VMID != binding.VMID || saved.Target != binding.Target || saved.Profile != binding.Profile {
				return fmt.Errorf("%s is already assigned to %s at %s", saved.Domain, saved.VM, saved.Target)
			}
			if err := update(&domains[i]); err != nil {
				return err
			}
			return storeTx(ctx, func(tx *sql.Tx) error { return saveAssignedDomain(ctx, tx, domains[i]) }, "dns")
		}
		if strings.HasSuffix(saved.Domain, "."+binding.Domain) || strings.HasSuffix(binding.Domain, "."+saved.Domain) {
			return fmt.Errorf("%s overlaps the wildcard already assigned to %s", binding.Domain, saved.Domain)
		}
	}
	if err := update(&binding); err != nil {
		return err
	}
	return storeTx(ctx, func(tx *sql.Tx) error { return saveAssignedDomain(ctx, tx, binding) }, "dns")
}

func publicDNSAddress(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedIPv4.Contains(ip)
}

var sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")

func domainTarget(ctx context.Context, value, domain string) (string, []dnsRecord, error) {
	var addresses []netip.Addr
	target := value
	if ip, err := netip.ParseAddr(value); err == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" || !publicDNSAddress(ip) {
			return "", nil, errors.New("enter a public ingress address or use a Rathole relay")
		}
		target, addresses = ip.String(), []netip.Addr{ip}
	} else {
		target, err = normalizeDomain(value)
		if err != nil || strings.Contains(value, "*") || target == domain || strings.HasSuffix(target, "."+domain) {
			return "", nil, errors.New("enter a public ingress IP address or an independent DNS name")
		}
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", target)
		if err != nil || len(addresses) == 0 {
			return "", nil, fmt.Errorf("the public ingress target %s has no DNS addresses", target)
		}
	}
	// Address records avoid giving the DNS-01 challenge a wildcard CNAME to follow.
	var records []dnsRecord
	for _, raw := range addresses {
		address := raw.Unmap()
		if !publicDNSAddress(address) {
			return "", nil, fmt.Errorf("%s resolves to a private address. Choose a public ingress or use a Rathole relay", target)
		}
		record := dnsRecord{Type: "AAAA", Value: address.String()}
		if address.Is4() {
			record.Type = "A"
		}
		if !slices.Contains(records, record) {
			records = append(records, record)
		}
	}
	return target, records, nil
}

func publishAssignedDomain(ctx context.Context, p dnsProfile, binding assignedDomain) (assignedDomain, error) {
	if err := p.allows(binding.Domain); err != nil {
		return binding, err
	}
	target, records, err := domainTarget(ctx, binding.Target, binding.Domain)
	if err != nil {
		return binding, err
	}
	binding.Target = target
	var publishErr error
	err = changeAssignedDomain(binding, func(saved *assignedDomain) error {
		zone, err := dnsAPI(ctx, p)
		if err != nil {
			return err
		}
		if saved.ZoneID != "" && saved.ZoneID != zone.identity() {
			return errors.New("the DNS profile now points to a different DNS zone")
		}
		changes, err := planDNS(ctx, zone, binding.Domain, records, binding.Domain == p.Zone)
		if err != nil {
			return err
		}
		if len(changes) != 0 {
			owned, err := zone.create(ctx, changes)
			if err != nil && len(owned) == 0 {
				return err
			}
			saved.Owned = append(saved.Owned, owned...)
			saved.ZoneID = zone.identity()
			publishErr = err
		}
		binding = *saved
		return nil
	})
	if err != nil {
		return binding, err
	}
	if publishErr != nil {
		return binding, publishErr
	}
	fmt.Fprintf(os.Stderr, "Checking that %s and *.%s resolve to %s.\n", binding.Domain, binding.Domain, target)
	if err := waitDeploymentDNS(ctx, binding.Domain, target); err != nil {
		return binding, err
	}
	err = changeAssignedDomain(binding, func(saved *assignedDomain) error {
		saved.Ready = true
		saved.Contact = binding.Contact
		if binding.Contact == "" {
			saved.Certificate = false
		}
		binding = *saved
		return nil
	})
	return binding, err
}

func domainOwner(row inventoryRow) string {
	return row.ID
}

func domainCommand(ctx context.Context, args []string) error {
	if len(args) == 1 && args[0] == "list" {
		domains, err := listAssignedDomains()
		if err != nil {
			return err
		}
		return printJSON(domains)
	}
	flags := flag.NewFlagSet("domain assign HOST/VM DOMAIN", flag.ContinueOnError)
	profile := flags.String("dns-profile", "", "saved DNS profile")
	target := flags.String("public-target", "", "public guest ingress IP or name for a VM without Rathole")
	email := flags.String("acme-email", "", "contact email for automatic wildcard TLS certificate issuance")
	expectID := flags.String("expect-id", "", "only act on this VM identity")
	timeout := flags.Duration("timeout", 5*time.Minute, "maximum wait for DNS and optional TLS issuance")
	if len(args) < 3 || args[0] != "assign" {
		fmt.Fprintln(os.Stderr, "Use domain list or domain assign HOST/VM DOMAIN:")
		flags.PrintDefaults()
		return flag.ErrHelp
	}
	if err := parse(flags, args[3:]); err != nil {
		return err
	}
	domain, err := normalizeDomain(args[2])
	if err != nil {
		return err
	}
	if *timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	if *email != "" && !mailbox(*email) {
		return errors.New("provide a valid --acme-email address")
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	p, err := readDNSProfile(*profile)
	if err != nil {
		return err
	}
	row, err := resolveVM(ctx, args[1])
	if err != nil {
		return err
	}
	if *expectID != "" && *expectID != row.ID {
		return errors.New("VM identity changed. Refresh the inventory")
	}
	if row.Backend == tartBackend {
		return errors.New("managed domains are available only for Ubuntu guests")
	}
	if row.Relay != "" {
		if row.Domain != "" && (row.Domain != domain || *target != "") {
			return fmt.Errorf("choose the domain already routed by this VM's Rathole relay (%s)", row.Domain)
		}
		if *target == "" {
			*target, _, err = net.SplitHostPort(row.Relay)
			if err != nil {
				return errors.New("invalid Rathole endpoint in the VM inventory")
			}
		}
	} else if *target == "" {
		*target = row.IP
	}
	binding, err := publishAssignedDomain(ctx, p, assignedDomain{
		Domain: domain, VM: row.Host + "/" + row.Name, VMID: domainOwner(row), Target: *target, Profile: p.Name, Contact: *email,
	})
	if err != nil {
		return err
	}
	if *email != "" {
		m := machine{dir: row.stateDir, lab: row.lab, remote: row.remote}
		if err := m.installDomainCertificate(ctx, binding, p); err != nil {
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
	}
	return printJSON(binding)
}
