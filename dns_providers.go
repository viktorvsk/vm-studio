package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
)

type dnsRecord struct {
	Type    string `json:"type"`
	Value   string `json:"value"`
	Proxied bool   `json:"proxied,omitempty"`
	ID      string `json:"id,omitempty"`
	TTL     int64  `json:"ttl,omitempty"`
}

type dnsChange struct {
	Name string `json:"name"`
	dnsRecord
}

type dnsZone interface {
	identity() string
	records(context.Context, string) ([]dnsRecord, error)
	create(context.Context, []dnsChange) ([]dnsChange, error)
	remove(context.Context, []dnsChange) error
}

func planDNS(ctx context.Context, zone dnsZone, domain string, desired []dnsRecord, apex bool) ([]dnsChange, error) {
	var changes []dnsChange
	for _, name := range []string{domain, "*." + domain} {
		records, err := zone.records(ctx, name)
		if err != nil {
			return nil, err
		}
		for _, record := range records {
			if apex && name == domain && record.Type == "NS" {
				continue
			}
			if record.Type != "A" && record.Type != "AAAA" && record.Type != "CNAME" && record.Type != "NS" {
				continue
			}
			if !slices.ContainsFunc(desired, func(wanted dnsRecord) bool { return record.matches(wanted) }) {
				return nil, fmt.Errorf("%s has a conflicting %s record. Review it in your DNS provider before assigning this domain", name, record.Type)
			}
		}
		for _, wanted := range desired {
			if !slices.ContainsFunc(records, func(record dnsRecord) bool { return record.matches(wanted) }) {
				changes = append(changes, dnsChange{Name: name, dnsRecord: wanted})
			}
		}
	}
	return changes, nil
}

func (r dnsRecord) matches(wanted dnsRecord) bool {
	ip := net.ParseIP(r.Value)
	return !r.Proxied && r.Type == wanted.Type && ip != nil && ip.Equal(net.ParseIP(wanted.Value))
}

func dnsName(value string) string {
	return strings.TrimSuffix(strings.ToLower(value), ".")
}

type apiDNSZone struct {
	client   *http.Client
	baseURL  string
	token    string
	provider string
	name     string
	path     string
}

func (z apiDNSZone) identity() string { return z.provider + ":" + z.path }

func httpDNSClient() *http.Client {
	return &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func dnsAPI(ctx context.Context, p dnsProfile) (dnsZone, error) {
	switch p.Provider {
	case "route53":
		return route53ZoneFor(ctx, newRoute53Client(p), p.Zone, p.Env["AWS_HOSTED_ZONE_ID"])
	case "cloudflare":
		zone := apiDNSZone{client: httpDNSClient(), baseURL: "https://api.cloudflare.com/client/v4",
			token: p.Env["CF_DNS_API_TOKEN"], provider: p.Provider, name: p.Zone}
		return zone.cloudflareZone(ctx, p.Env["CF_ZONE_API_TOKEN"])
	case "digitalocean":
		return apiDNSZone{client: httpDNSClient(), baseURL: "https://api.digitalocean.com/v2",
			token: p.Env["DO_AUTH_TOKEN"], provider: p.Provider, name: p.Zone, path: "/domains/" + p.Zone + "/records"}, nil
	default:
		return nil, errors.New("unknown DNS provider")
	}
}

func newRoute53Client(p dnsProfile) *route53.Client {
	key := aws.Credentials{AccessKeyID: p.Env["AWS_ACCESS_KEY_ID"], SecretAccessKey: p.Env["AWS_SECRET_ACCESS_KEY"],
		SessionToken: p.Env["AWS_SESSION_TOKEN"], Source: "vm-studio DNS profile"}
	return route53.NewFromConfig(aws.Config{Region: p.Env["AWS_REGION"], HTTPClient: httpDNSClient(),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return key, nil })})
}

func (z apiDNSZone) request(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, z.baseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+z.token)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := z.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s DNS API: %w", z.provider, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s DNS API returned HTTP %d for %s", z.provider, resp.StatusCode, method)
	}
	if output != nil && json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(output) != nil {
		return fmt.Errorf("%s DNS API returned invalid JSON", z.provider)
	}
	return nil
}

func (z apiDNSZone) cloudflareZone(ctx context.Context, zoneToken string) (dnsZone, error) {
	var response struct {
		Success bool
		Result  []struct{ ID, Name, Status string }
	}
	query := url.Values{"name": {z.name}, "status": {"active"}, "per_page": {"50"}}
	lookup := z
	if zoneToken != "" {
		lookup.token = zoneToken
	}
	if err := lookup.request(ctx, http.MethodGet, "/zones?"+query.Encode(), nil, &response); err != nil {
		return nil, err
	}
	if !response.Success || len(response.Result) != 1 || dnsName(response.Result[0].Name) != z.name || response.Result[0].Status != "active" || response.Result[0].ID == "" {
		return nil, fmt.Errorf("Cloudflare did not return one active zone for %s", z.name)
	}
	z.path = "/zones/" + url.PathEscape(response.Result[0].ID) + "/dns_records"
	return z, nil
}

func (z apiDNSZone) records(ctx context.Context, name string) ([]dnsRecord, error) {
	var records []dnsRecord
	for page := 1; ; page++ {
		query := url.Values{"per_page": {"100"}, "page": {strconv.Itoa(page)}}
		if z.provider == "cloudflare" {
			query.Set("name.exact", name)
			var result struct {
				Success bool
				Result  []struct {
					ID, Name, Type, Content string
					Proxied                 bool
					TTL                     int64
				}
				Info struct {
					Pages int `json:"total_pages"`
				} `json:"result_info"`
			}
			if err := z.request(ctx, http.MethodGet, z.path+"?"+query.Encode(), nil, &result); err != nil {
				return nil, err
			}
			if !result.Success {
				return nil, errors.New("Cloudflare rejected the DNS record lookup")
			}
			for _, row := range result.Result {
				if dnsName(row.Name) == name {
					records = append(records, dnsRecord{Type: row.Type, Value: row.Content, Proxied: row.Proxied, ID: row.ID, TTL: row.TTL})
				}
			}
			if page >= result.Info.Pages {
				return records, nil
			}
		} else {
			query.Set("name", name)
			var result struct {
				Records []struct {
					Name, Type, Data string
					ID, TTL          int64
				} `json:"domain_records"`
				Links struct {
					Pages struct{ Next string }
				}
			}
			if err := z.request(ctx, http.MethodGet, z.path+"?"+query.Encode(), nil, &result); err != nil {
				return nil, err
			}
			relative := z.relative(name)
			for _, row := range result.Records {
				if dnsName(row.Name) == relative || dnsName(row.Name) == name {
					records = append(records, dnsRecord{Type: row.Type, Value: row.Data, ID: strconv.FormatInt(row.ID, 10), TTL: row.TTL})
				}
			}
			if result.Links.Pages.Next == "" {
				return records, nil
			}
		}
	}
}

func (z apiDNSZone) create(ctx context.Context, changes []dnsChange) ([]dnsChange, error) {
	if z.provider == "cloudflare" {
		posts := make([]map[string]any, 0, len(changes))
		for _, record := range changes {
			posts = append(posts, map[string]any{"name": record.Name, "type": record.Type, "content": record.Value, "ttl": 300, "proxied": false})
		}
		var response struct {
			Success bool
			Result  struct {
				Posts []struct {
					ID, Name, Type, Content string
					TTL                     int64
				}
			}
		}
		if err := z.request(ctx, http.MethodPost, z.path+"/batch", map[string]any{"posts": posts}, &response); err != nil {
			return nil, err
		}
		if !response.Success {
			return nil, errors.New("Cloudflare rejected the DNS record batch")
		}
		var owned []dnsChange
		for _, row := range response.Result.Posts {
			record := dnsRecord{Type: row.Type, Value: row.Content, ID: row.ID, TTL: row.TTL}
			if row.ID != "" && slices.ContainsFunc(changes, func(wanted dnsChange) bool {
				return dnsName(row.Name) == wanted.Name && record.matches(wanted.dnsRecord)
			}) {
				owned = append(owned, dnsChange{Name: dnsName(row.Name), dnsRecord: record})
			}
		}
		return owned, nil
	}
	var owned []dnsChange
	for _, record := range changes {
		row := map[string]any{"name": z.relative(record.Name), "type": record.Type, "data": record.Value, "ttl": 300}
		var response struct {
			Record struct{ ID, TTL int64 } `json:"domain_record"`
		}
		if err := z.request(ctx, http.MethodPost, z.path, row, &response); err != nil {
			return owned, err
		}
		if response.Record.ID > 0 {
			record.ID = strconv.FormatInt(response.Record.ID, 10)
			record.TTL = response.Record.TTL
			owned = append(owned, record)
		}
	}
	return owned, nil
}

func (z apiDNSZone) remove(ctx context.Context, records []dnsChange) error {
	for _, record := range records {
		current, err := z.records(ctx, record.Name)
		if err != nil {
			return err
		}
		// If records were edited outside vm-studio, preserve them.
		if slices.ContainsFunc(current, func(row dnsRecord) bool {
			return record.ID != "" && row.ID == record.ID && row.matches(record.dnsRecord) && row.TTL == record.TTL
		}) {
			if err := z.request(ctx, http.MethodDelete, z.path+"/"+url.PathEscape(record.ID), nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func (z apiDNSZone) relative(name string) string {
	if name == z.name {
		return "@"
	}
	return strings.TrimSuffix(name, "."+z.name)
}

type route53Zone struct {
	client *route53.Client
	id     string
}

func (z route53Zone) identity() string { return "route53:" + z.id }

func route53ZoneFor(ctx context.Context, client *route53.Client, name, id string) (dnsZone, error) {
	if id != "" {
		result, err := client.GetHostedZone(ctx, &route53.GetHostedZoneInput{Id: aws.String(id)})
		if err != nil || result.HostedZone == nil || dnsName(aws.ToString(result.HostedZone.Name)) != name ||
			(result.HostedZone.Config != nil && result.HostedZone.Config.PrivateZone) {
			return nil, fmt.Errorf("could not read public Route 53 hosted zone %s using the supplied zone ID", name)
		}
		return route53Zone{client, id}, nil
	}

	result, err := client.ListHostedZonesByName(ctx, &route53.ListHostedZonesByNameInput{DNSName: aws.String(name)})
	if err != nil {
		return nil, fmt.Errorf("Route 53 could not list hosted zones: %w", err)
	}
	for _, zone := range result.HostedZones {
		if dnsName(aws.ToString(zone.Name)) != name || zone.Config != nil && zone.Config.PrivateZone {
			continue
		}
		if id != "" {
			return nil, fmt.Errorf("multiple public Route 53 zones match %s. Specify a hosted zone ID", name)
		}
		id = strings.TrimPrefix(aws.ToString(zone.Id), "/hostedzone/")
	}
	if id == "" || (result.IsTruncated && dnsName(aws.ToString(result.NextDNSName)) == name) {
		return nil, fmt.Errorf("could not identify one public Route 53 zone for %s. Check the zone or specify its ID", name)
	}
	return route53Zone{client, id}, nil
}

func (z route53Zone) records(ctx context.Context, name string) ([]dnsRecord, error) {
	input := &route53.ListResourceRecordSetsInput{HostedZoneId: &z.id, StartRecordName: aws.String(name)}
	pages := route53.NewListResourceRecordSetsPaginator(z.client, input)
	var records []dnsRecord
	for pages.HasMorePages() {
		result, err := pages.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("Route 53 DNS record lookup: %w", err)
		}
		for _, set := range result.ResourceRecordSets {
			setName := strings.ReplaceAll(dnsName(aws.ToString(set.Name)), `\052`, "*")
			if setName != name {
				return records, nil
			}
			if set.AliasTarget != nil || len(set.ResourceRecords) == 0 {
				records = append(records, dnsRecord{Type: string(set.Type)})
			}
			for _, record := range set.ResourceRecords {
				records = append(records, dnsRecord{Type: string(set.Type), Value: aws.ToString(record.Value), Proxied: set.SetIdentifier != nil, TTL: aws.ToInt64(set.TTL)})
			}
		}
	}
	return records, nil
}

func (z route53Zone) change(ctx context.Context, changes []dnsChange, action types.ChangeAction) error {
	batch := &types.ChangeBatch{}
	sets := map[[2]string]*types.ResourceRecordSet{}
	for _, record := range changes {
		key := [2]string{record.Name, record.Type}
		set := sets[key]
		if set == nil {
			set = &types.ResourceRecordSet{Name: aws.String(record.Name + "."), Type: types.RRType(record.Type), TTL: aws.Int64(record.TTL)}
			sets[key] = set
			batch.Changes = append(batch.Changes, types.Change{Action: action, ResourceRecordSet: set})
		}
		set.ResourceRecords = append(set.ResourceRecords, types.ResourceRecord{Value: aws.String(record.Value)})
	}
	_, err := z.client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{HostedZoneId: &z.id, ChangeBatch: batch})
	if err != nil {
		return fmt.Errorf("Route 53 DNS record creation: %w", err)
	}
	return nil
}

func (z route53Zone) create(ctx context.Context, changes []dnsChange) ([]dnsChange, error) {
	for i := range changes {
		changes[i].TTL = 300
	}
	if err := z.change(ctx, changes, types.ChangeActionCreate); err != nil {
		return nil, err
	}
	return changes, nil
}

func (z route53Zone) remove(ctx context.Context, records []dnsChange) error {
	groups := map[[2]string][]dnsChange{}
	for _, record := range records {
		key := [2]string{record.Name, record.Type}
		groups[key] = append(groups[key], record)
	}
	var changes []dnsChange
	for key, group := range groups {
		current, err := z.records(ctx, key[0])
		if err != nil {
			return err
		}
		count := 0
		matches := true
		for _, row := range current {
			if row.Type != key[1] {
				continue
			}
			count++
			matches = matches && slices.ContainsFunc(group, func(owned dnsChange) bool {
				return row.matches(owned.dnsRecord) && row.TTL == owned.TTL
			})
		}
		if matches && count == len(group) {
			changes = append(changes, group...)
		}
	}
	if len(changes) == 0 {
		return nil
	}
	return z.change(ctx, changes, types.ChangeActionDelete)
}
