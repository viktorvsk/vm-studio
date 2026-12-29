package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
)

type availableDNSZone struct {
	Name string `json:"name"`
	ID   string `json:"id,omitempty"`
}

func discoverDNSZones(ctx context.Context, profile dnsProfile) ([]availableDNSZone, error) {
	if err := profile.validateCredentials(); err != nil {
		return nil, err
	}
	var result []availableDNSZone
	switch profile.Provider {
	case "route53":
		client := newRoute53Client(profile)
		if id := profile.Env["AWS_HOSTED_ZONE_ID"]; id != "" {
			response, err := client.GetHostedZone(ctx, &route53.GetHostedZoneInput{Id: aws.String(id)})
			if err != nil {
				return nil, err
			}
			zone := response.HostedZone
			if zone == nil || zone.Config != nil && zone.Config.PrivateZone {
				return nil, errors.New("select a public Route 53 hosted zone")
			}
			result = append(result, availableDNSZone{Name: dnsName(aws.ToString(zone.Name)), ID: id})
			break
		}
		pages := route53.NewListHostedZonesPaginator(client, &route53.ListHostedZonesInput{})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, zone := range page.HostedZones {
				if zone.Config == nil || !zone.Config.PrivateZone {
					result = append(result, availableDNSZone{Name: dnsName(aws.ToString(zone.Name)), ID: strings.TrimPrefix(aws.ToString(zone.Id), "/hostedzone/")})
				}
			}
		}
	case "cloudflare", "digitalocean":
		client := apiDNSZone{provider: profile.Provider, client: httpDNSClient()}
		zones, err := client.listZones(ctx, profile.Env)
		if err != nil {
			return nil, err
		}
		result = zones
	}
	if result == nil {
		result = []availableDNSZone{}
	}
	slices.SortFunc(result, func(a, b availableDNSZone) int { return strings.Compare(a.Name, b.Name) })
	return result, nil
}

func (z apiDNSZone) listZones(ctx context.Context, credentials map[string]string) ([]availableDNSZone, error) {
	var result []availableDNSZone
	if z.provider == "cloudflare" {
		z.baseURL, z.token = "https://api.cloudflare.com/client/v4", credentials["CF_DNS_API_TOKEN"]
		if token := credentials["CF_ZONE_API_TOKEN"]; token != "" {
			z.token = token
		}
		for page := 1; ; page++ {
			var response struct {
				Success bool
				Result  []availableDNSZone
				Info    struct {
					Pages int `json:"total_pages"`
				} `json:"result_info"`
			}
			if err := z.request(ctx, http.MethodGet, "/zones?status=active&per_page=50&page="+strconv.Itoa(page), nil, &response); err != nil {
				return nil, err
			}
			if !response.Success {
				return nil, errors.New("Cloudflare rejected DNS zone discovery")
			}
			result = append(result, response.Result...)
			if page >= response.Info.Pages {
				return result, nil
			}
		}
	}
	z.baseURL, z.token = "https://api.digitalocean.com/v2", credentials["DO_AUTH_TOKEN"]
	for page := 1; ; page++ {
		var response struct {
			Domains []availableDNSZone
			Links   struct{ Pages struct{ Next string } }
		}
		if err := z.request(ctx, http.MethodGet, "/domains?per_page=100&page="+strconv.Itoa(page), nil, &response); err != nil {
			return nil, err
		}
		result = append(result, response.Domains...)
		if response.Links.Pages.Next == "" {
			return result, nil
		}
	}
}

func suggestedDNSProfileName(provider, zone string) string {
	name := provider + "-" + strings.ReplaceAll(zone, ".", "-")
	if len(name) <= 30 {
		return name
	}
	sum := sha256.Sum256([]byte(zone))
	return fmt.Sprintf("%.21s-%x", name, sum[:4])
}

func webDiscoverDNSZones(w http.ResponseWriter, r *http.Request) {
	var profile dnsProfile
	if !decodeConsoleJSON(w, r, &profile) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	zones, err := discoverDNSZones(ctx, profile)
	if err != nil {
		webError(w, http.StatusBadRequest, err)
		return
	}
	webJSON(w, http.StatusOK, zones)
}
