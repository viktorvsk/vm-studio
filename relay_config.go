package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	dnsLabel    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	pinnedImage = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[a-f0-9]{64}$`)
)

const (
	relayContainerConfig = "/etc/rathole/server.toml"
	relayHTTPPort        = 18080
	relayHTTPSPort       = 18443
	relayIDLabel         = "io.vm-studio.relay-id"
	relayNameLabel       = "io.vm-studio.relay-name"
)

func relayContainerName(name string) string {
	return "vm-studio-relay-" + name
}

func normalizeDomain(value string) (string, error) {
	domain := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(value)), "*."), ".")
	labels := strings.Split(domain, ".")
	const message = "provide a valid DNS name such as vm.example.org"
	if len(labels) < 2 || len(domain) > 251 || net.ParseIP(domain) != nil {
		return "", errors.New(message)
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return "", errors.New(message)
		}
	}
	return domain, nil
}

func mailbox(value string) bool {
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value && len(value) <= 254
}

func validateRelayPorts(controlPort, sshPort int) error {
	reserved := []int{80, 443, relayHTTPPort, relayHTTPSPort}
	if !validPort(strconv.Itoa(controlPort)) || !validPort(strconv.Itoa(sshPort)) ||
		controlPort == sshPort || slices.Contains(reserved, controlPort) || slices.Contains(reserved, sshPort) {
		return errors.New("relay control and SSH ports must be distinct and leave 80, 443, 18080, and 18443 reserved")
	}
	return nil
}

func relayContainerLabels(name, domain, relayID string) map[string]string {
	labels := map[string]string{
		relayNameLabel: name,
	}
	if relayID != "" {
		labels[relayIDLabel] = relayID
	}
	if domain == "" {
		labels["traefik.enable"] = "false"
		return labels
	}
	escaped := strings.ReplaceAll(domain, ".", "[.]")
	labels["traefik.enable"] = "true"

	httpRouter := "traefik.http.routers." + name + "-http"
	labels[httpRouter+".entrypoints"] = "web"
	labels[httpRouter+".rule"] = "Host(`" + domain + "`) || HostRegexp(`^[^.]+[.]" + escaped + "$`)"
	labels[httpRouter+".service"] = name + "-http"
	labels["traefik.http.services."+name+"-http.loadbalancer.server.port"] = strconv.Itoa(relayHTTPPort)

	for _, route := range []struct {
		id, rule string
	}{
		{name + "-https", "HostSNI(`" + domain + "`)"},
		{name + "-wildcard-https", "HostSNIRegexp(`^[^.]+[.]" + escaped + "$`)"},
	} {
		router := "traefik.tcp.routers." + route.id
		labels[router+".entrypoints"] = "websecure"
		labels[router+".rule"] = route.rule
		labels[router+".tls.passthrough"] = "true"
		labels[router+".service"] = name + "-https"
	}
	labels["traefik.tcp.services."+name+"-https.loadbalancer.server.port"] = strconv.Itoa(relayHTTPSPort)
	return labels
}

func renderRelay(name, domain, image, mountSource, traefikNetwork string, controlPort, sshPort int, key, token, relayID string) ([]byte, []byte, error) {
	labels := relayContainerLabels(name, domain, relayID)
	service := map[string]any{
		"container_name": relayContainerName(name),
		"image":          image,
		"command":        []string{"--server", relayContainerConfig},
		"restart":        "unless-stopped",
		"ports":          []string{fmt.Sprintf("%d:%d/tcp", controlPort, controlPort), fmt.Sprintf("%d:%d/tcp", sshPort, sshPort)},
		"volumes":        []string{mountSource + ":" + relayContainerConfig + ":ro"},
		"labels":         labels,
		"deploy":         map[string]any{"resources": map[string]any{"limits": map[string]string{"cpus": "1", "memory": "256M"}}},
	}
	doc := map[string]any{
		"services": map[string]any{"relay": service},
	}
	if domain != "" && traefikNetwork != "" {
		service["networks"] = []string{traefikNetwork}
		doc["networks"] = map[string]any{traefikNetwork: map[string]any{"external": true}}
	}
	compose, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	var server strings.Builder
	fmt.Fprintf(&server, "[server]\nbind_addr = \"0.0.0.0:%d\"\ndefault_token = %s\n", controlPort, tomlString(token))
	fmt.Fprintf(&server, "\n[server.transport]\ntype = \"noise\"\n\n[server.transport.noise]\nlocal_private_key = %s\n", tomlString(key))
	for _, svc := range []struct {
		name string
		port int
	}{{"ssh", sshPort}, {"http", relayHTTPPort}, {"https", relayHTTPSPort}} {
		if domain == "" && svc.name != "ssh" {
			continue
		}
		fmt.Fprintf(&server, "\n[server.services.%s-%s]\nbind_addr = \"0.0.0.0:%d\"\n", name, svc.name, svc.port)
	}
	return append(compose, '\n'), []byte(server.String()), nil
}

func relayConfig(args []string) error {
	flags := flag.NewFlagSet("relay-config", flag.ContinueOnError)
	name := flags.String("name", "", "VM name from up")
	rawDomain := flags.String("domain", "", "optional base domain for HTTP/HTTPS ingress with Traefik")
	image := flags.String("rathole-image", relayImage, "trusted Rathole image pinned by SHA-256 digest")
	serverKeyPath := flags.String("server-key-file", "", "private file containing the base64 Rathole Noise private key")
	tokenPath := flags.String("rathole-token-file", "", "private file containing the Rathole service token used by up")
	mountSource := flags.String("server-config-path", "", "absolute path to server.toml on the public relay host")
	traefikNetwork := flags.String("traefik-network", "", "optional external Traefik Docker network")
	outputDir := flags.String("output-dir", "", "new private directory for compose.json and server.toml")
	controlPort := flags.Int("control-port", 2333, "public Rathole control port")
	sshPort := flags.Int("ssh-port", 2222, "public relay SSH port")
	if err := parse(flags, args); err != nil {
		return err
	}
	var domain string
	var err error
	if *rawDomain != "" {
		domain, err = normalizeDomain(*rawDomain)
		if err != nil {
			return err
		}
	}
	if !instanceName.MatchString(*name) || !pinnedImage.MatchString(*image) {
		return errors.New("provide a valid --name and a digest-pinned --rathole-image")
	}
	if *traefikNetwork != "" && !dockerNetworkName.MatchString(*traefikNetwork) {
		return errors.New("invalid --traefik-network name")
	}
	if err := validateRelayPorts(*controlPort, *sshPort); err != nil {
		return err
	}
	if *outputDir == "" || !filepath.IsAbs(*mountSource) || strings.ContainsAny(*mountSource, ":$\x00\r\n") {
		return errors.New("provide --output-dir and a literal absolute --server-config-path on the relay host")
	}
	key, err := privateFile(*serverKeyPath, true)
	if err != nil {
		return err
	}
	if decoded, err := base64.StdEncoding.DecodeString(string(key)); err != nil || len(decoded) != 32 {
		return errors.New("Rathole Noise private key must contain a base64-encoded X25519 key")
	}
	token, err := privateFile(*tokenPath, true)
	if err != nil {
		return err
	}

	compose, server, err := renderRelay(*name, domain, *image, *mountSource, *traefikNetwork, *controlPort, *sshPort, string(key), string(token), "")
	if err != nil {
		return err
	}
	dir := localPath(*outputDir)
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for _, file := range []struct {
		name string
		body []byte
	}{{"compose.json", compose}, {"server.toml", server}} {
		if err := os.WriteFile(filepath.Join(dir, file.name), file.body, 0600); err != nil {
			// This command reserved a new directory, so an incomplete pair can be removed.
			os.Remove(filepath.Join(dir, "compose.json"))
			os.Remove(filepath.Join(dir, "server.toml"))
			os.Remove(dir)
			return err
		}
	}
	result := map[string]string{
		"compose_file":  filepath.Join(dir, "compose.json"),
		"server_config": filepath.Join(dir, "server.toml"),
	}
	if domain != "" {
		result["domain"] = domain
	}
	return printJSON(result)
}
