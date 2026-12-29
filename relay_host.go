package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var dockerNetworkName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

type relayHost struct {
	Target         string `json:"target"`
	Port           int    `json:"port,omitempty"`
	Identity       string `json:"identity,omitempty"`
	UseSudo        bool   `json:"use_sudo,omitempty"`
	PublicAddress  string `json:"public_address,omitempty"`
	TraefikNetwork string `json:"traefik_network,omitempty"`
}

func (h relayHost) effectivePort() int {
	if h.Port > 0 {
		return h.Port
	}
	return 22
}

func (h relayHost) validate() error {
	if h.Target == "" || strings.ContainsAny(h.Target, " \t\r\n/\x00") || strings.HasPrefix(h.Target, "-") {
		return errors.New("enter an SSH target for the relay host, such as ubuntu@203.0.113.10 or ubuntu@relay.example.org")
	}
	if h.Port < 0 || h.Port > 65535 {
		return errors.New("relay SSH port must be between 1 and 65535")
	}
	if h.PublicAddress != "" && net.ParseIP(h.PublicAddress) == nil && !validRelayHostname(h.PublicAddress) {
		return errors.New("public address must be an IP address or DNS hostname")
	}
	if h.TraefikNetwork != "" && !dockerNetworkName.MatchString(h.TraefikNetwork) {
		return errors.New("invalid Traefik Docker network name")
	}
	return nil
}

func (h relayHost) resolvePublicAddress(ctx context.Context) (string, error) {
	if h.PublicAddress != "" {
		addr := strings.TrimSpace(h.PublicAddress)
		if net.ParseIP(addr) == nil && !validRelayHostname(addr) {
			return "", errors.New("public address must be an IP address or DNS hostname")
		}
		return addr, nil
	}
	_, rawHost, found := strings.Cut(h.Target, "@")
	if !found {
		rawHost = h.Target
	}
	rawHost = strings.TrimSuffix(strings.TrimPrefix(rawHost, "["), "]")
	if net.ParseIP(rawHost) != nil || (strings.Contains(rawHost, ".") && validRelayHostname(rawHost)) {
		return rawHost, nil
	}
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := []string{"-G"}
	if h.Port > 0 {
		args = append(args, "-p", strconv.Itoa(h.Port))
	}
	if out, err := exec.CommandContext(probe, "ssh", append(args, "--", h.Target)...).Output(); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(out))
		for scanner.Scan() {
			key, value, _ := strings.Cut(scanner.Text(), " ")
			if key == "hostname" {
				value = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(value), "["), "]")
				if net.ParseIP(value) != nil || validRelayHostname(value) {
					return value, nil
				}
			}
		}
	}
	if validRelayHostname(rawHost) {
		return rawHost, nil
	}
	return "", fmt.Errorf("could not determine a public address from %q; specify --public-address", h.Target)
}

func (h relayHost) display(ctx context.Context) relayHost {
	h.Identity = identityLabel(ctx, h.Identity)
	return h
}

func readRelayHost() (relayHost, error) {
	db, err := store()
	if err != nil {
		return relayHost{}, err
	}
	return readRelayHostFrom(context.Background(), db)
}

func readRelayHostFrom(ctx context.Context, q querier) (relayHost, error) {
	var result relayHost
	err := q.QueryRowContext(ctx, `SELECT target, port, identity, use_sudo, public_address, traefik_network FROM relay_host WHERE id = 1`).
		Scan(&result.Target, &result.Port, &result.Identity, &result.UseSudo, &result.PublicAddress, &result.TraefikNetwork)
	if errors.Is(err, sql.ErrNoRows) {
		return relayHost{}, nil
	}
	return result, err
}

func saveRelayHost(ctx context.Context, input relayHost) (relayHost, error) {
	input.Target = strings.TrimSpace(input.Target)
	input.PublicAddress = strings.TrimSpace(input.PublicAddress)
	input.TraefikNetwork = strings.TrimSpace(input.TraefikNetwork)
	if input.Port == 0 {
		input.Port = 22
	}
	if err := input.validate(); err != nil {
		return input, err
	}
	current, err := readRelayHost()
	if err != nil {
		return input, err
	}
	input.Identity, err = storeIdentityInput(ctx, input.Identity, current.Identity)
	if err != nil {
		return input, fmt.Errorf("SSH identity: %w", err)
	}
	addr, err := input.resolvePublicAddress(ctx)
	if err != nil {
		return input, err
	}
	input.PublicAddress = addr
	// Keep the relay host's SSH key for machines without the user's known_hosts.
	if _, err := relayKnownHostsFile(ctx, input.Target, input.effectivePort()); err != nil {
		return input, err
	}
	err = storeTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO relay_host (id, target, port, identity, use_sudo, public_address, traefik_network)
			VALUES (1, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET target = excluded.target, port = excluded.port,
			identity = excluded.identity, use_sudo = excluded.use_sudo, public_address = excluded.public_address,
			traefik_network = excluded.traefik_network`,
			input.Target, input.Port, input.Identity, input.UseSudo, input.PublicAddress, input.TraefikNetwork)
		return err
	}, "hosts")
	return input.display(ctx), err
}

func clearRelayHost(ctx context.Context) error {
	return storeTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM relay_host WHERE id = 1`)
		return err
	}, "hosts")
}

type relayHostCheck struct {
	Target         string            `json:"target"`
	PublicAddress  string            `json:"public_address"`
	DockerVersion  string            `json:"docker_version,omitempty"`
	TraefikNetwork string            `json:"traefik_network,omitempty"`
	Checks         map[string]string `json:"checks"`
	Ready          bool              `json:"ready"`
}

func checkRelayHost(ctx context.Context, host relayHost) relayHostCheck {
	report := relayHostCheck{
		Target:        host.Target,
		PublicAddress: host.PublicAddress,
		Checks:        make(map[string]string),
		Ready:         true,
	}
	record := func(name string, err error) {
		report.Checks[name] = "ok"
		if err != nil {
			report.Checks[name] = err.Error()
			report.Ready = false
		}
	}
	if _, err := relaySSH(ctx, host, host.Identity, `printf 'ok\n'`, nil); err != nil {
		record("ssh", err)
		return report
	}
	record("ssh", nil)
	out, err := relayDocker(ctx, host, host.Identity, "version", "--format", "{{.Server.Version}}")
	record("docker", err)
	if err == nil {
		report.DockerVersion = strings.TrimSpace(string(out))
	}
	_, ssErr := relaySSH(ctx, host, host.Identity, `command -v ss >/dev/null`, nil)
	record("ss", ssErr)
	if host.TraefikNetwork != "" {
		report.TraefikNetwork = host.TraefikNetwork
	} else if err == nil {
		if detected, detectErr := detectTraefikNetwork(ctx, host, host.Identity); detectErr == nil && detected != "" {
			report.TraefikNetwork = detected
		}
	}
	return report
}

func relayHostCommand(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Println("Usage: vm-studio relay-host show | set TARGET [options] | check | clear")
		return nil
	}
	switch args[0] {
	case "show":
		if len(args) != 1 {
			return fmt.Errorf("unexpected argument %q", args[1])
		}
		result, err := readRelayHost()
		if err != nil {
			return err
		}
		return printJSON(result.display(ctx))
	case "clear":
		if len(args) != 1 {
			return fmt.Errorf("unexpected argument %q", args[1])
		}
		return clearRelayHost(ctx)
	case "check":
		if len(args) != 1 {
			return fmt.Errorf("unexpected argument %q", args[1])
		}
		host, err := requiredRelayHost()
		if err != nil {
			return err
		}
		probe, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		report := checkRelayHost(probe, host)
		if err := printJSON(report); err != nil {
			return err
		}
		if !report.Ready {
			return errors.New("relay host prerequisites are incomplete")
		}
		return nil
	case "set":
		flags := flag.NewFlagSet("relay-host set TARGET", flag.ContinueOnError)
		var input relayHost
		flags.StringVar(&input.Target, "target", "", "SSH target for the public Linux relay server (e.g. ubuntu@203.0.113.10)")
		flags.IntVar(&input.Port, "port", 22, "SSH port on the relay server")
		flags.StringVar(&input.Identity, "identity", "", "SSH private key file on this machine")
		flags.BoolVar(&input.UseSudo, "sudo", false, "run Docker commands with passwordless sudo on the relay server")
		flags.StringVar(&input.PublicAddress, "public-address", "", "public IP or DNS hostname clients connect to (defaults to host from target)")
		flags.StringVar(&input.TraefikNetwork, "traefik-network", "", "Docker network shared with Traefik for optional domain relays")
		rest := args[1:]
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			input.Target = rest[0]
			rest = rest[1:]
		}
		if err := parse(flags, rest); err != nil {
			return err
		}
		if input.Target == "" {
			flags.Usage()
			return errors.New("provide an SSH target such as ubuntu@203.0.113.10")
		}
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		result, err := saveRelayHost(ctx, input)
		if err != nil {
			return err
		}
		return printJSON(result)
	default:
		return fmt.Errorf("unknown relay-host subcommand %q; use show, set, check, or clear", args[0])
	}
}

func webRelayDestination(w http.ResponseWriter, r *http.Request) {
	result, err := readRelayHost()
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	webJSON(w, http.StatusOK, result.display(r.Context()))
}

func webSaveRelayDestination(w http.ResponseWriter, r *http.Request) {
	var input relayHost
	if !decodeConsoleJSON(w, r, &input) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	result, err := saveRelayHost(ctx, input)
	if err != nil {
		webError(w, http.StatusBadRequest, err)
		return
	}
	webJSON(w, http.StatusOK, result)
}

func webCheckRelayHost(w http.ResponseWriter, r *http.Request) {
	host, err := requiredRelayHost()
	if err != nil {
		webError(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	webJSON(w, http.StatusOK, checkRelayHost(ctx, host))
}
