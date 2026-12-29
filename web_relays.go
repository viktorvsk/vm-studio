package main

import (
	"errors"
	"net/http"
	"strconv"
)

func listRelays(w http.ResponseWriter, r *http.Request) {
	relays, err := managedRelays()
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	for i := range relays {
		relays[i].Host.Identity = identityLabel(r.Context(), relays[i].Host.Identity)
	}
	webJSON(w, http.StatusOK, relays)
}

type consoleRelay struct {
	Target         string `json:"target"`
	Port           int    `json:"port,omitempty"`
	Identity       string `json:"identity,omitempty"`
	UseSudo        bool   `json:"use_sudo,omitempty"`
	PublicAddress  string `json:"public_address,omitempty"`
	TraefikNetwork string `json:"traefik_network,omitempty"`
	Domain         string `json:"domain,omitempty"`
	DNS            string `json:"dns_profile,omitempty"`
}

func (r consoleRelay) args() ([]string, error) {
	var args []string
	if r.Target != "" {
		host := relayHost{
			Target:         r.Target,
			Port:           r.Port,
			Identity:       r.Identity,
			UseSudo:        r.UseSudo,
			PublicAddress:  r.PublicAddress,
			TraefikNetwork: r.TraefikNetwork,
		}
		if err := host.validate(); err != nil {
			return nil, err
		}
		args = append(args, "--relay-target="+r.Target)
		if r.Port > 0 && r.Port != 22 {
			args = append(args, "--relay-port="+strconv.Itoa(r.Port))
		}
		if r.Identity != "" {
			args = append(args, "--relay-identity="+r.Identity)
		}
		if r.UseSudo {
			args = append(args, "--relay-sudo")
		}
		if r.PublicAddress != "" {
			args = append(args, "--public-address="+r.PublicAddress)
		}
		if r.TraefikNetwork != "" {
			args = append(args, "--traefik-network="+r.TraefikNetwork)
		}
	}
	if r.Domain != "" {
		domain, err := normalizeDomain(r.Domain)
		if err != nil {
			return nil, err
		}
		args = append(args, "--domain="+domain)
	}
	if r.DNS != "" {
		if r.Domain == "" {
			return nil, errors.New("DNS profile requires a domain")
		}
		if !instanceName.MatchString(r.DNS) {
			return nil, errors.New("choose a saved DNS profile")
		}
		args = append(args, "--dns-profile="+r.DNS)
	}
	return args, nil
}

func (r consoleRequest) commands() ([][]string, error) {
	if r.Action == "network" {
		if !instanceName.MatchString(r.Host) || !instanceName.MatchString(r.Name) || r.VMID == "" || r.Network == nil {
			return nil, errors.New("select a VM before updating networking")
		}
		if _, err := r.Network.validate(); err != nil {
			return nil, err
		}
		return [][]string{r.Network.command(r.Host, r.Name, r.VMID)}, nil
	}
	if r.Action == "assign-domain" {
		if r.VMID == "" {
			return nil, errors.New("refresh the inventory and select a VM before assigning a domain")
		}
		args, err := r.domainArgs()
		return [][]string{args}, err
	}
	if r.Action == "delete-relay" {
		if !instanceName.MatchString(r.Name) || r.Confirm != relayContainerName(r.Name) || r.VMID == "" {
			return nil, errors.New("confirm the exact relay container name")
		}
		return [][]string{{"delete-relay", r.Name, "--expect-id=" + r.VMID, "--yes"}}, nil
	}
	if r.Action == "attach-relay" {
		if !instanceName.MatchString(r.Name) || !instanceName.MatchString(r.Host) || r.VMID == "" || r.Relay == nil {
			return nil, errors.New("select a provisioned VM and its relay destination")
		}
		args, err := r.Relay.args()
		return [][]string{append([]string{"attach-relay", r.Host + "/" + r.Name, "--expect-id=" + r.VMID}, args...)}, err
	}
	args, err := r.args()
	if err != nil {
		return nil, err
	}
	commands := [][]string{args}
	if r.Action == "up" && r.Network != nil {
		if r.Mode != "vm" && r.Network.Relay {
			return nil, errors.New("choose VM mode for a public relay")
		}
		if _, err := r.Network.validate(); err != nil {
			return nil, err
		}
		if r.Network.Relay {
			if _, err := requiredRelayHost(); err != nil {
				return nil, err
			}
		}
		return append(commands, r.Network.command(r.Host, r.Name, "")), nil
	}
	if r.Action == "up" && r.Relay != nil {
		if r.Mode != "vm" || r.Domain != nil {
			return nil, errors.New("choose VM mode for a public relay")
		}
		attach, err := r.Relay.args()
		if err != nil {
			return nil, err
		}
		host := r.Host
		if host == "" {
			host = "local"
		}
		commands = append(commands, append([]string{"attach-relay", host + "/" + r.Name}, attach...))
	}
	if r.Action == "up" && r.Domain != nil {
		if r.Host == "" {
			r.Host = "local"
		}
		args, err := r.domainArgs()
		if err != nil {
			return nil, err
		}
		commands = append(commands, args)
	}
	return commands, nil
}
