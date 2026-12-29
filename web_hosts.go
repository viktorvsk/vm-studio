package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"time"
)

func (c *vmConsole) listHosts(w http.ResponseWriter, r *http.Request) {
	hosts, err := listHostRecords(r.Context())
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	path, err := storePath()
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	webJSON(w, http.StatusOK, map[string]any{"hosts": hosts, "config_file": path})
}

// listHostRecords returns the hosts as people see them, without key material.
func listHostRecords(ctx context.Context) ([]remoteHost, error) {
	db, err := store()
	if err != nil {
		return nil, err
	}
	hosts, err := loadHosts(ctx, db)
	if err != nil {
		return nil, err
	}
	result := make([]remoteHost, 0, len(hosts))
	for _, host := range hosts {
		result = append(result, displayHost(ctx, host))
	}
	return result, nil
}

type hostChange struct {
	Host remoteHost `json:"host"`
	Edit bool       `json:"edit"`
	// guestIdentities applies Host.GuestIdentities (key file paths) from the CLI.
	guestIdentities bool
}

func (c *vmConsole) saveHost(w http.ResponseWriter, r *http.Request) {
	var input hostChange
	if !decodeConsoleJSON(w, r, &input) {
		return
	}
	c.mu.Lock()
	running := c.activity.Status == "running"
	c.mu.Unlock()
	if running {
		webError(w, http.StatusConflict, errors.New("wait for the VM operation to finish before changing host access"))
		return
	}
	host, err := saveHost(r.Context(), input)
	if err != nil {
		webError(w, http.StatusConflict, err)
		return
	}
	webJSON(w, http.StatusOK, host)
}

func findHost(hosts []remoteHost, name string) *remoteHost {
	index := slices.IndexFunc(hosts, func(existing remoteHost) bool { return existing.Name == name })
	if index < 0 {
		return nil
	}
	return &hosts[index]
}

// saveHost stores a host. The identity and known hosts file paths are read
// here and their content is stored; repeating the shown paths keeps them.
func saveHost(ctx context.Context, input hostChange) (remoteHost, error) {
	host := input.Host
	if !input.guestIdentities {
		host.GuestIdentities = nil
	}
	if err := host.validate(); err != nil {
		return host, err
	}
	db, err := store()
	if err != nil {
		return host, err
	}
	hosts, err := loadHosts(ctx, db)
	if err != nil {
		return host, err
	}
	existing := findHost(hosts, host.Name)
	if existing != nil {
		shown := displayHost(ctx, *existing)
		if existing.Target == host.Target && shown.Identity == host.Identity && existing.Port == host.Port &&
			existing.KnownHostsFile == host.KnownHostsFile && existing.IncusProject == host.IncusProject &&
			existing.Sudo == host.Sudo && slices.Equal(existing.StateHomes, host.StateHomes) && !input.guestIdentities {
			return shown, nil
		}
	}
	if (existing != nil) != input.Edit {
		return host, fmt.Errorf("host settings changed. Refresh the Hosts page and try again")
	}
	current := ""
	if existing != nil {
		current = existing.Identity
	}
	if host.Identity, err = storeIdentityInput(ctx, host.Identity, current); err != nil {
		return host, fmt.Errorf("SSH identity: %w", err)
	}
	guests := map[string]string{}
	for vm, path := range host.GuestIdentities {
		previous := ""
		if existing != nil {
			previous = existing.GuestIdentities[vm]
		}
		if guests[vm], err = storeIdentityInput(ctx, path, previous); err != nil {
			return host, fmt.Errorf("guest identity for %s: %w", vm, err)
		}
	}
	files := defaultKnownHostsFiles()
	if host.KnownHostsFile != "" {
		files = []string{host.KnownHostsFile}
	}
	host.knownHosts, err = lookupKnownHosts(ctx, host.Target, host.Port, files, "")
	if err != nil {
		return host, err
	}
	if host.knownHosts == "" {
		if existing != nil && existing.Target == host.Target && existing.Port == host.Port {
			host.knownHosts = existing.knownHosts
		} else if host.KnownHostsFile != "" {
			return host, fmt.Errorf("%s has no host key for %s", host.KnownHostsFile, host.Target)
		}
	}
	err = storeTx(ctx, func(tx *sql.Tx) error {
		if err := upsertHost(ctx, tx, host); err != nil {
			return err
		}
		if !input.guestIdentities {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_guest_identities WHERE host = ?`, host.Name); err != nil {
			return err
		}
		for vm, identity := range guests {
			if identity == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO host_guest_identities (host, vm, identity) VALUES (?, ?, ?)`,
				host.Name, vm, identity); err != nil {
				return err
			}
		}
		return nil
	}, "hosts", "vms")
	if err != nil {
		return host, err
	}
	hosts, err = loadHosts(ctx, db)
	if err != nil {
		return host, err
	}
	if saved := findHost(hosts, host.Name); saved != nil {
		return displayHost(ctx, *saved), nil
	}
	return host, errors.New("the host was not saved")
}

func upsertHost(ctx context.Context, tx execer, host remoteHost) error {
	homes, err := json.Marshal(host.StateHomes)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO hosts (name, target, port, identity, known_hosts, known_hosts_source,
		state_homes, incus_project, sudo) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET target = excluded.target, port = excluded.port, identity = excluded.identity,
		known_hosts = excluded.known_hosts, known_hosts_source = excluded.known_hosts_source,
		state_homes = excluded.state_homes, incus_project = excluded.incus_project, sudo = excluded.sudo`,
		host.Name, host.Target, host.Port, host.Identity, host.knownHosts, host.KnownHostsFile,
		string(homes), host.IncusProject, host.Sudo)
	return err
}

func (c *vmConsole) checkHost(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !instanceName.MatchString(name) {
		webError(w, http.StatusBadRequest, errors.New("invalid host name"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.binary, "check", "--host", name)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	var report hostReadiness
	// A completed probe can exit nonzero and still provide the failed checks.
	if json.Unmarshal(data, &report) == nil && report.Backend != "" {
		webJSON(w, http.StatusOK, report)
		return
	}
	if message := strings.TrimSpace(stderr.String()); message != "" {
		err = errors.New(message)
	}
	if err == nil {
		err = errors.New("host returned no readiness report")
	}
	webError(w, http.StatusBadGateway, err)
}

func webGuestOptions(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	backend := ""
	if name == "local" {
		backend, _ = selectBackend("vm")
	} else {
		host, err := configuredHost(name)
		if err != nil {
			webError(w, http.StatusNotFound, err)
			return
		}
		platform, err := host.platform(r.Context())
		if err != nil {
			webError(w, http.StatusBadGateway, err)
			return
		}
		backend = "incus"
		if platform == "darwin-arm64" {
			backend = "lima"
		}
	}
	webJSON(w, http.StatusOK, map[string]string{"backend": backend})
}
