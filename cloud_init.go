package main

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

//go:embed guest/cloud-init.yml
var defaultCloudInit []byte

type guestCloudInit struct {
	Timezone       string `yaml:"timezone"`
	Packages       []any  `yaml:"packages"`
	PackageUpdate  bool   `yaml:"package_update"`
	PackageUpgrade bool   `yaml:"package_upgrade"`
	WriteFiles     []struct {
		Path        string `yaml:"path"`
		Owner       string `yaml:"owner"`
		Permissions string `yaml:"permissions"`
		Content     string `yaml:"content"`
		Encoding    string `yaml:"encoding"`
	} `yaml:"write_files"`
}

func parseCloudInit(data []byte) (guestCloudInit, error) {
	var config guestCloudInit
	if len(data) > 64<<10 || !bytes.Equal(bytes.TrimSpace(bytes.SplitN(data, []byte("\n"), 2)[0]), []byte("#cloud-config")) {
		return config, errors.New("use a #cloud-config document up to 64 KiB")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&config); err != nil {
		return config, fmt.Errorf("invalid cloud-init YAML: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return config, errors.New("save a single cloud-config document")
	}
	for _, file := range config.WriteFiles {
		if !filepath.IsAbs(file.Path) {
			return config, errors.New("use absolute guest paths in write_files")
		}
	}
	return config, nil
}

// cloudInitPath materialises the saved VM defaults for commands that take a file.
func cloudInitPath() (string, error) {
	data, custom, err := configuredCloudInit()
	if err != nil {
		return "", err
	}
	if !custom {
		return "", errors.New("no saved VM defaults")
	}
	return materialise("cloud-init.yml", data)
}

func configuredCloudInit() ([]byte, bool, error) {
	db, err := store()
	if err != nil {
		return nil, false, err
	}
	var data []byte
	err = db.QueryRowContext(context.Background(), `SELECT cloud_init FROM vm_defaults WHERE id = 1`).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultCloudInit, false, nil
	}
	return data, err == nil, err
}

func saveCloudInit(data []byte, reset bool) error {
	if !reset {
		if _, err := parseCloudInit(data); err != nil {
			return err
		}
	}
	ctx := context.Background()
	return storeTx(ctx, func(tx *sql.Tx) error {
		if reset {
			_, err := tx.ExecContext(ctx, `DELETE FROM vm_defaults WHERE id = 1`)
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO vm_defaults (id, cloud_init) VALUES (1, ?)
			ON CONFLICT(id) DO UPDATE SET cloud_init = excluded.cloud_init`, data)
		return err
	}, "defaults")
}

func cloudInitCommand(args []string) error {
	if len(args) == 1 {
		switch args[0] {
		case "show":
			data, _, err := configuredCloudInit()
			if err != nil {
				return err
			}
			_, err = os.Stdout.Write(data)
			return err
		case "reset":
			return saveCloudInit(nil, true)
		}
	}
	flags := flag.NewFlagSet("cloud-init save", flag.ContinueOnError)
	file := flags.String("file", "", "cloud-config YAML file on this machine")
	if len(args) == 0 || args[0] != "save" {
		return errors.New("use cloud-init show, cloud-init save --file FILE, or cloud-init reset")
	}
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("provide a cloud-config YAML file")
	}
	input, err := stageLocalFile("cloud-init", *file, false)
	if err != nil {
		return err
	}
	return saveCloudInit(input.data, false)
}

func (m machine) applyCloudInit(ctx context.Context, data []byte) error {
	config, err := parseCloudInit(data)
	if err != nil {
		return err
	}
	// The images finish their own cloud-init first. Apply only the guest settings
	// here so Lima and Incus both keep their backend-specific access and boot data.
	const path = "/var/lib/vm-studio/cloud-init.yml"
	if err := m.installGuestFile(ctx, path, "0600", data); err != nil {
		return err
	}
	if err := stream(m.guest(ctx, "cloud-init", "schema", "--config-file", path), nil); err != nil {
		return fmt.Errorf("check guest cloud-init schema: %w", err)
	}
	for _, module := range []struct {
		enabled bool
		name    string
	}{
		{len(config.WriteFiles) > 0, "write_files"},
		{config.Timezone != "", "timezone"},
		{len(config.Packages) > 0 || config.PackageUpdate || config.PackageUpgrade, "package_update_upgrade_install"},
	} {
		if module.enabled {
			if err := stream(m.guest(ctx, "cloud-init", "single", "--file", path, "--name", module.name, "--frequency", "always"), nil); err != nil {
				return fmt.Errorf("apply cloud-init %s: %w", module.name, err)
			}
		}
	}
	for _, file := range config.WriteFiles {
		switch {
		case filepath.Clean(file.Path) == "/etc/docker/daemon.json":
			state, err := capture(m.guest(ctx, "systemctl", "show", "--property=LoadState", "--value", "docker.service"))
			if err != nil {
				return fmt.Errorf("check guest Docker service: %w", err)
			}
			// A fresh guest reads daemon.json when bootstrap first installs Docker.
			if string(bytes.TrimSpace(state)) == "not-found" {
				continue
			}
			if err := stream(m.guest(ctx, "systemctl", "try-restart", "docker.service"), nil); err != nil {
				return fmt.Errorf("reload guest Docker configuration: %w", err)
			}
		case filepath.Dir(filepath.Clean(file.Path)) == "/etc/systemd/journald.conf.d":
			if err := stream(m.guest(ctx, "systemctl", "try-restart", "systemd-journald.service"), nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func webCloudInit(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var input struct {
			Config string `json:"config"`
			Reset  bool   `json:"reset"`
		}
		if !decodeConsoleJSONLimit(w, r, &input, 6*(64<<10)+128) {
			return
		}
		if err := saveCloudInit([]byte(input.Config), input.Reset); err != nil {
			webError(w, http.StatusBadRequest, err)
			return
		}
	}
	data, custom, err := configuredCloudInit()
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	webJSON(w, http.StatusOK, map[string]any{"config": string(data), "custom": custom})
}
