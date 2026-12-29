package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// TestMain keeps every test away from the user's database, state and keys.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "vm-studio-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("VM_STUDIO_DB", filepath.Join(dir, "default.db"))
	os.Setenv("VM_STUDIO_HOME", filepath.Join(dir, "home"))
	os.Setenv("VM_STUDIO_RUNTIME_DIR", filepath.Join(dir, "run"))
	os.Unsetenv("VM_STUDIO_HOSTS_FILE")
	code := m.Run()
	cleanupRuntime()
	closeStores()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func closeStores() {
	storeMu.Lock()
	defer storeMu.Unlock()
	for path, db := range storeDBs {
		_ = db.Close()
		delete(storeDBs, path)
	}
}

// useTestStore gives the test its own database and returns it.
func useTestStore(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vm-studio.db")
	t.Setenv("VM_STUDIO_DB", path)
	db, err := store()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		storeMu.Lock()
		defer storeMu.Unlock()
		_ = db.Close()
		delete(storeDBs, path)
	})
	return db
}

func setTestRelayHost(t *testing.T, host relayHost) {
	t.Helper()
	port := host.effectivePort()
	err := storeTx(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO relay_host (id, target, port, identity, use_sudo, public_address, traefik_network) VALUES (1, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET target = excluded.target, port = excluded.port, identity = excluded.identity,
			use_sudo = excluded.use_sudo, public_address = excluded.public_address, traefik_network = excluded.traefik_network`,
			host.Target, port, host.Identity, host.UseSudo, host.PublicAddress, host.TraefikNetwork)
		return err
	}, "hosts")
	if err != nil {
		t.Fatal(err)
	}
}

func setTestHosts(t *testing.T, hosts ...remoteHost) {
	t.Helper()
	err := storeTx(context.Background(), func(tx *sql.Tx) error {
		for _, host := range hosts {
			if err := upsertHost(context.Background(), tx, host); err != nil {
				return err
			}
			for vm, identity := range host.GuestIdentities {
				if _, err := tx.Exec(`INSERT INTO host_guest_identities (host, vm, identity) VALUES (?, ?, ?)`, host.Name, vm, identity); err != nil {
					return err
				}
			}
		}
		return nil
	}, "hosts")
	if err != nil {
		t.Fatal(err)
	}
}

// isolateSSH points HOME at an empty directory and hides the OpenSSH
// configuration from ssh -G, so lookups never read the user's own files.
func isolateSSH(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	bin := t.TempDir()
	stub := "#!/bin/sh\nif [ \"$1\" = -G ]; then exit 1; fi\nexec /usr/bin/ssh \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return home
}
