package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	_ "modernc.org/sqlite"
)

// The controller keeps all of its own data in one SQLite database: hosts,
// keys, DNS credentials, relay settings, VM defaults, activity and console
// sign-in. Per-machine state stays with the machine on its compute host.

// migrations run in order and are never edited once published; append only.
var migrations = []string{
	`CREATE TABLE admins (
		email TEXT PRIMARY KEY COLLATE NOCASE,
		added_by TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
	);
	CREATE TABLE sessions (
		token_hash TEXT PRIMARY KEY,
		email TEXT NOT NULL,
		created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
		expires_at TEXT NOT NULL
	);
	CREATE TABLE settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);
	CREATE TABLE revisions (
		area TEXT PRIMARY KEY,
		value INTEGER NOT NULL
	);
	CREATE TABLE ssh_identities (
		id TEXT PRIMARY KEY,
		private_key BLOB NOT NULL,
		source TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
	);
	CREATE TABLE hosts (
		name TEXT PRIMARY KEY,
		target TEXT NOT NULL,
		port INTEGER NOT NULL DEFAULT 0,
		identity TEXT NOT NULL DEFAULT '',
		known_hosts TEXT NOT NULL DEFAULT '',
		known_hosts_source TEXT NOT NULL DEFAULT '',
		state_homes TEXT NOT NULL,
		incus_project TEXT NOT NULL DEFAULT '',
		sudo INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE host_guest_identities (
		host TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
		vm TEXT NOT NULL,
		identity TEXT NOT NULL,
		PRIMARY KEY (host, vm)
	);
	CREATE TABLE ssh_known_hosts (
		address TEXT NOT NULL,
		port INTEGER NOT NULL,
		lines TEXT NOT NULL,
		PRIMARY KEY (address, port)
	);
	CREATE TABLE relay_host (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		target TEXT NOT NULL,
		port INTEGER NOT NULL DEFAULT 22,
		identity TEXT NOT NULL DEFAULT '',
		use_sudo INTEGER NOT NULL DEFAULT 0,
		public_address TEXT NOT NULL DEFAULT '',
		traefik_network TEXT NOT NULL DEFAULT ''
	);
	CREATE TABLE vm_defaults (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		cloud_init BLOB NOT NULL
	);
	CREATE TABLE ssh_public_keys (
		name TEXT PRIMARY KEY,
		public_key TEXT NOT NULL
	);
	CREATE TABLE guest_keys (
		id TEXT PRIMARY KEY,
		vm TEXT NOT NULL DEFAULT '',
		public_key TEXT NOT NULL,
		private_key BLOB NOT NULL
	);
	CREATE TABLE dns_profiles (
		name TEXT PRIMARY KEY,
		provider TEXT NOT NULL,
		zone TEXT NOT NULL,
		credentials TEXT NOT NULL
	);
	CREATE TABLE domains (
		domain TEXT PRIMARY KEY,
		binding TEXT NOT NULL
	);
	CREATE TABLE relays (
		name TEXT PRIMARY KEY,
		state TEXT NOT NULL
	);
	CREATE TABLE activity (
		id TEXT PRIMARY KEY,
		pid INTEGER NOT NULL,
		label TEXT NOT NULL,
		target TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL,
		started_at TEXT NOT NULL
	);
	CREATE TABLE locks (
		name TEXT PRIMARY KEY,
		token TEXT NOT NULL,
		expires_at INTEGER NOT NULL
	);`,
}

var (
	storeMu  sync.Mutex
	storeDBs = map[string]*sql.DB{}
)

// storePath is VM_STUDIO_DB, or vm-studio.db in the state home.
func storePath() (string, error) {
	if file := os.Getenv("VM_STUDIO_DB"); file != "" {
		return filepath.Abs(localPath(file))
	}
	home, err := stateHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "vm-studio.db"), nil
}

// store opens the process-wide database once per path and applies pending
// migrations. Remote workers run on compute hosts and never open it.
func store() (*sql.DB, error) {
	if os.Getenv("VM_STUDIO_REMOTE_WORKER") == "1" {
		return nil, errors.New("remote workers do not use the controller database")
	}
	path, err := storePath()
	if err != nil {
		return nil, err
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	if db := storeDBs[path]; db != nil {
		return db, nil
	}
	db, err := openStore(path)
	if err != nil {
		return nil, err
	}
	storeDBs[path] = db
	return db, nil
}

func openStore(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600); err != nil {
		return nil, err
	} else {
		_ = file.Close()
	}
	if err := os.Chmod(path, 0600); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	if err := migrateStore(context.Background(), db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return db, nil
}

func migrateStore(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// BEGIN IMMEDIATE serialises concurrent first runs (the console and its CLI children).
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	commit := false
	defer func() {
		if !commit {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		}
	}()
	var version int
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > len(migrations) {
		return errors.New("the database was written by a newer vm-studio; upgrade vm-studio")
	}
	for i := version; i < len(migrations); i++ {
		if _, err := conn.ExecContext(ctx, migrations[i]); err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", len(migrations))); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return err
	}
	commit = true
	return nil
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// bumpRevision records a change to one area (for example "hosts", "vms",
// "dns", "ssh_keys", "defaults", "activity", "admins"). Call it in the same
// transaction as the change. The console polls revisions to push live updates
// to browsers, including changes made by CLI processes.
func bumpRevision(ctx context.Context, db execer, area string) error {
	_, err := db.ExecContext(ctx, `INSERT INTO revisions (area, value) VALUES (?, 1)
		ON CONFLICT(area) DO UPDATE SET value = value + 1`, area)
	return err
}

func storeRevisions(ctx context.Context, db *sql.DB) (map[string]int64, error) {
	rows, err := db.QueryContext(ctx, "SELECT area, value FROM revisions")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]int64)
	for rows.Next() {
		var area string
		var value int64
		if err := rows.Scan(&area, &value); err != nil {
			return nil, err
		}
		result[area] = value
	}
	return result, rows.Err()
}
