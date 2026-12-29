package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// A stored identity is an SSH private key kept in the database. Records refer
// to it as "stored:<sha256 of the key file>", and ssh gets a materialised copy.
const storedIdentityPrefix = "stored:"

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func identityID(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

func storedIdentityID(ref string) (string, bool) {
	id, ok := strings.CutPrefix(ref, storedIdentityPrefix)
	if !ok {
		return "", false
	}
	raw, err := hex.DecodeString(id)
	return id, err == nil && len(raw) == sha256.Size
}

// readPrivateKeyFile reads an OpenSSH private key file that only its owner can read.
func readPrivateKeyFile(path string) ([]byte, error) {
	data, err := privateFileLimit(path, 16<<10)
	if err != nil {
		return nil, err
	}
	if !validPrivateKey(data) {
		return nil, fmt.Errorf("%s is not a PEM or OpenSSH private key", path)
	}
	return data, nil
}

func validPrivateKey(data []byte) bool {
	text := strings.TrimSpace(string(data))
	return len(data) <= 16<<10 && strings.HasPrefix(text, "-----BEGIN ") &&
		strings.Contains(strings.SplitN(text, "\n", 2)[0], "PRIVATE KEY-----") && !bytes.ContainsRune(data, 0)
}

func saveIdentity(ctx context.Context, tx execer, key []byte, source string) (string, error) {
	if !validPrivateKey(key) {
		return "", errors.New("invalid SSH private key")
	}
	id := identityID(key)
	_, err := tx.ExecContext(ctx, `INSERT INTO ssh_identities (id, private_key, source) VALUES (?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET source = CASE WHEN excluded.source != '' THEN excluded.source ELSE ssh_identities.source END`,
		id, key, source)
	return storedIdentityPrefix + id, err
}

func identityKey(ctx context.Context, q querier, ref string) ([]byte, error) {
	id, ok := storedIdentityID(ref)
	if !ok {
		return nil, errors.New("invalid stored SSH identity")
	}
	var key []byte
	err := q.QueryRowContext(ctx, `SELECT private_key FROM ssh_identities WHERE id = ?`, id).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("a stored SSH identity is missing. Save the host or relay again with its key file")
	}
	return key, err
}

// identityLabel is what people see for a stored identity: the file it was read from.
func identityLabel(ctx context.Context, ref string) string {
	id, ok := storedIdentityID(ref)
	if !ok {
		return ref
	}
	db, err := store()
	if err != nil {
		return ref
	}
	var source string
	if db.QueryRowContext(ctx, `SELECT source FROM ssh_identities WHERE id = ?`, id).Scan(&source) != nil || source == "" {
		return ref
	}
	return source
}

// storeIdentityInput turns a key file path from the CLI or browser into a stored
// identity. Repeating the current value or its label keeps the stored key, so a
// host or relay can be edited where the original file is not available.
func storeIdentityInput(ctx context.Context, value, current string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if current != "" && (value == current || value == identityLabel(ctx, current)) {
		return current, nil
	}
	db, err := store()
	if err != nil {
		return "", err
	}
	if _, ok := storedIdentityID(value); ok {
		if _, err := identityKey(ctx, db, value); err != nil {
			return "", err
		}
		return value, nil
	}
	key, err := readPrivateKeyFile(value)
	if err != nil {
		return "", err
	}
	var ref string
	err = storeTx(ctx, func(tx *sql.Tx) error {
		ref, err = saveIdentity(ctx, tx, key, value)
		return err
	})
	return ref, err
}

// identityFile is the path ssh uses for an identity: a materialised stored key
// or, for values given directly on the CLI, the local file.
func identityFile(ctx context.Context, ref string) (string, error) {
	if ref == "" {
		return "", nil
	}
	if !strings.HasPrefix(ref, storedIdentityPrefix) {
		return localPath(ref), nil
	}
	db, err := store()
	if err != nil {
		return "", err
	}
	key, err := identityKey(ctx, db, ref)
	if err != nil {
		return "", err
	}
	return materialise("identity", key)
}

// knownHostName is the name OpenSSH looks up in known_hosts for target and port.
// With sshConfig "" it uses the normal OpenSSH configuration.
func knownHostName(ctx context.Context, target string, port int, sshConfig string) string {
	_, host, found := strings.Cut(target, "@")
	if !found {
		host = target
	}
	name, resolvedPort := host, port
	args := []string{"-G"}
	if sshConfig != "" {
		args = append(args, "-F", sshConfig)
	}
	if port > 0 {
		args = append(args, "-p", strconv.Itoa(port))
	}
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(probe, "ssh", append(args, "--", target)...).Output(); err == nil {
		var alias string
		scanner := bufio.NewScanner(bytes.NewReader(out))
		for scanner.Scan() {
			key, value, _ := strings.Cut(scanner.Text(), " ")
			switch key {
			case "hostname":
				name = value
			case "port":
				resolvedPort, _ = strconv.Atoi(value)
			case "hostkeyalias":
				alias = value
			}
		}
		if alias != "" && alias != "none" {
			name = alias
		}
	}
	if resolvedPort > 0 && resolvedPort != 22 {
		return "[" + name + "]:" + strconv.Itoa(resolvedPort)
	}
	return name
}

// lookupKnownHosts returns the known_hosts lines for target from files, using
// ssh-keygen -F so hashed entries are found too. Missing files are skipped.
func lookupKnownHosts(ctx context.Context, target string, port int, files []string, sshConfig string) (string, error) {
	name := knownHostName(ctx, target, port, sshConfig)
	if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, " \t\r\n\x00") {
		return "", errors.New("invalid SSH host name")
	}
	var lines []string
	for _, file := range files {
		file = localPath(file)
		if info, err := os.Stat(file); err != nil || !info.Mode().IsRegular() {
			continue
		}
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, err := exec.CommandContext(probe, "ssh-keygen", "-F", name, "-f", file).Output()
		cancel()
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			return "", fmt.Errorf("ssh-keygen: %w", err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") && !containsLine(lines, line) {
				lines = append(lines, line)
			}
		}
	}
	if len(lines) == 0 {
		return "", nil
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func containsLine(lines []string, line string) bool {
	for _, existing := range lines {
		if existing == line {
			return true
		}
	}
	return false
}

func defaultKnownHostsFiles() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return []string{filepath.Join(home, ".ssh", "known_hosts"), filepath.Join(home, ".ssh", "known_hosts2")}
}

// knownHostsOption builds the UserKnownHostsFile value for ssh: the stored
// entries first, then the user's own files that exist, so a machine with
// ~/.ssh keeps verifying as before and one without it uses the stored
// entries. It is empty when OpenSSH should use its defaults.
func knownHostsOption(stored string, own []string) string {
	files := []string{}
	if stored != "" {
		files = append(files, stored)
	}
	for _, file := range own {
		file = localPath(file)
		if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
			files = append(files, file)
		}
	}
	if len(files) == 0 {
		return ""
	}
	quoted := make([]string, len(files))
	for i, file := range files {
		quoted[i] = strconv.Quote(file)
	}
	return strings.Join(quoted, " ")
}

// relayKnownHostsFile returns the UserKnownHostsFile value for a relay host.
// Entries come from the database or, the first time, from the user's own
// known_hosts, which are then kept for machines without ~/.ssh. Empty means
// OpenSSH uses its own files.
func relayKnownHostsFile(ctx context.Context, target string, port int) (string, error) {
	if port == 0 {
		port = 22
	}
	db, err := store()
	if err != nil {
		return "", err
	}
	_, address, found := strings.Cut(target, "@")
	if !found {
		address = target
	}
	var lines string
	err = db.QueryRowContext(ctx, `SELECT lines FROM ssh_known_hosts WHERE address = ? AND port = ?`, address, port).Scan(&lines)
	if errors.Is(err, sql.ErrNoRows) {
		lines, err = lookupKnownHosts(ctx, target, port, defaultKnownHostsFiles(), "")
		if err == nil && lines != "" {
			err = saveKnownHosts(ctx, address, port, lines)
		}
	}
	if err != nil || lines == "" {
		return "", err
	}
	path, err := materialise("known_hosts", []byte(lines))
	if err != nil {
		return "", err
	}
	return knownHostsOption(path, defaultKnownHostsFiles()), nil
}

func saveKnownHosts(ctx context.Context, address string, port int, lines string) error {
	return storeTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO ssh_known_hosts (address, port, lines) VALUES (?, ?, ?)
			ON CONFLICT(address, port) DO UPDATE SET lines = excluded.lines`, address, port, lines)
		return err
	})
}

// privateKeyMatches reports whether an unencrypted OpenSSH private key belongs
// to the given public key line.
func privateKeyMatches(private, public []byte) bool {
	signer, err := ssh.ParsePrivateKey(private)
	if err != nil {
		return false
	}
	want := strings.Fields(string(public))
	got := strings.Fields(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return len(want) >= 2 && len(got) >= 2 && want[0] == got[0] && want[1] == got[1]
}
