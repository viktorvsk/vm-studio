package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
)

type savedSSHKey struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
}

// savedSSHKeyPath materialises a saved public key for commands that take a key file.
func savedSSHKeyPath(name string) (string, error) {
	key, err := savedPublicKey(context.Background(), name)
	if err != nil {
		return "", err
	}
	return materialise(name+".pub", key)
}

func savedPublicKey(ctx context.Context, name string) ([]byte, error) {
	if !instanceName.MatchString(name) {
		return nil, errors.New("use a lowercase key name with up to 30 letters, numbers or hyphens")
	}
	db, err := store()
	if err != nil {
		return nil, err
	}
	var key string
	err = db.QueryRowContext(ctx, `SELECT public_key FROM ssh_public_keys WHERE name = ?`, name).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("no saved SSH key %q", name)
	}
	return []byte(key), err
}

func publicSSHKeyInfo(name string, key []byte) savedSSHKey {
	fields := strings.Fields(string(key))
	raw, _ := base64.StdEncoding.DecodeString(fields[1])
	return savedSSHKey{Name: name, Type: fields[0], Fingerprint: sshFingerprint(raw)}
}

func saveSSHPublicKey(name, text string) (savedSSHKey, error) {
	if !instanceName.MatchString(name) {
		return savedSSHKey{}, errors.New("use a lowercase key name with up to 30 letters, numbers or hyphens")
	}
	key, err := sshPublicKey([]byte(text))
	if err != nil {
		return savedSSHKey{}, err
	}
	if len(key) > 8192 {
		return savedSSHKey{}, errors.New("SSH public key exceeds 8192 bytes")
	}
	ctx := context.Background()
	err = storeTx(ctx, func(tx *sql.Tx) error {
		var old string
		err := tx.QueryRowContext(ctx, `SELECT public_key FROM ssh_public_keys WHERE name = ?`, name).Scan(&old)
		if err == nil {
			if old != string(key) {
				return errors.New("a different public key already uses that name")
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ssh_public_keys (name, public_key) VALUES (?, ?)`, name, string(key))
		return err
	}, "ssh_keys")
	if err != nil {
		return savedSSHKey{}, err
	}
	return publicSSHKeyInfo(name, key), nil
}

func listSSHPublicKeys() ([]savedSSHKey, error) {
	db, err := store()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(context.Background(), `SELECT name, public_key FROM ssh_public_keys ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := []savedSSHKey{}
	for rows.Next() {
		var name, public string
		if err := rows.Scan(&name, &public); err != nil {
			return nil, err
		}
		key, err := sshPublicKey([]byte(public))
		if err != nil {
			return nil, fmt.Errorf("saved SSH key %s: %w", name, err)
		}
		keys = append(keys, publicSSHKeyInfo(name, key))
	}
	return keys, rows.Err()
}

func sshKeyCommand(args []string) error {
	if len(args) == 1 && args[0] == "list" {
		keys, err := listSSHPublicKeys()
		if err != nil {
			return err
		}
		return printJSON(keys)
	}
	flags := flag.NewFlagSet("ssh-key save", flag.ContinueOnError)
	name := flags.String("name", "", "label for the saved key")
	file := flags.String("public-key", "", "OpenSSH public key file")
	if len(args) == 0 || args[0] != "save" {
		return errors.New("use ssh-key list or ssh-key save --name NAME --public-key FILE")
	}
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("provide an OpenSSH public key file with --public-key")
	}
	public, err := os.ReadFile(localPath(*file))
	if err != nil {
		return err
	}
	key, err := saveSSHPublicKey(*name, string(public))
	if err != nil {
		return err
	}
	return printJSON(key)
}

func webSavedSSHKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var input struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
		}
		if !decodeConsoleJSON(w, r, &input) {
			return
		}
		key, err := saveSSHPublicKey(input.Name, input.PublicKey)
		if err != nil {
			webError(w, http.StatusBadRequest, err)
			return
		}
		webJSON(w, http.StatusOK, key)
		return
	}
	keys, err := listSSHPublicKeys()
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	webJSON(w, http.StatusOK, keys)
}
