package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// OpenSSH reads keys and known hosts from files. The database holds the
// material; this process writes the files it needs into one private runtime
// directory (0700, files 0600) and removes it on exit. Directories left by a
// process that no longer runs are removed the next time one is created.

var runtimeFiles struct {
	sync.Mutex
	dir string
}

const runtimePrefix = "vm-studio-run-"

func runtimeBase() string {
	if dir := os.Getenv("VM_STUDIO_RUNTIME_DIR"); dir != "" {
		return localPath(dir)
	}
	return os.TempDir()
}

func runtimeDirLocked() (string, error) {
	if runtimeFiles.dir != "" {
		return runtimeFiles.dir, nil
	}
	base := runtimeBase()
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", err
	}
	sweepRuntimeDirs(base)
	dir, err := os.MkdirTemp(base, fmt.Sprintf("%s%d-", runtimePrefix, os.Getpid()))
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	runtimeFiles.dir = dir
	return dir, nil
}

func sweepRuntimeDirs(base string) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, entry := range entries {
		rest, ok := strings.CutPrefix(entry.Name(), runtimePrefix)
		if !ok || !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(strings.SplitN(rest, "-", 2)[0])
		if err != nil || pid < 1 || pid == os.Getpid() || !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			continue
		}
		path := filepath.Join(base, entry.Name())
		if info, err := os.Lstat(path); err == nil && info.IsDir() && ownedByMe(info) {
			_ = os.RemoveAll(path)
		}
	}
}

func ownedByMe(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Getuid()
}

// materialise writes data to a private file named after its content and kind.
func materialise(kind string, data []byte) (string, error) {
	runtimeFiles.Lock()
	defer runtimeFiles.Unlock()
	dir, err := runtimeDirLocked()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(kind+"\x00"), data...))
	path := filepath.Join(dir, hex.EncodeToString(sum[:12])+"-"+kind)
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		return path, nil
	}
	file, err := os.CreateTemp(dir, ".write-")
	if err != nil {
		return "", err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Chmod(0600), file.Close()); err != nil {
		_ = os.Remove(file.Name())
		return "", err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		_ = os.Remove(file.Name())
		return "", err
	}
	return path, nil
}

// cleanupRuntime removes this process's materialised files.
func cleanupRuntime() {
	runtimeFiles.Lock()
	defer runtimeFiles.Unlock()
	if runtimeFiles.dir != "" {
		_ = os.RemoveAll(runtimeFiles.dir)
		runtimeFiles.dir = ""
	}
}

// storeTx runs fn in one write transaction and bumps the given revision areas with it.
func storeTx(ctx context.Context, fn func(*sql.Tx) error, areas ...string) error {
	db, err := store()
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	for _, area := range areas {
		if err := bumpRevision(ctx, tx, area); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// bumpStoreRevisions records changes made outside the database, such as VM state on a host.
func bumpStoreRevisions(ctx context.Context, areas ...string) error {
	return storeTx(ctx, func(*sql.Tx) error { return nil }, areas...)
}

const lockLease = 30 * time.Second

var errStoreLockHeld = errors.New("another vm-studio operation is changing this. Try again when it finishes")

// storeLock takes a named lease that replaces lock files. The holder renews it
// while it runs, so a lease of a process that died expires. It does not wait
// and is not reentrant.
func storeLock(ctx context.Context, name string) (func(), error) {
	db, err := store()
	if err != nil {
		return nil, err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(raw[:])
	now := time.Now()
	result, err := db.ExecContext(ctx, `INSERT INTO locks (name, token, expires_at) VALUES (?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET token = excluded.token, expires_at = excluded.expires_at
		WHERE locks.expires_at < ?`, name, token, now.Add(lockLease).UnixMilli(), now.UnixMilli())
	if err != nil {
		return nil, err
	}
	if rows, err := result.RowsAffected(); err != nil || rows != 1 {
		return nil, errStoreLockHeld
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(lockLease / 3)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_, _ = db.Exec(`UPDATE locks SET expires_at = ? WHERE name = ? AND token = ?`,
					time.Now().Add(lockLease).UnixMilli(), name, token)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			<-done
			_, _ = db.Exec(`DELETE FROM locks WHERE name = ? AND token = ?`, name, token)
		})
	}, nil
}
