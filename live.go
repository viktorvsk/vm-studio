package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

type cliWork struct {
	ID     string    `json:"id"`
	PID    int       `json:"pid"`
	Label  string    `json:"label"`
	Target string    `json:"target,omitempty"`
	Status string    `json:"status"`
	Start  time.Time `json:"started_at"`
}

func trackCLI(args []string) func(error) {
	noop := func(error) {}
	if len(args) == 0 || os.Getenv("VM_STUDIO_CONSOLE_CHILD") == "1" || slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		return noop
	}
	labels := map[string]string{
		"up": "Create VM", "start": "Start VM", "stop": "Stop VM", "down": "Wipe VM",
		"exec": "Run guest command", "unlock": "Unlock data disk", "check": "Check host readiness", "ssh": "Connect to VM",
		"attach-relay": "Attach VM relay", "deploy-relay": "Deploy relay", "delete-relay": "Remove VM relay",
		"network": "Update VM networking",
	}
	label := labels[args[0]]
	var target string
	if len(args) > 1 {
		switch {
		case args[0] == "dns-profile" && args[1] == "save":
			label = "Save DNS credentials"
		case args[0] == "ssh-key" && args[1] == "save":
			label = "Save SSH public key"
		case args[0] == "domain" && args[1] == "assign":
			label = "Assign VM domain"
		case args[0] == "host" && args[1] == "save":
			label = "Save host"
		case args[0] == "relay-host" && args[1] == "set":
			label = "Set public relay host"
		}
		switch args[0] {
		case "start", "stop", "down", "exec", "unlock", "ssh", "attach-relay", "delete-relay", "network":
			target = workTarget(args[1])
		case "up", "deploy-relay", "dns-profile":
			for i, arg := range args[1:] {
				if value, ok := strings.CutPrefix(arg, "--name="); ok {
					target = workTarget(value)
				} else if arg == "--name" && i+2 < len(args) {
					target = workTarget(args[i+2])
				}
			}
		case "domain":
			if len(args) >= 3 && args[1] == "assign" {
				target = workTarget(args[2])
			}
		}
	}
	if label == "" {
		return noop
	}
	now := time.Now().UTC()
	work := cliWork{ID: fmt.Sprintf("%d-%d", os.Getpid(), now.UnixNano()), PID: os.Getpid(), Label: label,
		Target: target, Status: "running", Start: now}
	ctx := context.Background()
	err := storeTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO activity (id, pid, label, target, status, started_at) VALUES (?, ?, ?, ?, ?, ?)`,
			work.ID, work.PID, work.Label, work.Target, work.Status, work.Start.Format(time.RFC3339Nano))
		return err
	}, "activity")
	if err != nil {
		return noop
	}
	return func(err error) {
		work.Status = "succeeded"
		if err != nil {
			work.Status = "failed"
		}
		// Completion also invalidates remote inventories whose state is on SSH hosts.
		_ = storeTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE activity SET status = ? WHERE id = ?`, work.Status, work.ID)
			return err
		}, "activity", "vms")
	}
}

func workTarget(value string) string {
	host, name, qualified := strings.Cut(value, "/")
	if instanceName.MatchString(host) && (!qualified || instanceName.MatchString(name)) {
		return value
	}
	return ""
}

func readCLIWork(ctx context.Context) []cliWork {
	db, err := store()
	if err != nil {
		return nil
	}
	cutoff := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339Nano)
	_, _ = db.ExecContext(ctx, `DELETE FROM activity WHERE status != 'running' AND started_at < ?`, cutoff)
	rows, err := db.QueryContext(ctx, `SELECT id, pid, label, target, status, started_at FROM activity`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var work []cliWork
	for rows.Next() {
		var item cliWork
		var started string
		if rows.Scan(&item.ID, &item.PID, &item.Label, &item.Target, &item.Status, &started) != nil {
			continue
		}
		item.Start, err = time.Parse(time.RFC3339Nano, started)
		if err != nil || item.PID < 1 {
			continue
		}
		if item.Status == "running" && errors.Is(syscall.Kill(item.PID, 0), syscall.ESRCH) {
			item.Status = "interrupted"
		}
		if item.Status != "running" && time.Since(item.Start) > 24*time.Hour {
			continue
		}
		work = append(work, item)
	}
	slices.SortFunc(work, func(a, b cliWork) int {
		if a.Status == "running" && b.Status != "running" {
			return -1
		}
		if b.Status == "running" && a.Status != "running" {
			return 1
		}
		return b.Start.Compare(a.Start)
	})
	return work[:min(len(work), 12)]
}

type liveRevision struct {
	VMs      uint64 `json:"vms"`
	Hosts    uint64 `json:"hosts"`
	DNS      uint64 `json:"dns"`
	Defaults uint64 `json:"vm_defaults"`
	SSHKeys  uint64 `json:"ssh_keys"`
	Admins   uint64 `json:"admins"`
}

type liveSnapshot struct {
	Activity consoleActivity `json:"activity"`
	CLI      []cliWork       `json:"cli"`
	Revision liveRevision    `json:"revision"`
}

func (c *vmConsole) notifyLocked() {
	if c.changed != nil {
		close(c.changed)
	}
	c.changed = make(chan struct{})
}

func (c *vmConsole) snapshot() (liveSnapshot, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.changed == nil {
		c.changed = make(chan struct{})
	}
	return liveSnapshot{c.activity, c.cli, c.revision}, c.changed
}

// watchState polls the database revisions, which every writer bumps in the
// same transaction as its change, including CLI processes, and pushes changes
// to browsers.
func (c *vmConsole) watchState(ctx context.Context) {
	db, err := store()
	if err != nil {
		return
	}
	var seen map[string]int64
	update := func(force bool) {
		revisions, err := storeRevisions(ctx, db)
		if err != nil {
			return
		}
		changed := func(area string) bool { return seen == nil || revisions[area] != seen[area] }
		var cli []cliWork
		refreshCLI := force || changed("activity")
		if refreshCLI {
			cli = readCLIWork(ctx)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		next := liveRevision{VMs: uint64(revisions["vms"]), Hosts: uint64(revisions["hosts"]), DNS: uint64(revisions["dns"]),
			Defaults: uint64(revisions["defaults"]), SSHKeys: uint64(revisions["ssh_keys"]), Admins: uint64(revisions["admins"])}
		seen = revisions
		if next == c.revision && (!refreshCLI || slices.Equal(cli, c.cli)) {
			return
		}
		c.revision = next
		if refreshCLI {
			c.cli = cli
		}
		c.notifyLocked()
	}
	update(true)
	go func() {
		poll := time.NewTicker(time.Second)
		defer poll.Stop()
		// The sweep marks CLI processes that ended without recording their result.
		sweep := time.NewTicker(20 * time.Second)
		defer sweep.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-poll.C:
				update(false)
			case <-sweep.C:
				update(true)
			}
		}
	}()
}

func (c *vmConsole) live(w http.ResponseWriter, r *http.Request) {
	upgrader := websocket.Upgrader{
		CheckOrigin: c.sameOrigin, // auth.go: the public URL with Google sign-in
	}
	socket, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer socket.Close()
	socket.SetReadLimit(1024)
	_ = socket.SetReadDeadline(time.Now().Add(45 * time.Second))
	socket.SetPongHandler(func(string) error {
		return socket.SetReadDeadline(time.Now().Add(45 * time.Second))
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := socket.ReadMessage(); err != nil {
				return
			}
		}
	}()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	ctx := c.ctx
	if ctx == nil {
		ctx = r.Context()
	}
	for {
		data, changed := c.snapshot()
		_ = socket.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := socket.WriteJSON(data); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-changed:
		case <-ping.C:
			if err := socket.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
				return
			}
		}
	}
}
