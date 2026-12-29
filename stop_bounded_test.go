package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stopStub answers list from instances.json, logs every call, and fails the
// first "failures" clean stop requests. A failed request rewrites the instance
// as Stopped when the file "stops-anyway" exists. A forced stop fails when
// "fail-force" exists.
const stopStub = `#!/bin/sh
dir=$(dirname "$0")
printf '%s\n' "$*" >> "$dir/calls"
if [ "$1" = --project ]; then shift 2; fi
case "$1" in
  list) cat "$dir/instances.json" ;;
  stop)
    case "$*" in
      *--force*) [ ! -e "$dir/fail-force" ] || { echo "Error: cannot power off" >&2; exit 1; } ;;
      *)
        n=$(cat "$dir/requests" 2>/dev/null || echo 0)
        n=$((n+1))
        printf '%s' "$n" > "$dir/requests"
        if [ "$n" -le "$(cat "$dir/failures")" ]; then
          [ ! -e "$dir/stops-anyway" ] || printf '[{"name":"demo-box","status":"Stopped","config":{"user.vm-studio-id":"owner"}}]' > "$dir/instances.json"
          echo "Error: Failed shutting down instance, status is \"Running\": context deadline exceeded" >&2
          exit 1
        fi ;;
    esac ;;
  *) exit 2 ;;
esac
`

func shortenIncusStop(t *testing.T) {
	t.Helper()
	oldWait, oldPause := incusStopWaitLimit, incusStopPause
	incusStopWaitLimit, incusStopPause = 150*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { incusStopWaitLimit, incusStopPause = oldWait, oldPause })
}

func stopSetup(t *testing.T, status, failures string) (string, machine) {
	t.Helper()
	shortenIncusStop(t)
	dir := fakeIncus(t)
	setFake(t, dir, "incus", stopStub)
	if err := os.Chmod(filepath.Join(dir, "incus"), 0700); err != nil {
		t.Fatal(err)
	}
	setFake(t, dir, "failures", failures)
	setFake(t, dir, "instances.json", `[{"name":"demo-box","status":"`+status+`","config":{"user.vm-studio-id":"owner"}}]`)
	if err := os.WriteFile(filepath.Join(dir, "calls"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	return dir, machine{dir: dir, lab: testLab()}
}

func stopCalls(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	for _, call := range incusCalls(t, dir) {
		if strings.Contains(call, " stop ") || strings.HasPrefix(call, "stop ") {
			out = append(out, call)
		}
	}
	return out
}

// captureStderr returns what fn wrote to os.Stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	fn()
	os.Stderr = old
	w.Close()
	data, _ := io.ReadAll(r)
	return string(data)
}

func TestIncusStopCleanOnFirstRequest(t *testing.T) {
	dir, m := stopSetup(t, "Running", "0")
	if err := m.stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := stopCalls(t, dir)
	if len(got) != 1 || !strings.HasSuffix(got[0], "stop --timeout 60 local:demo-box") || strings.Contains(got[0], "--force") {
		t.Fatalf("stop calls: %v", got)
	}
}

func TestIncusStopAsksAgainWhileStillRunning(t *testing.T) {
	dir, m := stopSetup(t, "Running", "1")
	var err error
	note := captureStderr(t, func() { err = m.stop(context.Background()) })
	if err != nil {
		t.Fatal(err)
	}
	if note != "" {
		t.Fatalf("a stop that succeeded wrote to stderr: %q", note)
	}
	got := stopCalls(t, dir)
	if len(got) != 2 {
		t.Fatalf("stop calls: %v", got)
	}
	for _, call := range got {
		if !strings.HasSuffix(call, "stop --timeout 60 local:demo-box") {
			t.Fatalf("unexpected request %q", call)
		}
	}
}

func TestIncusStopSucceedsWhenFailedRequestLeftItStopped(t *testing.T) {
	dir, m := stopSetup(t, "Running", "1")
	setFake(t, dir, "stops-anyway", "")
	if err := m.stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := stopCalls(t, dir); len(got) != 1 {
		t.Fatalf("stop calls: %v", got)
	}
}

func TestIncusStopPowersOffAfterTheLimit(t *testing.T) {
	dir, m := stopSetup(t, "Running", "100000")
	var err error
	note := captureStderr(t, func() { err = m.stop(context.Background()) })
	if err != nil {
		t.Fatal(err)
	}
	got := stopCalls(t, dir)
	if len(got) < 3 {
		t.Fatalf("expected repeated requests then a forced stop: %v", got)
	}
	last := got[len(got)-1]
	if !strings.HasSuffix(last, "stop --force local:demo-box") {
		t.Fatalf("last stop call: %q", last)
	}
	for _, call := range got[:len(got)-1] {
		if !strings.HasSuffix(call, "stop --timeout 60 local:demo-box") {
			t.Fatalf("only timed requests may precede the forced stop: %v", got)
		}
	}
	if !strings.Contains(note, "demo-box") || !strings.Contains(note, "powered off") {
		t.Fatalf("stderr note: %q", note)
	}
}

func TestIncusStopReturnsForcedStopFailure(t *testing.T) {
	dir, m := stopSetup(t, "Running", "100000")
	setFake(t, dir, "fail-force", "")
	var err error
	captureStderr(t, func() { err = m.stop(context.Background()) })
	if err == nil || !strings.Contains(err.Error(), "cannot power off") {
		t.Fatalf("expected the forced stop failure with Incus's message, got %v", err)
	}
}

func TestIncusStopAlreadyStoppedIssuesNoStop(t *testing.T) {
	dir, m := stopSetup(t, "Stopped", "0")
	if err := m.stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := stopCalls(t, dir); len(got) != 0 {
		t.Fatalf("stop calls: %v", got)
	}
}
