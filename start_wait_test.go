package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startWaitStub answers list from instances.json, logs every call, and fails
// the first "failures" guest probes (exec ... true) counted in probes.
const startWaitStub = `#!/bin/sh
dir=$(dirname "$0")
printf '%s\n' "$*" >> "$dir/calls"
if [ "$1" = --project ]; then shift 2; fi
case "$1" in
  list) cat "$dir/instances.json" ;;
  start) ;;
  exec)
    cat > /dev/null
    n=$(cat "$dir/probes" 2>/dev/null || echo 0)
    n=$((n+1))
    printf '%s' "$n" > "$dir/probes"
    [ "$n" -gt "$(cat "$dir/failures")" ] ;;
  *) exit 2 ;;
esac
`

func startWaitSetup(t *testing.T, status string, failures string) (string, machine) {
	t.Helper()
	dir := fakeIncus(t)
	old := guestProbeInterval
	guestProbeInterval = 10 * time.Millisecond
	t.Cleanup(func() { guestProbeInterval = old })
	setFake(t, dir, "incus", startWaitStub)
	if err := os.Chmod(filepath.Join(dir, "incus"), 0700); err != nil {
		t.Fatal(err)
	}
	setFake(t, dir, "failures", failures)
	item := testLab()
	setFake(t, dir, "instances.json", `[{"name":"demo-box","status":"`+status+`","config":{"user.vm-studio-id":"owner"}}]`)
	if err := os.WriteFile(filepath.Join(dir, "calls"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	return dir, machine{dir: dir, lab: item}
}

func TestIncusStartReturnsOnlyOnceGuestAnswers(t *testing.T) {
	dir, m := startWaitSetup(t, "Stopped", "2")
	if err := m.start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	calls := incusCalls(t, dir)
	starts := callsWith(calls, " start ")
	probes := callsWith(calls, "exec", "true")
	if len(starts) != 1 || len(probes) != 3 {
		t.Fatalf("starts=%v probes=%v", starts, probes)
	}
	first, firstProbe := -1, -1
	for i, call := range calls {
		if strings.Contains(call, " start ") && first < 0 {
			first = i
		}
		if strings.Contains(call, "exec") && firstProbe < 0 {
			firstProbe = i
		}
	}
	if first < 0 || firstProbe < first {
		t.Fatalf("start must precede probes: %v", calls)
	}
	if last := calls[len(calls)-1]; !strings.Contains(last, "exec") {
		t.Fatalf("last call should be the successful probe: %v", calls)
	}
}

func TestIncusStartOnRunningInstanceStillProbes(t *testing.T) {
	dir, m := startWaitSetup(t, "Running", "0")
	if err := m.start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	calls := incusCalls(t, dir)
	if len(callsWith(calls, " start ")) != 0 || len(callsWith(calls, "exec", "true")) < 1 {
		t.Fatalf("calls: %v", calls)
	}
}

func TestIncusStartTimesOutWithClearError(t *testing.T) {
	_, m := startWaitSetup(t, "Stopped", "1000")
	old := guestStartWaitLimit
	guestStartWaitLimit = 300 * time.Millisecond
	t.Cleanup(func() { guestStartWaitLimit = old })
	err := m.start(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "demo-box") || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("error: %v", err)
	}
}

func TestLimaStartIssuesNoIncusProbe(t *testing.T) {
	dir := fakeIncus(t)
	m := machine{dir: dir, lab: lab{Name: "demo-box", Backend: "lima"}}
	// Without a lima.yaml the guest is missing; start must refuse without touching Incus.
	if err := m.start(context.Background(), nil); err == nil {
		t.Fatal("expected missing error")
	}
	if got := incusCalls(t, dir); len(callsWith(got, "exec")) != 0 {
		t.Fatalf("calls: %v", got)
	}
}
