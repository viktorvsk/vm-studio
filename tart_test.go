package main

import (
	"context"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestTartOptions(t *testing.T) {
	flags := flag.NewFlagSet("tart", flag.ContinueOnError)
	flags.Int("disk", 50, "")
	flags.String("ssh-pub-key", "", "")
	item := lab{Name: "apple-build", Mode: "vm", User: "labuser", CPU: 2, Memory: 8, Disk: 50}
	opts, err := tartOptions(flags, item, time.Minute)
	if err != nil || opts.Backend != tartBackend || opts.Image != defaultTartImage || opts.Disk != 120 || opts.User != "" {
		t.Fatalf("Tart default options = %#v, %v", opts, err)
	}
	if err := flags.Set("ssh-pub-key", "key.pub"); err != nil {
		t.Fatal(err)
	}
	if _, err := tartOptions(flags, item, time.Minute); err == nil || !strings.Contains(err.Error(), "--ssh-pub-key") {
		t.Fatalf("Tart accepted an Ubuntu SSH option: %v", err)
	}
	if _, err := selectRequestedBackend(tartBackend, "container"); err == nil {
		t.Fatal("Tart accepted container mode")
	}
	_, err = selectRequestedBackend(tartBackend, "vm")
	if supported := runtime.GOOS == "darwin" && runtime.GOARCH == "arm64"; supported != (err == nil) {
		t.Fatalf("Tart host selection = %v, platform supported = %t", err, supported)
	}
}

func TestTartResumeAndWipe(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("TART_TEST_DIR", dir)
	t.Setenv("TART_TEST_OS", "darwin")
	t.Setenv("TART_TEST_DISK", "140")

	const stub = `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$TART_TEST_DIR/commands"
state=$TART_TEST_DIR/state
case "$1" in
    list)
        printf '[{"Name":"vm-studio-apple-build-unrelated","State":"running"}'
        if [ -f "$state" ]; then
            printf ',{"Name":"vm-studio-apple-build-demo","State":"%s"}' "$(cat "$state")"
        fi
        printf ']\n'
        ;;
    clone)
        [ "${TART_NO_AUTO_PRUNE+x}" = x ]
        printf 'stopped' > "$state"
        ;;
    get)
        printf '{"OS":"%s","Disk":%s}\n' "$TART_TEST_OS" "$TART_TEST_DISK"
        ;;
    set)
        if [ ! -f "$TART_TEST_DIR/retry" ]; then
            touch "$TART_TEST_DIR/retry"
            exit 7
        fi
        ;;
    run)
        printf 'running' > "$state"
        until [ ! -f "$state" ] || [ "$(cat "$state")" != running ]; do
            sleep 0.1
        done
        ;;
    exec)
        case "$4" in
            true|/usr/bin/xcodebuild|/usr/bin/xcrun) ;;
            *) exit 2 ;;
        esac
        ;;
    stop) printf 'stopped' > "$state" ;;
    delete) [ "$(cat "$state")" = stopped ]; rm "$state" ;;
    *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "tart"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	item := lab{Name: "apple-build", ID: "demo", Backend: tartBackend, Image: "trusted-image", Mode: "vm", CPU: 4, Memory: 8, Disk: 120}
	host := machine{dir: dir, lab: item}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t.Cleanup(func() {
		if err := os.Remove(filepath.Join(dir, "state")); err != nil && !os.IsNotExist(err) {
			t.Error(err)
		}
	})
	if err := host.create(ctx, nil); err == nil {
		t.Fatal("expected first Tart configuration to fail")
	}
	got, err := reconcileLab(ctx, dir, item, provisionInputs{})
	if err != nil || !got.lab.Ready {
		t.Fatalf("Tart did not become ready after retry: %v", err)
	}
	if err := host.remove(ctx); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(filepath.Join(dir, "commands"))
	if err != nil {
		t.Fatal(err)
	}
	calls := string(out)
	if strings.Count(calls, "clone ") != 1 || strings.Count(calls, "set ") != 2 || strings.Contains(calls, "--disk-size") {
		t.Fatalf("Tart failed to reuse the existing image without shrinking it:\n%s", calls)
	}
	for _, expected := range []string{
		"set vm-studio-apple-build-demo --cpu 4 --memory 8192",
		"run --no-graphics vm-studio-apple-build-demo",
		"/usr/bin/xcodebuild -checkFirstLaunchStatus",
		"/usr/bin/xcrun --sdk iphoneos --show-sdk-version",
		"/usr/bin/xcrun --sdk macosx --show-sdk-version",
		"stop vm-studio-apple-build-demo\ndelete vm-studio-apple-build-demo",
	} {
		if !strings.Contains(calls, expected) {
			t.Errorf("missing Tart call %q", expected)
		}
	}
	if strings.Contains(calls, "delete vm-studio-apple-build-unrelated") {
		t.Fatal("Tart wiped an unrelated guest")
	}
}
