package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testBase(item lab, cloudInit []byte) (key, alias, builder string) {
	key = baseKey(item.Image, item.Mode, runtime.GOARCH, []byte(bootstrapGuest), cloudInit)
	return key, baseAliasPrefix + key[:16], baseBuilderPrefix + key[:16]
}

func TestBaseKeyFollowsItsInputs(t *testing.T) {
	key := func(image, mode, arch, bootstrap, cloudInit string) string {
		return baseKey(image, mode, arch, []byte(bootstrap), []byte(cloudInit))
	}
	want := key("image", "vm", "amd64", "script", "config")
	if len(want) != 64 || want != key("image", "vm", "amd64", "script", "config") {
		t.Fatalf("base key is not a stable SHA-256: %q", want)
	}
	for name, other := range map[string]string{
		"image":      key("other", "vm", "amd64", "script", "config"),
		"mode":       key("image", "container", "amd64", "script", "config"),
		"arch":       key("image", "vm", "arm64", "script", "config"),
		"bootstrap":  key("image", "vm", "amd64", "script2", "config"),
		"cloud-init": key("image", "vm", "amd64", "script", "config2"),
		"boundary":   key("image", "vm", "amd64", "scriptc", "onfig"),
	} {
		if other == want {
			t.Errorf("base key ignores a changed %s", name)
		}
	}
}

func TestEnsureBaseReusesExistingImage(t *testing.T) {
	dir := fakeIncus(t)
	item := testLab()
	_, alias, _ := testBase(item, defaultCloudInit)
	setFake(t, dir, "images.json", `[{"aliases":[{"name":"unrelated"}]},{"aliases":[{"name":"`+alias+`"}]}]`)
	got, err := machine{dir: dir, lab: item}.ensureBase(context.Background(), provisionInputs{cloudInit: defaultCloudInit})
	if err != nil || got != alias {
		t.Fatalf("ensureBase = %q, %v", got, err)
	}
	if calls := incusCalls(t, dir); len(calls) != 1 || calls[0] != "--project demo-project image list local: --format=json" {
		t.Fatalf("reusing a base ran more than the image lookup:\n%s", strings.Join(calls, "\n"))
	}
}

func TestEnsureBaseBuildsPublishesAndRemovesItsBuilder(t *testing.T) {
	for _, tc := range []struct {
		name, mode, pools, storage, kind string
		leftover                         bool
	}{
		{"vm-own-pool", "vm", fakeOwnPool, "--storage vm-studio ", "--vm", false},
		{"container-profile-pool", "container", fakeDirPool, "", "-c security.nesting=true", false},
		{"interrupted-build", "vm", fakeDirPool, "", "--vm", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := fakeIncus(t)
			item := testLab()
			item.Mode = tc.mode
			key, alias, builder := testBase(item, defaultCloudInit)
			setFake(t, dir, "pools.json", tc.pools)
			if tc.leftover {
				setFake(t, dir, "instances.json", `[{"name":"`+builder+`","status":"Stopped","config":{"user.vm-studio-base":"`+key+`"}}]`)
			}
			m := machine{dir: dir, lab: item}
			if err := m.chooseStoragePool(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got, err := m.ensureBase(context.Background(), provisionInputs{cloudInit: defaultCloudInit}); err != nil || got != alias {
				t.Fatalf("ensureBase = %q, %v, want %q", got, err, alias)
			}
			const project = "--project demo-project "
			guest := project + "exec local:" + builder + " --force-noninteractive -- "
			remove := project + "delete --force local:" + builder
			want := []string{
				project + "image list local: --format=json",
				project + "list local: name=" + builder + " --format=json",
			}
			if tc.leftover {
				want = append(want, remove)
			}
			want = append(want,
				project+"launch images:ubuntu/24.04/cloud local:"+builder+" -c user.vm-studio-base="+key+
					" -c limits.cpu=2 -c limits.memory=8GiB "+tc.storage+tc.kind,
				guest+"true",
				guest+"cloud-init status --wait --format json",
				guest+"cloud-init schema --config-file /var/lib/vm-studio/cloud-init.yml",
				guest+"bash -s -- --base",
				project+"stop --timeout 60 local:"+builder,
				project+"publish local:"+builder+" local: --alias "+alias,
				project+"list local: name="+builder+" --format=json",
				remove,
			)
			calls := incusCalls(t, dir)
			next := 0
			for _, call := range calls {
				if next < len(want) && call == want[next] {
					next++
				}
			}
			if next != len(want) {
				t.Fatalf("missing or misplaced call %q in:\n%s", want[next], strings.Join(calls, "\n"))
			}
			if launches := callsWith(calls, " launch "); len(launches) != 1 || strings.Contains(launches[0], "root,size") {
				t.Fatalf("the builder must launch once and keep the image's root size:\n%s", strings.Join(launches, "\n"))
			}
			if len(builder) <= 30 || instanceName.MatchString(builder) || len(builder) > 63 {
				t.Fatalf("builder name %q could be a VM name or is too long for Incus", builder)
			}
		})
	}
}

func TestEnsureBaseRemovesItsBuilderAfterFailure(t *testing.T) {
	for _, step := range []string{"launch", "cloud-init", "bash", "stop", "publish"} {
		t.Run(step, func(t *testing.T) {
			shortenIncusStop(t)
			dir := fakeIncus(t)
			item := testLab()
			_, alias, builder := testBase(item, defaultCloudInit)
			setFake(t, dir, "fail-"+step, "")
			got, err := machine{dir: dir, lab: item}.ensureBase(context.Background(), provisionInputs{cloudInit: defaultCloudInit})
			if err == nil || got != "" {
				t.Fatalf("a failed %s still returned base %q", step, got)
			}
			calls := incusCalls(t, dir)
			if last := calls[len(calls)-1]; last != "--project demo-project delete --force local:"+builder {
				t.Fatalf("the builder was left behind after a failed %s:\n%s", step, strings.Join(calls, "\n"))
			}
			if step != "publish" && len(callsWith(calls, " publish ")) != 0 {
				t.Fatalf("published %s after a failed %s", alias, step)
			}
		})
	}
}

func TestEnsureBaseNeverDeletesAnUnmarkedInstance(t *testing.T) {
	for name, config := range map[string]string{
		"vm":            `{"user.vm-studio-id":"someone"}`,
		"other-base":    `{"user.vm-studio-base":"another-key"}`,
		"operator-made": `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := fakeIncus(t)
			item := testLab()
			_, _, builder := testBase(item, nil)
			setFake(t, dir, "instances.json", `[{"name":"`+builder+`","status":"Running","config":`+config+`}]`)
			if _, err := (machine{dir: dir, lab: item}).ensureBase(context.Background(), provisionInputs{}); err == nil {
				t.Fatal("built a base over an instance that is not its builder")
			}
			calls := incusCalls(t, dir)
			if len(callsWith(calls, " delete ")) != 0 || len(callsWith(calls, " launch ")) != 0 {
				t.Fatalf("touched an instance that is not marked as the builder:\n%s", strings.Join(calls, "\n"))
			}
		})
	}
}

func TestLabFromBaseDoesNotApplyCloudInitAgain(t *testing.T) {
	for _, tc := range []struct {
		name, base string
		applies    bool
	}{{"from-base", "vm-studio-base-0123456789abcdef", false}, {"from-image", "", true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := fakeIncus(t)
			item := testLab()
			item.BaseImage = tc.base
			m := machine{dir: dir, lab: item}
			inputs := provisionInputs{publicKey: []byte("ssh-ed25519 key\n"), cloudInit: defaultCloudInit}
			if err := m.provision(context.Background(), inputs); err != nil {
				t.Fatal(err)
			}
			calls := incusCalls(t, dir)
			if applied := len(callsWith(calls, " cloud-init s", "/var/lib/vm-studio/cloud-init.yml")) > 0; applied != tc.applies {
				t.Fatalf("cloud-init applied = %t, want %t:\n%s", applied, tc.applies, strings.Join(calls, "\n"))
			}
			guest := "--project demo-project exec local:demo-box --force-noninteractive -- "
			for _, want := range []string{
				guest + "cloud-init status --wait --format json",
				guest + "bash -s -- labuser",
				guest + "cat /etc/ssh/ssh_host_ed25519_key.pub",
			} {
				if len(callsWith(calls, want)) != 1 {
					t.Errorf("missing per-machine step %q", want)
				}
			}
			if len(callsWith(calls, "install-file /etc/ssh/authorized_keys/labuser 0644")) != 1 {
				t.Error("the lab user's key was not installed")
			}
			if known, err := os.ReadFile(filepath.Join(dir, "known_hosts")); err != nil || !strings.HasPrefix(string(known), "demo-box ssh-ed25519 ") {
				t.Fatalf("the guest host key was not recorded: %v", err)
			}
		})
	}
}

func TestBaseRemoveOnlyTouchesBaseImages(t *testing.T) {
	dir := fakeIncus(t)
	const base, second = "vm-studio-base-0123456789abcdef", "vm-studio-base-fedcba9876543210"
	setFake(t, dir, "images.json", `[{"aliases":[{"name":"ubuntu-24.04"}]},{"aliases":[{"name":"`+base+`"}],"size":7,"created_at":"2026-01-02T03:04:05Z"},{"aliases":[{"name":"`+second+`"}]},{"aliases":[]}]`)
	for _, args := range [][]string{
		{"base", "remove", "ubuntu-24.04"}, {"base", "remove", "local:" + base}, {"base", "remove", "vm-studio-base-"},
		{"base", "remove"}, {"base", "remove", base, "--all"}, {"base", "remove", "--all", base}, {"base", "prune"},
	} {
		if err := run(context.Background(), args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	if err := removeBases(context.Background(), "demo-project", "ubuntu-24.04"); err == nil {
		t.Error("removed an image that is not a base")
	}
	if calls := incusCalls(t, dir); calls[0] != "" {
		t.Fatalf("a refused removal reached Incus:\n%s", strings.Join(calls, "\n"))
	}
	bases, err := baseImages(context.Background(), "demo-project")
	if err != nil || len(bases) != 2 || bases[0].Alias != base || bases[0].Size != 7 || bases[0].Created.Year() != 2026 {
		t.Fatalf("unexpected base list %+v: %v", bases, err)
	}
	if err := removeBases(context.Background(), "demo-project", base); err != nil {
		t.Fatal(err)
	}
	if err := removeBases(context.Background(), "demo-project", "vm-studio-base-missing"); err == nil {
		t.Error("removing an unknown base reported success")
	}
	if err := removeBases(context.Background(), "demo-project", ""); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--project demo-project image delete local:" + base,
		"--project demo-project image delete local:" + base,
		"--project demo-project image delete local:" + second,
	}
	if deleted := callsWith(incusCalls(t, dir), " delete "); strings.Join(deleted, "\n") != strings.Join(want, "\n") {
		t.Fatalf("unexpected deletions:\n%s", strings.Join(deleted, "\n"))
	}
}
