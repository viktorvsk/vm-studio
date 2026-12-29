package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	baseAliasPrefix = "vm-studio-base-"
	// Longer than any VM name, so a builder can never share a name with a VM.
	baseBuilderPrefix = "vm-studio-base-builder-"
	baseMarker        = "user.vm-studio-base"
)

var baseAlias = regexp.MustCompile(`^` + baseAliasPrefix + `[a-z0-9-]+$`)

// baseKey identifies everything that goes into a shared base image. Machines
// with equal keys start from the same image.
func baseKey(image, mode, arch string, bootstrap, cloudInit []byte) string {
	hash := sha256.New()
	for _, part := range [][]byte{[]byte(image), []byte(mode), []byte(arch), bootstrap, cloudInit} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		hash.Write(size[:])
		hash.Write(part)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

type baseImage struct {
	Alias   string    `json:"alias"`
	Size    int64     `json:"size_bytes"`
	Created time.Time `json:"created_at"`
}

func baseImages(ctx context.Context, project string) ([]baseImage, error) {
	out, err := capture(incus(ctx, project, "image", "list", "local:", "--format=json"))
	if err != nil {
		return nil, err
	}
	var images []struct {
		Aliases []struct{ Name string }
		Size    int64
		Created time.Time `json:"created_at"`
	}
	if err := json.Unmarshal(out, &images); err != nil {
		return nil, fmt.Errorf("read Incus images: %w", err)
	}
	bases := make([]baseImage, 0)
	for _, image := range images {
		for _, alias := range image.Aliases {
			if baseAlias.MatchString(alias.Name) {
				bases = append(bases, baseImage{Alias: alias.Name, Size: image.Size, Created: image.Created})
			}
		}
	}
	return bases, nil
}

// ensureBase returns the alias of the provisioned image that guests with these
// inputs share, building it when this Incus project does not have it yet.
func (m machine) ensureBase(ctx context.Context, p provisionInputs) (string, error) {
	key := baseKey(m.lab.Image, m.lab.Mode, runtime.GOARCH, []byte(bootstrapGuest), p.cloudInit)
	alias := baseAliasPrefix + key[:16]
	bases, err := baseImages(ctx, m.lab.IncusProject)
	if err != nil {
		return "", err
	}
	for _, base := range bases {
		if base.Alias == alias {
			return alias, nil
		}
	}
	builder := machine{dir: m.dir, lab: lab{Name: baseBuilderPrefix + key[:16], ID: key, Backend: "incus",
		IncusProject: m.lab.IncusProject, Mode: m.lab.Mode, Image: m.lab.Image, CPU: m.lab.CPU, Memory: m.lab.Memory,
		StoragePool: m.lab.StoragePool}}
	// An interrupted build leaves its builder behind. Start again from the image.
	if err := builder.removeBaseBuilder(ctx); err != nil {
		return "", err
	}
	if err := builder.buildBase(ctx, alias, p.cloudInit); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		return "", errors.Join(err, builder.removeBaseBuilder(cleanup))
	}
	return alias, nil
}

func (m machine) buildBase(ctx context.Context, alias string, cloudInit []byte) error {
	// The builder keeps the image's own root size. A larger one would become the
	// smallest disk of every machine made from the base.
	if err := stream(m.incus(ctx, m.incusLaunch(m.lab.Image, baseMarker+"="+m.lab.ID, false)...), nil); err != nil {
		return err
	}
	if err := m.waitForGuest(ctx); err != nil {
		return err
	}
	if err := m.waitCloudInit(ctx); err != nil {
		return err
	}
	if len(cloudInit) > 0 {
		if err := m.applyCloudInit(ctx, cloudInit); err != nil {
			return err
		}
	}
	if err := stream(m.guest(ctx, "bash", "-s", "--", "--base"), strings.NewReader(bootstrapGuest)); err != nil {
		return err
	}
	if err := m.stopIncus(ctx, m.builderStatus); err != nil {
		return err
	}
	if err := stream(m.incus(ctx, "publish", "local:"+m.lab.Name, "local:", "--alias", alias), nil); err != nil {
		return err
	}
	return m.removeBaseBuilder(ctx)
}

// builderStatus is the lower-case Incus status of this builder, or "missing".
// The builder carries the base marker rather than a VM id.
func (m machine) builderStatus(ctx context.Context) (string, error) {
	out, err := capture(m.incus(ctx, "list", "local:", "name="+m.lab.Name, "--format=json"))
	if err != nil {
		return "", err
	}
	var items []incusInstance
	if err := json.Unmarshal(out, &items); err != nil {
		return "", err
	}
	for _, item := range items {
		if item.Name == m.lab.Name {
			return strings.ToLower(item.Status), nil
		}
	}
	return "missing", nil
}

// removeBaseBuilder deletes this builder if it exists. It only ever deletes an
// instance that carries the marker of this exact base.
func (m machine) removeBaseBuilder(ctx context.Context) error {
	out, err := capture(m.incus(ctx, "list", "local:", "name="+m.lab.Name, "--format=json"))
	if err != nil {
		return err
	}
	var items []incusInstance
	if err := json.Unmarshal(out, &items); err != nil {
		return err
	}
	for _, item := range items {
		if item.Name != m.lab.Name {
			continue
		}
		if item.Config[baseMarker] != m.lab.ID {
			return fmt.Errorf("Incus instance %q is in the way of the base image build and was not made by it; rename or remove it", item.Name)
		}
		return stream(m.incus(ctx, "delete", "--force", "local:"+m.lab.Name), nil)
	}
	return nil
}

func baseCommand(ctx context.Context, args []string) error {
	const help = "use base list [--host HOST] or base remove ALIAS|--all [--host HOST]"
	if len(args) == 0 || (args[0] != "list" && args[0] != "remove") {
		return errors.New(help)
	}
	action, args := args[0], args[1:]
	flags := flag.NewFlagSet("base "+action, flag.ContinueOnError)
	host := flags.String("host", "", "registered VM host")
	var alias string
	all := false
	if action == "remove" {
		flags.BoolVar(&all, "all", false, "remove every base image")
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			alias, args = args[0], args[1:]
		}
	}
	if err := parse(flags, args); err != nil {
		return err
	}
	command := []string{"base", action}
	if action == "remove" {
		if (alias == "") != all {
			return errors.New("provide one base image alias or --all")
		}
		if alias != "" {
			if !baseAlias.MatchString(alias) {
				return fmt.Errorf("%q is not a base image; aliases start with %s", alias, baseAliasPrefix)
			}
			command = append(command, alias)
		}
	}
	if isRemoteHost(*host) {
		return runHostCommand(ctx, *host, flags, command...)
	}
	if err := requireIncus(); err != nil {
		return err
	}
	if action == "list" {
		bases, err := baseImages(ctx, os.Getenv("INCUS_PROJECT"))
		if err != nil {
			return err
		}
		return printJSON(bases)
	}
	return removeBases(ctx, os.Getenv("INCUS_PROJECT"), alias)
}

// removeBases deletes one base image, or all of them when alias is empty. The
// next up that needs a removed base builds it again.
func removeBases(ctx context.Context, project, alias string) error {
	if alias != "" && !baseAlias.MatchString(alias) {
		return fmt.Errorf("%q is not a base image; aliases start with %s", alias, baseAliasPrefix)
	}
	home, err := stateHome()
	if err != nil {
		return err
	}
	release, err := lockState(home)
	if err != nil {
		return err
	}
	defer release()
	bases, err := baseImages(ctx, project)
	if err != nil {
		return err
	}
	found := false
	for _, base := range bases {
		if alias != "" && base.Alias != alias {
			continue
		}
		found = true
		if err := stream(incus(ctx, project, "image", "delete", "local:"+base.Alias), nil); err != nil {
			return err
		}
	}
	if alias != "" && !found {
		return fmt.Errorf("there is no base image %s", alias)
	}
	return nil
}
