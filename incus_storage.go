package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// storagePool is the copy-on-write Incus pool that vm-studio creates for its machines.
const storagePool = "vm-studio"

type storagePoolInfo struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	UsedBytes  uint64 `json:"used_bytes,omitempty"`
	TotalBytes uint64 `json:"total_bytes,omitempty"`
}

// Storage pools belong to the whole Incus server, so these calls name no project.
func incusQuery(ctx context.Context, path string, into any) error {
	out, err := capture(exec.CommandContext(ctx, "incus", "query", "local:"+path))
	if err != nil {
		return err
	}
	return json.Unmarshal(out, into)
}

func storagePools(ctx context.Context) (map[string]*storagePoolInfo, error) {
	var listed []storagePoolInfo
	if err := incusQuery(ctx, "/1.0/storage-pools?recursion=1", &listed); err != nil {
		return nil, fmt.Errorf("list Incus storage pools: %w", err)
	}
	pools := make(map[string]*storagePoolInfo, len(listed))
	for i := range listed {
		pools[listed[i].Name] = &listed[i]
	}
	return pools, nil
}

// findStoragePool returns nil when Incus has no pool with this name.
func findStoragePool(ctx context.Context, name string) (*storagePoolInfo, error) {
	pools, err := storagePools(ctx)
	return pools[name], err
}

// chooseStoragePool records the pool made by storage create on a new guest. A
// host without that pool keeps using the one in its default profile.
func (m *machine) chooseStoragePool(ctx context.Context) error {
	pool, err := findStoragePool(ctx, storagePool)
	if err != nil {
		return err
	}
	m.lab.StoragePool = ""
	if pool != nil {
		m.lab.StoragePool = storagePool
	}
	return nil
}

func (p *storagePoolInfo) measure(ctx context.Context) error {
	var resources struct {
		Space struct{ Used, Total uint64 }
	}
	if err := incusQuery(ctx, "/1.0/storage-pools/"+p.Name+"/resources", &resources); err != nil {
		return fmt.Errorf("measure Incus storage pool %s: %w", p.Name, err)
	}
	p.UsedBytes, p.TotalBytes = resources.Space.Used, resources.Space.Total
	return nil
}

func requireIncus() error {
	if backend, err := selectBackend("container"); err != nil || backend != "incus" {
		return errors.New("storage pools and base images apply to Linux hosts with Incus; use --host NAME for a remote one")
	}
	return nil
}

func isRemoteHost(name string) bool {
	return name != "" && name != "local"
}

func storageCommand(ctx context.Context, args []string) error {
	const help = "use storage create --size GiB [--host HOST], storage show [--host HOST] or storage remove --yes [--host HOST]"
	if len(args) == 0 || (args[0] != "create" && args[0] != "show" && args[0] != "remove") {
		return errors.New(help)
	}
	flags := flag.NewFlagSet("storage "+args[0], flag.ContinueOnError)
	host := flags.String("host", "", "registered VM host")
	size := 0
	confirmed := false
	if args[0] == "remove" {
		flags.BoolVar(&confirmed, "yes", false, "confirm that the storage pool is deleted permanently")
	}
	if args[0] == "create" {
		flags.IntVar(&size, "size", 0, "most space the machines may use together, in GiB")
	}
	if err := parse(flags, args[1:]); err != nil {
		return err
	}
	if args[0] == "create" && size < 1 {
		return errors.New("provide a positive --size in GiB")
	}
	if args[0] == "remove" && !confirmed {
		return fmt.Errorf("storage remove permanently deletes the %s storage pool. Pass --yes to confirm", storagePool)
	}
	if isRemoteHost(*host) {
		return runHostCommand(ctx, *host, flags, "storage", args[0])
	}
	if err := requireIncus(); err != nil {
		return err
	}
	switch args[0] {
	case "create":
		return createStoragePool(ctx, size)
	case "remove":
		return removeStoragePool(ctx)
	}
	return showStoragePool(ctx)
}

func createStoragePool(ctx context.Context, size int) error {
	pool, err := findStoragePool(ctx, storagePool)
	if err != nil {
		return err
	}
	if pool != nil {
		fmt.Fprintf(os.Stderr, "Storage pool %s already exists and was left unchanged.\n", storagePool)
		return showStoragePool(ctx)
	}
	// Incus makes the sparse backing file itself, so unused space costs nothing.
	create := exec.CommandContext(ctx, "incus", "storage", "create", "local:"+storagePool, "btrfs", "size="+strconv.Itoa(size)+"GiB")
	if _, err := capture(create); err != nil {
		return fmt.Errorf("create storage pool %s: %w", storagePool, err)
	}
	return showStoragePool(ctx)
}

func showStoragePool(ctx context.Context) error {
	pool, err := findStoragePool(ctx, storagePool)
	if err != nil {
		return err
	}
	if pool == nil {
		return fmt.Errorf("there is no %s storage pool; create one with vm-studio storage create --size GiB", storagePool)
	}
	if err := pool.measure(ctx); err != nil {
		return err
	}
	return printJSON(pool)
}

var (
	incusProjectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
	imageFingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// imageCopy is a pool's cached copy of an image, which belongs to one project.
type imageCopy struct{ project, fingerprint string }

// classifyPoolUsers sorts the API paths in a pool's used_by list into cached
// image copies and everything else, described for the person reading the error.
func classifyPoolUsers(usedBy []string) (copies []imageCopy, machines, others []string) {
	for _, entry := range usedBy {
		u, err := url.Parse(entry)
		if err != nil {
			others = append(others, entry)
			continue
		}
		project := u.Query().Get("project")
		if project == "" {
			project = "default"
		}
		kind, name, ok := strings.Cut(strings.TrimPrefix(u.Path, "/1.0/"), "/")
		switch {
		case !strings.HasPrefix(u.Path, "/1.0/") || !ok || name == "" || strings.Contains(name, "/") || !incusProjectName.MatchString(project):
			others = append(others, entry)
		case kind == "images" && imageFingerprint.MatchString(name):
			copies = append(copies, imageCopy{project, name})
		case kind == "instances" && instanceName.MatchString(name):
			machines = append(machines, name+" (project "+project+")")
		default:
			others = append(others, entry)
		}
	}
	return copies, machines, others
}

// removeStoragePool deletes the vm-studio pool once only cached image copies
// remain in it. The images themselves stay in the image store.
func removeStoragePool(ctx context.Context) error {
	home, err := stateHome()
	if err != nil {
		return err
	}
	release, err := lockState(home)
	if err != nil {
		return err
	}
	defer release()
	pool, err := findStoragePool(ctx, storagePool)
	if err != nil {
		return err
	}
	if pool == nil {
		return fmt.Errorf("there is no %s storage pool; nothing to remove", storagePool)
	}
	var detail struct {
		UsedBy []string `json:"used_by"`
	}
	if err := incusQuery(ctx, "/1.0/storage-pools/"+storagePool, &detail); err != nil {
		return fmt.Errorf("read Incus storage pool %s: %w", storagePool, err)
	}
	copies, machines, others := classifyPoolUsers(detail.UsedBy)
	if len(machines)+len(others) > 0 {
		var message []string
		if len(machines) > 0 {
			message = append(message, "machines "+strings.Join(machines, ", ")+" (remove each with vm-studio down NAME --yes)")
		}
		if len(others) > 0 {
			message = append(message, "other users "+strings.Join(others, ", "))
		}
		return fmt.Errorf("storage pool %s is still in use by %s; nothing was removed", storagePool, strings.Join(message, " and "))
	}
	for _, c := range copies {
		if _, err := capture(incus(ctx, c.project, "storage", "volume", "delete", "local:"+storagePool, "image/"+c.fingerprint)); err != nil {
			return fmt.Errorf("delete the cached image copy %s from storage pool %s: %w", c.fingerprint, storagePool, err)
		}
	}
	if _, err := capture(exec.CommandContext(ctx, "incus", "storage", "delete", "local:"+storagePool)); err != nil {
		return fmt.Errorf("delete storage pool %s: %w", storagePool, err)
	}
	fmt.Fprintf(os.Stderr, "Storage pool %s was removed.\n", storagePool)
	return nil
}
