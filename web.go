package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html web/app.css web/app.js web/signin.css web/offline.html web/sw.js web/manifest.webmanifest web/favicon.ico web/favicon.svg web/icon.svg web/icon-192.png web/icon-512.png web/icon-maskable-512.png web/apple-touch-icon.png
var webAssets embed.FS

type consoleRequest struct {
	Action    string          `json:"action"`
	Name      string          `json:"name"`
	Host      string          `json:"host"`
	VMID      string          `json:"vm_id"`
	Confirm   string          `json:"confirm"`
	Mode      string          `json:"mode"`
	Backend   string          `json:"backend"`
	Image     string          `json:"image"`
	PublicKey string          `json:"public_key"`
	SSHKey    string          `json:"ssh_key"`
	VMKey     string          `json:"vm_key"`
	CPU       int             `json:"cpu"`
	Memory    int             `json:"memory"`
	Disk      int             `json:"disk"`
	Relay     *consoleRelay   `json:"relay"`
	Domain    *consoleDomain  `json:"domain"`
	Network   *consoleNetwork `json:"network"`
	Command   []string        `json:"command"`
	LUKSFile  string          `json:"luks_file"`
	LUKSSize  int             `json:"luks_size"`
	Bootstrap string          `json:"bootstrap"`
}

type consoleActivity struct {
	ID      uint64   `json:"id"`
	Status  string   `json:"status"`
	Command []string `json:"command,omitempty"`
	Output  string   `json:"output,omitempty"`
}

type vmConsole struct {
	ctx      context.Context
	binary   string
	mu       sync.Mutex
	activity consoleActivity
	changed  chan struct{}
	revision liveRevision
	cli      []cliWork
	auth     *consoleAuth // nil in local mode
}

func serve(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:7742", "listen address; local mode accepts loopback only")
	port := flags.Int("port", 7742, "loopback port (0 selects an available port)")
	locked := flags.Bool("locked-without-sign-in", false, "on a non-loopback address without sign-in settings, serve a locked page instead of refusing to start")
	if err := parse(flags, args); err != nil {
		return err
	}
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	address, err := listenAddress(*listen, *port, set["port"], set["listen"])
	if err != nil {
		return err
	}
	config, err := loadAuthConfig(os.Getenv)
	if err != nil {
		return err
	}
	if config == nil && !listenIsLoopback(address) {
		if *locked {
			return serveLocked(ctx, address)
		}
		return errors.New("local mode only listens on loopback; set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and VM_STUDIO_PUBLIC_URL to serve other addresses with Google sign-in")
	}
	console := &vmConsole{ctx: ctx, activity: consoleActivity{Status: "idle"}}
	if config != nil {
		db, err := store()
		if err != nil {
			return err
		}
		if console.auth, err = newConsoleAuth(ctx, config, db); err != nil {
			return err
		}
		console.auth.sweepSessions(ctx)
	}
	if console.binary, err = os.Executable(); err != nil {
		return err
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	handler, err := console.handler(listener.Addr().String())
	if err != nil {
		_ = listener.Close()
		return err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second}
	stop := context.AfterFunc(ctx, func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	})
	defer stop()
	console.watchState(ctx)
	if console.auth != nil {
		fmt.Printf("VM Studio · %s (Google sign-in, listening on %s)\n", console.auth.origin, listener.Addr())
	} else {
		fmt.Printf("VM Studio · http://%s\n", listener.Addr())
		fmt.Println("Local development: no sign-in. Anyone who can reach this port controls your VMs.")
	}
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (c *vmConsole) handler(address string) (http.Handler, error) {
	assets, err := fs.Sub(webAssets, "web")
	if err != nil {
		return nil, err
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	files := http.FileServer(http.FS(assets))
	mux.Handle("GET /{$}", files)
	mux.Handle("GET /app.css", files)
	mux.Handle("GET /app.js", files)
	for _, path := range pwaAssets {
		mux.Handle("GET "+path, files)
	}
	mux.HandleFunc("GET /api/live", c.live)
	mux.HandleFunc("GET /api/session", c.sessionInfo)
	mux.HandleFunc("GET /api/admins", c.admins)
	mux.HandleFunc("POST /api/admins", c.admins)
	mux.HandleFunc("POST /api/admins/remove", c.removeAdmin)
	mux.HandleFunc("POST /api/import", c.importData)
	mux.HandleFunc("GET /api/vms", c.list)
	mux.HandleFunc("GET /api/activity", func(w http.ResponseWriter, _ *http.Request) {
		c.mu.Lock()
		activity := c.activity
		c.mu.Unlock()
		webJSON(w, http.StatusOK, activity)
	})
	mux.HandleFunc("POST /api/action", c.action)
	mux.HandleFunc("GET /api/hosts", c.listHosts)
	mux.HandleFunc("GET /api/hosts/{name}/guest-options", webGuestOptions)
	mux.HandleFunc("POST /api/hosts", c.saveHost)
	mux.HandleFunc("POST /api/hosts/{name}/check", c.checkHost)
	mux.HandleFunc("GET /api/relays", listRelays)
	mux.HandleFunc("GET /api/relay-host", webRelayDestination)
	mux.HandleFunc("POST /api/relay-host", webSaveRelayDestination)
	mux.HandleFunc("POST /api/relay-host/check", webCheckRelayHost)
	mux.HandleFunc("GET /api/dns-profiles", webDNSProfiles)
	mux.HandleFunc("POST /api/dns-profiles", webSaveDNSProfile)
	mux.HandleFunc("POST /api/dns-zones", webDiscoverDNSZones)
	mux.HandleFunc("GET /api/domains", webAssignedDomains)
	mux.HandleFunc("GET /api/domain-records", webDomainRecords)
	mux.HandleFunc("POST /api/ssh", c.openSSH)
	mux.HandleFunc("POST /api/ssh-handoff", webSSHHandoff)
	mux.HandleFunc("GET /api/cloud-init", webCloudInit)
	mux.HandleFunc("GET /api/ssh-keys", webSavedSSHKeys)
	mux.HandleFunc("POST /api/ssh-keys", webSavedSSHKeys)
	mux.HandleFunc("POST /api/cloud-init", webCloudInit)
	if c.auth != nil {
		c.auth.routes(mux, files)
	}
	knownHost := func(host string) bool { return host == address || host == "localhost:"+port }
	origin := func(r *http.Request) string { return "http://" + r.Host }
	connect := func(r *http.Request) string { return "ws://" + r.Host }
	if c.auth != nil {
		public := c.auth.public
		knownHost = func(host string) bool { return strings.EqualFold(host, public.Host) }
		origin = func(*http.Request) string { return c.auth.origin }
		scheme := "ws://"
		if c.auth.secure() {
			scheme = "wss://"
		}
		connect = func(*http.Request) string { return scheme + public.Host }
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Health checks may reach the container by its internal address.
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			healthz(w, r)
			return
		}
		if !knownHost(r.Host) {
			http.Error(w, "Unknown host", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost && (r.Header.Get("Origin") != origin(r) || r.Header.Get("Content-Type") != "application/json") {
			http.Error(w, "Forbidden request", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; connect-src 'self' "+connect(r)+"; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'")
		if c.auth != nil {
			if c.auth.secure() {
				w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			}
			if !publicPath(r.URL.Path) {
				var ok bool
				if r, w, ok = c.auth.require(w, r); !ok {
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	}), nil
}

// pwaAssets make the console installable. They hold no VM data, so a signed-out
// browser may load them; the manifest is fetched without cookies.
var pwaAssets = []string{"/manifest.webmanifest", "/sw.js", "/offline.html", "/signin.css",
	"/favicon.ico", "/favicon.svg", "/icon.svg", "/icon-192.png", "/icon-512.png", "/icon-maskable-512.png", "/apple-touch-icon.png"}

func init() {
	_ = mime.AddExtensionType(".webmanifest", "application/manifest+json")
}

func webJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func webError(w http.ResponseWriter, status int, err error) {
	webJSON(w, status, map[string]string{"error": err.Error()})
}

func (c *vmConsole) list(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	rows, err := inventory(ctx, "")
	if rows == nil && err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	backend, _ := selectBackend("vm")
	nativeCommand := "limactl"
	if backend == "incus" {
		nativeCommand = "incus"
	}
	_, present := exec.LookPath(nativeCommand)
	type consoleMachine struct {
		inventoryRow
		PublicSSH *publicSSHConnection `json:"public_ssh,omitempty"`
	}
	machines := make([]consoleMachine, 0, len(rows))
	for _, row := range rows {
		row.ManagedKey = hasManagedGuestKey(row.SSHKeyID)
		machines = append(machines, consoleMachine{inventoryRow: row, PublicSSH: publicSSHForVM(row)})
	}
	result := map[string]any{"vms": machines, "backend": backend,
		"backend_available": backend != "" && present == nil, "platform": runtime.GOOS + "/" + runtime.GOARCH}
	if err != nil {
		result["inventory_warning"] = err.Error()
	}
	webJSON(w, http.StatusOK, result)
}

func (r consoleRequest) args() ([]string, error) {
	if !instanceName.MatchString(r.Name) {
		return nil, errors.New("VM name must start with a lowercase letter and use up to 30 lowercase letters, numbers, or hyphens")
	}
	switch r.Action {
	case "up":
		if r.Mode != "vm" && r.Mode != "container" {
			return nil, errors.New("choose VM or container")
		}
		if r.CPU < 1 || r.Memory < 1 || r.Disk < 8 || r.Disk > 65536 {
			return nil, errors.New("provide at least one vCPU, 1 GiB RAM, and a disk from 8 to 65,536 GiB")
		}
		if r.Host != "" && !instanceName.MatchString(r.Host) {
			return nil, errors.New("choose a VM host")
		}
		args := []string{"up", "--name=" + r.Name, "--mode=" + r.Mode,
			"--cpu=" + strconv.Itoa(r.CPU), "--memory=" + strconv.Itoa(r.Memory), "--disk=" + strconv.Itoa(r.Disk)}
		if r.Host != "" && r.Host != "local" {
			args = append(args, "--host="+r.Host)
		}
		switch r.Backend {
		case tartBackend:
			if r.Mode != "vm" || r.CPU < 2 || r.Memory < 4 || r.Disk > 65535 {
				return nil, errors.New("Tart needs a VM with at least 2 vCPUs, 4 GiB RAM and an 8 to 65,535 GiB disk")
			}
			if r.PublicKey != "" || r.SSHKey != "" || r.VMKey != "" || r.LUKSFile != "" || r.LUKSSize != 0 ||
				r.Bootstrap != "" || r.Network != nil || r.Relay != nil || r.Domain != nil {
				return nil, errors.New("Tart VM creation uses the image's guest configuration and does not accept Ubuntu provisioning options")
			}
			args = append(args, "--backend=tart", "--timeout=45m")
			if r.Image != "" {
				args = append(args, "--image="+r.Image)
			}
			return args, nil
		case "":
			if r.Image != "" {
				return nil, errors.New("the image field requires Tart")
			}
		default:
			return nil, errors.New("choose a supported VM backend")
		}
		if r.PublicKey != "" {
			args = append(args, "--ssh-pub-key="+r.PublicKey)
		}
		if r.SSHKey != "" {
			if r.PublicKey != "" || !instanceName.MatchString(r.SSHKey) {
				return nil, errors.New("choose a single SSH public key")
			}
			args = append(args, "--ssh-key="+r.SSHKey)
		}
		if r.VMKey != "" {
			args = append(args, "--vm-key-file="+r.VMKey)
		}
		if r.LUKSFile != "" {
			if r.Mode != "vm" || r.LUKSSize < 1 || r.LUKSSize >= r.Disk {
				return nil, errors.New("the encrypted data disk must be smaller than the VM disk")
			}
			args = append(args, "--luks-key-file="+r.LUKSFile, "--luks-size="+strconv.Itoa(r.LUKSSize))
		}
		if r.Bootstrap != "" {
			args = append(args, "--bootstrap-file="+r.Bootstrap)
		}
		return args, nil
	case "start", "stop", "wipe", "exec", "unlock":
		if !instanceName.MatchString(r.Host) || r.VMID == "" || len(r.VMID) > 128 {
			return nil, errors.New("refresh the inventory and select a VM before running this operation")
		}
		selector := r.Host + "/" + r.Name
		command := r.Action
		if r.Action == "wipe" {
			if r.Confirm != selector {
				return nil, fmt.Errorf("type %s to confirm permanent deletion", selector)
			}
			command = "down"
		}
		args := []string{command, selector, "--expect-id=" + r.VMID}
		if command == "down" {
			args = append(args, "--yes")
		}
		if command == "start" && r.VMKey != "" {
			args = append(args, "--vm-key-file="+r.VMKey)
		}
		if command == "unlock" {
			if r.LUKSFile == "" {
				return nil, errors.New("provide the local LUKS key file")
			}
			args = append(args, "--luks-key-file="+r.LUKSFile)
		}
		if command == "exec" {
			if len(r.Command) == 0 || r.Command[0] == "" {
				return nil, errors.New("provide a guest command")
			}
			args = append(append(args, "--"), r.Command...)
		}
		return args, nil
	default:
		return nil, errors.New("unknown VM action")
	}
}

func decodeConsoleJSON(w http.ResponseWriter, r *http.Request, input any) bool {
	return decodeConsoleJSONLimit(w, r, input, 8192)
}

func decodeConsoleJSONLimit(w http.ResponseWriter, r *http.Request, input any, limit int64) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil || decoder.Decode(new(any)) != io.EOF {
		webError(w, http.StatusBadRequest, errors.New("invalid request"))
		return false
	}
	return true
}

func (c *vmConsole) action(w http.ResponseWriter, r *http.Request) {
	var input consoleRequest
	if !decodeConsoleJSON(w, r, &input) {
		return
	}
	commands, err := input.commands()
	if err != nil {
		webError(w, http.StatusBadRequest, err)
		return
	}
	c.mu.Lock()
	if c.activity.Status == "running" {
		current := c.activity
		c.mu.Unlock()
		if input.Action == "network" && len(current.Command) > 0 && slices.Equal(current.Command[1:], commands[0]) {
			webJSON(w, http.StatusAccepted, current)
			return
		}
		webError(w, http.StatusConflict, errors.New("a VM operation is already running"))
		return
	}
	c.activity = consoleActivity{ID: c.activity.ID + 1, Status: "running", Command: append([]string{"vm-studio"}, commands[0]...)}
	c.notifyLocked()
	activity := c.activity
	c.mu.Unlock()
	go c.run(commands)
	webJSON(w, http.StatusAccepted, activity)
}

func (c *vmConsole) Write(data []byte) (int, error) {
	const limit = 32 << 10
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activity.Output += string(data)
	if excess := len(c.activity.Output) - limit; excess > 0 {
		c.activity.Output = c.activity.Output[excess:]
	}
	c.notifyLocked()
	return len(data), nil
}

func (c *vmConsole) run(commands [][]string) {
	ctx, cancel := context.WithTimeout(c.ctx, 35*time.Minute)
	defer cancel()
	status := "succeeded"
	for i, args := range commands {
		if i > 0 {
			_, _ = fmt.Fprintf(c, "\n› %s\n", args[0])
		}
		cmd := exec.CommandContext(ctx, c.binary, args...)
		cmd.Env = append(childEnvironment(), "VM_STUDIO_CONSOLE_CHILD=1")
		cmd.Stdout, cmd.Stderr = c, c
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 5 * time.Second
		if err := cmd.Run(); err != nil {
			_, _ = fmt.Fprintf(c, "\n%s\n", err)
			status = "failed"
			break
		}
	}
	// VM state lives on the hosts; the next revision poll refreshes the views.
	_ = bumpStoreRevisions(context.Background(), "vms", "dns")
	c.mu.Lock()
	c.activity.Status = status
	c.notifyLocked()
	c.mu.Unlock()
}

func (c *vmConsole) openSSH(w http.ResponseWriter, r *http.Request) {
	if runtime.GOOS != "darwin" {
		webError(w, http.StatusNotImplemented, errors.New("copy the SSH command to your terminal"))
		return
	}
	var input struct {
		Host string `json:"host"`
		Name string `json:"name"`
		VMID string `json:"vm_id"`
	}
	if !decodeConsoleJSON(w, r, &input) {
		return
	}
	if !instanceName.MatchString(input.Host) || !instanceName.MatchString(input.Name) || input.VMID == "" {
		webError(w, http.StatusBadRequest, errors.New("select a VM"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	row, err := resolveVM(ctx, input.Host+"/"+input.Name)
	if err != nil {
		webError(w, http.StatusNotFound, err)
		return
	}
	if row.ID != input.VMID {
		webError(w, http.StatusConflict, errors.New("VM identity changed. Refresh the inventory"))
		return
	}
	connection := publicSSHForVM(row)
	if row.Status != "running" || connection == nil {
		webError(w, http.StatusConflict, errors.New("public SSH requires a running VM with a public endpoint"))
		return
	}
	file, err := os.CreateTemp("", "vm-studio-ssh-*.command")
	if err != nil {
		webError(w, http.StatusInternalServerError, err)
		return
	}
	// Launch the public command shown in the console.
	_, writeErr := fmt.Fprintf(file, "#!/bin/sh\n%s\nexec %s\n", shellArgs("unlink", file.Name()), connection.Command)
	if err := errors.Join(writeErr, file.Close(), os.Chmod(file.Name(), 0700)); err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if _, err := capture(exec.CommandContext(ctx, "/usr/bin/open", "-a", "Terminal", file.Name())); err == nil {
			webJSON(w, http.StatusOK, map[string]bool{"opened": true})
			return
		}
	}
	_ = os.Remove(file.Name())
	webError(w, http.StatusInternalServerError, errors.New("could not open Terminal. Copy the SSH command instead"))
}

// childEnvironment is the console's environment without its sign-in secret.
func childEnvironment() []string {
	return slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "GOOGLE_CLIENT_SECRET=")
	})
}
