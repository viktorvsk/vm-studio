# VM Studio

Single-binary CLI and embedded Web UI for managing **Ubuntu VMs & containers** and **macOS Apple Silicon VMs** across local and remote SSH hosts, with built-in **NAT-free SSH & HTTPS access via Rathole over SSH + Docker**.

- **Multi-backend hypervisor control**: [Lima](https://lima-vm.io/) on macOS, [Incus](https://linuxcontainers.org/incus/) on Linux (VMs and nested containers, with automatic base-image caching and Btrfs copy-on-write pools), and [Tart](https://tart.run/) for macOS build VMs on Apple Silicon.
- **Zero-agent remote hosts**: Manage remote macOS and Linux hypervisor machines over SSH — `vm-studio` embeds prebuilt Linux/macOS workers and streams them on demand.
- **NAT traversal with any public Linux box**: Expose private lab VMs behind home routers or CGNAT using Noise-encrypted [Rathole](https://github.com/rathole-org/rathole) tunnels deployed directly as Docker containers over SSH — **SSH-only with no domain required**, or with an optional domain + Traefik TLS passthrough.
- **Managed DNS & ACME certificates**: Optional DNS-01 automation for Cloudflare, DigitalOcean, and AWS Route 53 with automatic wildcard certificate renewal inside guests.
- **Self-contained state & Web UI**: All hosts, SSH keys, relays, and DNS profiles live in one mode-`0600` SQLite database (`~/.vm-studio/vm-studio.db`) with a real-time WebSocket console (`vm-studio serve`).

---

## Installation

### Download from GitHub Releases

Download the archive for your platform from [GitHub Releases](https://github.com/viktorvsk/vm-studio/releases/latest) (`darwin-arm64`, `darwin-amd64`, `linux-amd64`, `linux-arm64`):

```sh
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -fsSL "https://github.com/viktorvsk/vm-studio/releases/latest/download/vm-studio-${OS}-${ARCH}.tar.gz" \
  | tar -xz --strip-components=1 -C /usr/local/bin "vm-studio-${OS}-${ARCH}/vm-studio"
vm-studio version
```

> Release archives include embedded remote workers for `darwin-arm64`, `linux-amd64`, and `linux-arm64`, plus `checksums.txt` for SHA-256 verification.

### Build from Source

Requires Go 1.26+. To build with embedded remote workers (recommended for managing remote hosts over SSH):

```sh
git clone https://github.com/viktorvsk/vm-studio.git
cd vm-studio
./build.sh ./vm-studio
```

Or install a local-only binary via `go install`:

```sh
go install github.com/viktorvsk/vm-studio@latest
```

---

## Quickstart

### 1. macOS (Lima)

Install [Lima](https://lima-vm.io/) (`brew install lima`), check prerequisites, and spin up an Ubuntu 24.04 VM:

```sh
vm-studio check
vm-studio up --name dev-box --cpu 4 --memory 8 --disk 50
vm-studio ssh dev-box
```

`vm-studio up` automatically generates and stores an Ed25519 SSH key pair for the VM (or pass `--ssh-pub-key ~/.ssh/id_ed25519.pub` / `--ssh-key NAME`).

### 2. Linux (Incus)

Install and initialize [Incus](https://linuxcontainers.org/incus/), optionally create a copy-on-write Btrfs storage pool, and create an Ubuntu VM or container:

```sh
vm-studio check
vm-studio storage create --size 200
vm-studio up --name build-vm --mode vm --cpu 4 --memory 8 --disk 40
vm-studio up --name fast-ct --mode container --cpu 2 --memory 4 --disk 20
vm-studio list
```

### 3. macOS Apple Silicon Build VMs (Tart)

On Apple Silicon Macs with [Tart](https://tart.run/) installed (`brew install cirruslabs/cli/tart`):

```sh
vm-studio check --backend tart
vm-studio up --name mac-ci --backend tart --cpu 4 --memory 16 --disk 120
```

### 4. NAT Traversal via SSH + Docker Rathole

Access any VM behind NAT or a firewall through any public Linux server running Docker — no control plane, no SaaS dependency, and **no domain name required** for SSH-only relays.

#### Step A: Register your public Linux relay server

```sh
vm-studio relay-host set ubuntu@203.0.113.10 --identity ~/.ssh/id_ed25519
# Add --sudo if Docker requires passwordless sudo, or --port 2222 for a custom SSH port.
vm-studio relay-host check
```

#### Step B: Attach an SSH-only Rathole relay (no domain required)

```sh
vm-studio attach-relay local/dev-box
# Or via the unified networking command:
vm-studio network local/dev-box --rathole
```

What happens automatically:
1. Scans free TCP ports on the relay host via `ss -H -ltn` (control port in `2333-2499`, public SSH port in `2222-2329`).
2. Generates a fresh X25519 Noise keypair and service token, writes `~/.config/vm-studio/relays/<name>/server.toml` (`0600`) over SSH, and launches the digest-pinned `rapiz1/rathole` container `vm-studio-relay-<name>` via Docker.
3. Downloads the checksum-verified Rathole binary for the guest architecture, configures and starts `vm-studio-rathole.service` inside the VM, and verifies the VM's pinned Ed25519 SSH host key through the public relay port.

Connect from anywhere through the relay:

```sh
vm-studio ssh dev-box --via-rathole
```

#### Optional: Expose HTTP/HTTPS with a Domain + Traefik

If your relay host runs Traefik (listening on `web` and `websecure` entrypoints), pass `--domain`:

```sh
vm-studio attach-relay local/dev-box --domain dev.example.org
# Optional: specify --traefik-network proxy (auto-detected from running Traefik if omitted)
# Optional: publish DNS records automatically with --dns-profile prod
```

`vm-studio` configures Traefik HTTP routing plus apex (`HostSNI`) and wildcard (`HostSNIRegexp`) TLS passthrough directly to guest ports `80` and `443`, without ever exposing relay secrets in container labels.

#### Clean up a relay

```sh
vm-studio delete-relay dev-box --yes
```

### 5. Remote Hypervisor Hosts

Register any remote Linux (Incus) or macOS (Lima/Tart) machine reachable over SSH:

```sh
cat <<'EOF' > host.json
{
  "name": "studio-box",
  "target": "operator@192.168.1.50",
  "port": 22,
  "identity": "~/.ssh/id_ed25519",
  "state_homes": ["/home/operator/.vm-studio"]
}
EOF
vm-studio host save --from-file host.json
vm-studio check --host studio-box
vm-studio up --host studio-box --name lab1 --cpu 4 --memory 8 --disk 40
vm-studio attach-relay studio-box/lab1
```

### 6. Embedded Web UI

Launch the local management console:

```sh
vm-studio serve
# Opens on http://127.0.0.1:7742 by default (override with --port or --listen)
```

For remote/shared access behind HTTPS, configure Google OIDC sign-in (`VM_STUDIO_GOOGLE_CLIENT_ID`, `VM_STUDIO_GOOGLE_CLIENT_SECRET`, `VM_STUDIO_PUBLIC_URL`, `VM_STUDIO_ALLOWED_EMAILS`) and run with `--locked-without-sign-in` (used by the included `Dockerfile`).

### 7. Generic LLM Agent Skill

A ready-to-use, tool-agnostic agent skill lives at [`skills/vm-studio/SKILL.md`](skills/vm-studio/SKILL.md). Link or copy `skills/vm-studio` into your workspace's `.agents/skills/` (or `.claude/skills/`) directory so coding agents can provision VMs, attach SSH-only or domain-backed Rathole relays, and store private machine access outside Git without hardcoding hostnames or credentials in prompts or skills.

---

## CLI Reference

Use `HOST/NAME` (for example `local/dev-box` or `studio-box/lab1`) to target a specific host. Run `vm-studio <command> --help` for full flag details.

| Command | Description |
| --- | --- |
| `check [--backend tart] [--mode vm\|container] [--host HOST]` | Verify local or remote hypervisor prerequisites and storage |
| `up [--host HOST] --name NAME [options]` | Create, reconcile, and provision a VM or container |
| `list [--json]` | List VMs across local and registered SSH hosts |
| `describe [HOST/]NAME [--json]` | Show detailed VM state, IPs, SSH keys, and relay info |
| `start [HOST/]NAME [--vm-key-file FILE]` | Start a stopped VM and wait until the guest answers |
| `stop [HOST/]NAME` | Gracefully stop a running VM (bounded timeout with clean fallback) |
| `exec HOST/NAME -- COMMAND [ARG...]` | Execute a command inside a guest |
| `ssh [HOST/]NAME [-i FILE] [--via-rathole] [-- CMD]` | Open an SSH session directly or through Rathole |
| `unlock [HOST/]NAME --luks-key-file FILE` | Unlock an encrypted guest LUKS data volume |
| `down [HOST/]NAME --yes` | Permanently delete a VM and clean up its managed relays & DNS |
| `host list \| save --from-file FILE [--edit]` | Manage registered remote hypervisor hosts |
| `relay-host show \| set TARGET [options] \| check \| clear` | Configure and verify the public SSH + Docker Rathole server |
| `attach-relay HOST/VM [--domain DOMAIN] [options]` | Deploy a Rathole container and wire the guest client end-to-end |
| `deploy-relay --name NAME [--domain DOMAIN] [options]` | Deploy a standalone Rathole server container over SSH + Docker |
| `delete-relay NAME --yes` | Remove a managed Rathole container, server config, and guest unit |
| `relay-config --name NAME [--domain DOMAIN] [options]` | Render standalone `compose.json` and `server.toml` files |
| `network HOST/VM [--rathole] [--domain DOMAIN] [options]` | Reconcile relay, DNS records, and guest ACME certificates |
| `dns-profile list \| save --name NAME ...` | Manage Cloudflare, DigitalOcean, and Route 53 DNS profiles |
| `domain list \| assign HOST/VM DOMAIN --dns-profile NAME` | View and publish managed apex + wildcard DNS records |
| `ssh-key list \| save --name NAME --public-key FILE` | Manage reusable named SSH public keys |
| `cloud-init show \| save --file FILE \| reset` | View or override the default guest `cloud-init` config |
| `storage create --size GiB \| show \| remove --yes` | Manage the `vm-studio` Btrfs copy-on-write Incus pool |
| `base list \| remove ALIAS\|--all` | Inspect or prune cached Incus base images |
| `serve [--listen ADDR \| --port PORT]` | Run the embedded Web UI and real-time status server |
| `export --output FILE` / `import --file FILE` | Export or import portable encrypted-ready state bundles |
| `import-config` | Import legacy config files into the SQLite database |
| `version` | Print the `vm-studio` version |

---

## Configuration & Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `VM_STUDIO_HOME` | `~/.vm-studio` | Local VM state directory and relay client secrets |
| `VM_STUDIO_DB` | `$VM_STUDIO_HOME/vm-studio.db` | Mode-`0600` SQLite store for hosts, keys, relays, and DNS |
| `VM_STUDIO_RUNTIME_DIR` | OS temp dir | Ephemeral mode-`0700` directory for materialized SSH keys |
| `VM_STUDIO_INCUS_PROJECT` | `default` | Override Incus project on Linux hosts |
| `VM_STUDIO_ALLOW_ANY_TARGET` | unset | Allow custom SSH host targets when explicitly opted in |

Remote relay server files are stored on the relay host at `~/.config/vm-studio/relays/<name>/server.toml` (mode `0600`), mounted read-only into container `vm-studio-relay-<name>` labeled with `io.vm-studio.relay-id` for strict ownership checks.

---

## License

[MIT](LICENSE)
