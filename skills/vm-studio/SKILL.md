---
name: vm-studio
description: Provision disposable Linux or macOS VMs on local or remote SSH hypervisors (Lima, Incus, Tart) and expose NAT-bound VMs over Noise-encrypted Rathole tunnels via SSH + Docker using the vm-studio CLI. Use whenever an agent needs a clean VM, remote Docker runner, or NAT-free public SSH/HTTPS relay without hardcoding machine credentials.
---

# VM Studio

Use `vm-studio` (`https://github.com/viktorvsk/vm-studio`) to create, inspect, connect, and tear down disposable VMs across macOS (Lima / Tart) and Linux (Incus) hypervisors, and to expose NAT-bound VMs over Noise-encrypted Rathole tunnels deployed directly via SSH + Docker on any public Linux relay server.

## 1. Never hardcode hostnames, IPs, or credentials

- **Never hardcode machine names, SSH addresses, keys, or relay IPs** inside skills, prompts, or versioned repositories.
- **Discover saved machines from private local storage first:**
  1. Check registered VM hypervisors with `vm-studio host list` (stored in mode-`0600` SQLite at `~/.vm-studio/vm-studio.db`, or `$VM_STUDIO_DB`).
  2. Check the saved public relay server with `vm-studio relay-host show`.
  3. If the workspace keeps a private machine-access registry outside Git (for example `~/.config/<workspace>/machines.json` with mode `0600`), read only presence/non-secret metadata and pass key paths by reference — never print private keys or tokens.
- **If no compute host or relay server is configured yet, ask the user once** for:
  - **Hypervisor host** (alias, `user@host`, SSH port, SSH private key path, and optional remote state home), and
  - **Public relay server** (when the VM sits behind NAT: `user@public-host`, SSH port, SSH private key path, and whether Docker requires `sudo`).
- Save the answers immediately into `vm-studio`'s private local DB so future sessions reuse them automatically without asking again:

```sh
# Register a remote hypervisor host (reads key file into private SQLite DB)
vm-studio host save --from-file - <<'EOF'
{
  "name": "<host-alias>",
  "target": "<user>@<host>",
  "port": 22,
  "identity": "~/.ssh/<key>",
  "state_homes": ["/Users/<user>/.vm-studio"]
}
EOF
vm-studio check --host <host-alias>

# Register a public Linux relay server (SSH + Docker)
vm-studio relay-host set <user>@<public-host> --identity ~/.ssh/<key>
# Add --sudo if Docker needs passwordless sudo, or --port <n> for custom SSH port
vm-studio relay-host check
```

## 2. Ensure `vm-studio` is installed

Verify `command -v vm-studio` first. If absent, install the latest release archive (which bundles embedded remote workers for `darwin-arm64`, `linux-amd64`, and `linux-arm64`):

```sh
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
mkdir -p "$HOME/.local/bin"
curl -fsSL "https://github.com/viktorvsk/vm-studio/releases/latest/download/vm-studio-${OS}-${ARCH}.tar.gz" \
  | tar -xz --strip-components=1 -C "$HOME/.local/bin" "vm-studio-${OS}-${ARCH}/vm-studio"
vm-studio version
```

Verify release checksums against `checksums.txt` when security policy requires it.

## 3. Create a disposable Linux VM

Check hypervisor readiness and create an isolated Ubuntu VM sized to the workload (Lima on macOS hosts, Incus on Linux hosts):

```sh
vm-studio check --host <host-alias>
vm-studio up --host <host-alias> --name <vm-name> --cpu <cpus> --memory <gib> --disk <gib>
```

- Pass `--ssh-pub-key <file>` or `--ssh-key <saved-name>` if an external system needs to log in with a specific key; otherwise `vm-studio` generates and stores a dedicated Ed25519 key pair for the VM.
- Omit `--host <host-alias>` to create the VM on the local machine (`local/<vm-name>`).
- Pass `--backend tart --image <oci-image>` on Apple Silicon macOS hosts when a macOS guest is needed.

## 4. Expose a NAT-bound VM over Rathole (SSH-only, zero DNS required)

To give any external system or operator public SSH reachability to a VM behind home/office NAT without router port forwarding or DNS records:

```sh
vm-studio attach-relay <host-alias>/<vm-name>
# Equivalent declarative form:
vm-studio network <host-alias>/<vm-name> --rathole
```

What this does automatically:
- Allocates unused TCP ports on the saved relay server (`2333–2499` control, `2222–2329` relayed SSH).
- Writes mode-`0600` `~/.config/vm-studio/relays/<name>/server.toml` and starts digest-pinned `rapiz1/rathole` container `vm-studio-relay-<name>` directly over SSH + Docker (`traefik.enable=false`).
- Installs and starts `vm-studio-rathole.service` inside the guest and verifies the guest's pinned SSH host-key fingerprint through `<relay-public-address>:<ssh-port>`.

Inspect the assigned public SSH endpoint, port, user, and pinned fingerprint in machine-readable JSON:

```sh
vm-studio describe <host-alias>/<vm-name> --json
```

Test connectivity through the relay:

```sh
vm-studio ssh <host-alias>/<vm-name> --via-rathole -- uname -a
```

### Optional: Public HTTP/HTTPS domain through the relay

Only pass `--domain <domain>` (and optionally `--dns-profile <profile>` / `--traefik-network <net>`) when web services inside the VM must be publicly reachable over HTTPS via a Traefik-enabled relay server:

```sh
vm-studio attach-relay <host-alias>/<vm-name> --domain <domain>
```

## 5. Run commands, inspect, and clean up

```sh
# List all VMs across local and remote hosts
vm-studio list --json

# Run a command inside the guest
vm-studio exec <host-alias>/<vm-name> -- docker info

# Stop / restart a VM
vm-studio stop <host-alias>/<vm-name>
vm-studio start <host-alias>/<vm-name>

# Tear down the relay and/or permanently delete the disposable VM when finished
vm-studio delete-relay <vm-name> --yes
vm-studio down <host-alias>/<vm-name> --yes
```

Always confirm no other active task or user owns a VM before running `down` or `delete-relay`.
