#!/usr/bin/env bash
# bootstrap.sh LAB_USER  prepares a guest and its lab user.
# bootstrap.sh --base    prepares the machine-wide parts only, then seals the
#                        guest so that it can be published as a shared base image.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
umask 022
lab_user=${1:?provide a lab user or --base}
if [[ -r /etc/os-release ]]; then
  # shellcheck source=/dev/null
  . /etc/os-release
fi
if [[ ${ID:-} != ubuntu || -z ${VERSION_CODENAME:-} ]]; then
  echo "The guest image must run Ubuntu." >&2
  exit 1
fi

installed() {
  # shellcheck disable=SC2016
  [[ $(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null) == installed ]]
}

# A guest made from the base image already has everything below. Leave apt and
# the network alone there, so that machines keep sharing the base image's data.
missing=()
for package in ca-certificates curl sudo openssh-server cryptsetup git rsync; do
  if ! installed "$package"; then
    missing+=("$package")
  fi
done
if (( ${#missing[@]} > 0 )); then
  apt-get -q update
  apt-get -qy install "${missing[@]}"
fi
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl --fail --silent --show-error --location https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  {
    printf '%s\n' 'Types: deb' 'URIs: https://download.docker.com/linux/ubuntu' 'Components: stable'
    printf 'Suites: %s\nArchitectures: %s\nSigned-By: /etc/apt/keyrings/docker.asc\n' "$VERSION_CODENAME" "$(dpkg --print-architecture)"
  } > /etc/apt/sources.list.d/docker.sources
  apt-get -q update
  apt-get -qy install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi

install -d -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/00-vm-studio.conf <<'CONFIG'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/authorized_keys/%u
CONFIG
install -d -m 0755 /run/sshd
# The base image carries no host keys, so each machine gets its own.
if ! compgen -G '/etc/ssh/ssh_host_*_key' >/dev/null; then
  ssh-keygen -A
fi
sshd -t

if [[ $lab_user != --base ]]; then
  if ! id "$lab_user" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$lab_user"
  fi
  printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$lab_user" > /etc/sudoers.d/80-vm-studio-lab
  chmod 0440 /etc/sudoers.d/80-vm-studio-lab
  visudo -cf /etc/sudoers.d/80-vm-studio-lab
  usermod -aG docker "$lab_user"
  install -d -m 0755 -o "$lab_user" -g "$(id -gn "$lab_user")" /opt/vm-studio
fi

systemctl enable --now ssh.service docker.service
systemctl reload ssh.service
docker info --format '{{.ServerVersion}}'
docker compose version

if [[ $lab_user == --base ]]; then
  # Remove everything that identifies this one guest. Machines made from the
  # image then get their own SSH host keys, machine ID and Docker engine ID.
  systemctl stop docker.socket docker.service
  rm -f /var/lib/docker/engine-id
  apt-get clean
  rm -f /etc/ssh/ssh_host_*
  cloud-init clean --logs --machine-id
  # cloud-init marks the machine ID for a first boot, which also resets unit
  # presets. An empty file gives each machine a new ID and nothing else.
  : > /etc/machine-id
  rm -f /var/lib/dbus/machine-id
  sync
fi
