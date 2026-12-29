#!/usr/bin/env bash
set -euo pipefail
umask 077

size=$1
owner=$2
image=/var/lib/vm-studio/lab-data.img
mapper=/dev/mapper/vm-studio-data
target=/mnt/encrypted-lab

# Reuse the bytes for format and open without leaving a key file in the guest.
key=$(base64 -w 0)
[[ -n $key ]]
key_input() { printf '%s' "$key" | base64 --decode; }

mkdir -p "$(dirname "$image")" "$target"
if [[ ! -e $image ]]; then
  tmp=$(mktemp "$(dirname "$image")/.image.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  truncate -s "${size}G" "$tmp"
  key_input | cryptsetup luksFormat --batch-mode --type luks2 --key-file - "$tmp"
  mv -T "$tmp" "$image"
fi
if [[ ! -b $mapper ]]; then
  key_input | cryptsetup open --key-file - "$image" vm-studio-data
fi
unset key
if blkid -p "$mapper" >/dev/null; then
  :
else
  status=$?
  # blkid returns 2 for a block device with no recognized signature.
  if [[ $status != 2 ]]; then
    exit "$status"
  fi
  mkfs.ext4 "$mapper"
fi
if ! mountpoint -q "$target"; then
  mount "$mapper" "$target"
fi
chown "$owner:$(id -gn "$owner")" "$target"
