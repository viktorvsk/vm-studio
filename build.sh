#!/bin/sh
set -eu
output=${1:-"$PWD/vm-studio"}
case $output in /*) ;; *) output=$PWD/$output ;; esac
version=${VERSION:-dev}
ldflags="-s -w -X main.version=${version}"
cd "$(dirname "$0")"
mkdir -p dist/workers
for platform in darwin-arm64 linux-amd64 linux-arm64; do
  CGO_ENABLED=0 GOOS=${platform%-*} GOARCH=${platform#*-} \
    go build -trimpath -ldflags="$ldflags" -o "dist/workers/$platform" .
done
CGO_ENABLED=0 go build -trimpath -ldflags="$ldflags" -tags vm_studio_embedded_workers -o "$output" .
