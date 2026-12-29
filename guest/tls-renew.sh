#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "${1:-/opt/vm-studio/tls}"
exec 9> certificate.lock
flock 9
read -r domain < domain

action=(run)
if [[ -s lego/certificates/$domain.crt && -s lego/certificates/$domain.key ]]; then
    action=(renew --days 30)
fi

# Supply DNS API credentials in the ACME client's environment only.
python3 - "${2:-}" "${action[@]}" <<'PY'
import json
import os
import sys
from pathlib import Path

settings = json.loads(Path("dns.json").read_bytes())
domain = Path("domain").read_text().strip()
args = ["/usr/bin/lego", "--accept-tos", "--path", "lego", "--email",
        settings["email"], "--domains", domain]
if settings.get("http_port"):
    args.extend(("--http", "--http.port", f"127.0.0.1:{settings['http_port']}"))
else:
    args.extend(("--dns", settings["provider"]))
if sys.argv[1] == "wildcard":
    args.extend(("--domains", "*." + domain))
os.execve(args[0], args + sys.argv[2:], dict(os.environ, **(settings.get("env") or {})))
PY

mkdir -p certs
certificate=lego/certificates/$domain.crt
key=lego/certificates/$domain.key
if ! cmp -s "$certificate" certs/fullchain.pem || ! cmp -s "$key" certs/privkey.pem; then
    install -m 0600 "$certificate" certs/fullchain.pem
    install -m 0600 "$key" certs/privkey.pem
fi
