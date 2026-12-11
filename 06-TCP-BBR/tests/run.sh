#!/usr/bin/bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd -- "$ROOT"
if (( EUID == 0 )); then
    echo 'STOP: publication smoke tests must run as a normal user, not root.' >&2
    exit 2
fi
sha256sum --check SHA256SUMS
/usr/bin/bash -n ./aegis-net-bbr.sh
/usr/bin/bash -n ./tests/run.sh
/usr/bin/python3 -B -I ./tests/test_published_contract.py
printf 'TCP_BBR_OFFLINE_PASS: hash + Bash syntax + source/parser/CLI/docs smoke tests; no live sysctl or rollback.\n'
