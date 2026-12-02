#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")/.."
bash -n ./aegis-firewall-doctor.sh
bash -n ./scripts/test-offline.sh
test -s README.md
test -s README_AR.md
test -s docs/INSTALL.md
test -s docs/OPERATIONS.md
test -s docs/SECURITY.md
test -s examples/aegis-firewall-check.service
grep -Fq "VERSION='0.7.1-review2'" ./aegis-firewall-doctor.sh
grep -Fq 'audit|validate|plan' ./aegis-firewall-doctor.sh
grep -Fq 'Only audit/validate/plan; no mutation' ./aegis-firewall-doctor.sh
! grep -Eq '^(ExecStart|ExecStartPre)=.*(/usr/local/sbin/aegis-firewall-doctor.sh|network-gate)' ./examples/aegis-firewall-check.service
grep -Fq '/usr/local/libexec/aegis/firewall/aegis-firewall-doctor.sh audit' ./examples/aegis-firewall-check.service
! grep -Eq '^\[Install\]|^WantedBy=|^RequiredBy=' ./examples/aegis-firewall-check.service
grep -Fq 'ENGLISH' ./README.md
grep -Fq 'TÜRKÇE' ./README.md
grep -Fq 'دليل عربي مستقل' ./README_AR.md
# Help invokes original CLI code (no firewall mutation); no live system audit.
output=$(/usr/bin/bash -p -- ./aegis-firewall-doctor.sh --help)
[[ "$output" == *'audit|validate|plan'* ]]
[[ "$output" == *'No apply/start/stop/enable/reload/scan/update/repair'* ]]
printf 'DOCTOR_OFFLINE_PASS\n'
