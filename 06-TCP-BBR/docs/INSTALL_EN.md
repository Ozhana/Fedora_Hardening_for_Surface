# Fedora 44 AEGIS TCP-BBR installation and acceptance — EN

**Version:** `0.3.1-rc2` · **Intent:** educational, individual commands. Do **not** use a blind all-in-one installer. All steps are independent, deliberately observable and documented in the [full two-column README](../README.md).

## Gate 0 — Know the limits

This package manages TCP defaults, not network security. Only the first application and reboot have been accepted on one Fedora 44 Surface. The manual rollback was **not field-tested**. Native Fedora 44 (not WSL/container/OSTree), root privileges for mutating actions, trusted Bash/external tools, and kernel modules `tcp_bbr`/`sch_fq` are prerequisites. Do not expect a throughput, latency or battery gain without benchmarking. Work in a normal user terminal; the script itself performs explicit root/host checks for relevant actions.

## Gate 1 — Download (unprivileged)

```bash
git clone https://github.com/Ozhana/Fedora_Hardening_for_Surface.git
cd Fedora_Hardening_for_Surface/06-TCP-BBR
```

Expected: `README.md`, `README_AR.md`, `aegis-net-bbr.sh` and `SHA256SUMS` present. If repository already exists, inspect it and update only through your approved Git workflow; do not overwrite local changes.

## Gate 2 — Verify source bytes and shell syntax (unprivileged)

```bash
sha256sum -c SHA256SUMS
bash -n aegis-net-bbr.sh && echo BASH_SYNTAX_OK
bash tests/run.sh
```

Expected: each manifest file `OK`, then `BASH_SYNTAX_OK`, and `TCP_BBR_OFFLINE_PASS`. Stop if different. Checksums alone are not signatures. This runner tests pure parser logic and published contract only; it is not the historical ZIP regression suite.

## Gate 3 — Inspect existing host configuration (unprivileged)

```bash
uname -r
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sysctl net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_allowed_congestion_control
tc -s qdisc show
```

Expected: valid kernel strings and qdisc observations. Observed before the original first apply: `cubic`, `fq_codel`, available/allowed `reno cubic`. These are NOT required defaults on all Fedora machines.

## Gate 4 — Check for a pre-existing installation

```bash
ls -l /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
```

Expected on a clean host: "No such file or directory". If present, examine `stat`, `sha256sum` and release version before any overwrite. Do not silently replace foreign/older sources. An absent file is not a failure.

## Gate 5 — Create protected directory and install source (mutates filesystem, not TCP policy)

```bash
sudo install -d -o root -g root -m 0755 /usr/local/libexec/aegis/tcp-brp
```

Expected: silent zero exit. `-d` directory; `-o root` owner; `-g root` group; `-m 0755` mode.

```bash
sudo install -o root -g root -m 0755 ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
```

Expected: silent zero exit. The script is copied but **not** executed.

```bash
sudo restorecon -v /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
```

Expected: printed relabel if needed, or silence when existing label is correct. Never disable SELinux to silence a real denial.

## Gate 6 — Identity / permissions (unprivileged)

```bash
sha256sum ./aegis-net-bbr.sh /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
stat -c '%U:%G %a %n' /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
```

Expected: both hashes equal `876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91`; installed file `root:root 755`.

## Gate 7 — Help, audit, plan

```bash
BBR=/usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
/usr/bin/bash -p -- "$BBR" --help
```

Expected: 6 actions, help, approval and rollback-file-only flags.

```bash
sudo /usr/bin/bash -p -- "$BBR" audit
```

Expected: `READ-ONLY OBSERVATIONS`; output may include IP addresses. Redact before sharing; no module load and no policy write.

```bash
sudo /usr/bin/bash -p -- "$BBR" plan
```

Expected: current plan hash, proposed `cubic -> bbr`, `fq_codel -> fq` (or already configured values), warnings and diff. The plan may create temporary `/run` files, but does not enable BBR.

## Gate 8 — Apply only after reading plan (HIGH RISK)

```bash
sudo /usr/bin/bash -p -- "$BBR" apply
```

Expected prompt `Type exactly APPLY <PLAN_SHA256> to continue:`. Enter *only* the hash printed for the current invocation. Once approved, it durably records baseline and recovery data before enabling modules and defaults. Expected completion: `DEFAULTS VERIFIED`, `APPLIED.`. If STOP or recovery warning, **do not repeat** blindly.

## Gate 9 — Independent verification / journal

```bash
sudo /usr/bin/bash -p -- "$BBR" verify
```

Expected: `DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.`

```bash
sudo /usr/bin/bash -p -- "$BBR" status
```

Expected: `TRANSACTION=APPLIED` and matching boot identities **before reboot**. No journal on a fresh installation is possible.

## Gate 10 — Idempotency (only after successful verify)

```bash
sudo /usr/bin/bash -p -- "$BBR" apply
```

Expected: `NO-OP: no snapshot, persistent journal write, modprobe or sysctl write.` and verified defaults, **without a second approval**. If a new plan is proposed, stop.

## Gate 11 — Reboot acceptance

Save work; reboot only when ready:

```bash
sudo systemctl reboot
```

After the host boots:

```bash
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh verify
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh status
```

Expected: `bbr`, `fq`, `DEFAULTS VERIFIED`, `TRANSACTION=APPLIED`; the boot identity should now differ from the recorded one.

## Gate 12 — Workload and neighboring components

Use the privacy-safe TCP algorithm count from [README](../README.md) or [operations](OPERATIONS.md), not a public paste of raw `ss`. A one-time sample on one Surface showed 14/14 BBR connections. Verify Firewall Sentinel separately **only if installed** using its own `verify`; Sentinel is not a BBR prerequisite.

## Recovery and STOP conditions

This user guide intentionally does not ask a beginner to exercise real rollback on an otherwise functioning system. After reboot, ordinary live rollback is refused; `rollback --files-only` can restore a managed configuration file with its own new SHA-256 approval, **not** the current kernel values. Read [SECURITY_AND_RECOVERY.md](SECURITY_AND_RECOVERY.md) first. Never delete a journal or lock to bypass a failed recovery.
