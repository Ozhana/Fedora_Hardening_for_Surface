# Security, rollback and failure recovery — AEGIS TCP-BBR 0.3.1-rc2

> **High-risk change advisory:** The module is a TCP default manager, not security hardening. The proven rc2 field acceptance includes apply, verify, NO-OP and reboot, **not** a live manual rollback, SIGKILL, power-loss or active adversary exercise. Do not intentionally roll back a working host merely to tick a test box.

## 1. Trust boundaries / Güven sınırları

- The Bash runtime uses root permissions for privileged actions. Its `exec -c /usr/bin/bash -p` resets the exported environment after the first trusted interpreter started; this does **not** retroactively protect against a compromised dynamic loader/interpreter or untrusted root-owned tools.
- It examines root-owned protected paths and excludes symlink/suspicious inode conditions. Bash `stat` and file checks are **not** equivalent to race-free `openat2` under a hostile root process, mount replacement or power loss.
- `flock` serializes cooperating AEGIS TCP-BBR writers through a private root-owned lock inode. It does not block unrelated privileged sysctl writers. **Do not unlink the lock**.
- The preflight is explicitly scoped to Fedora 44 native or full virtual machines. It rejects containers/WSL/OSTree for mutation and requires consistent host namespaces.
- `modprobe --showconfig`, `--dry-run` and module metadata help check approved loading behavior; the running kernel, loaded code and module signatures are not independently attested by this Bash script.
- `sha256sum` detects differences relative to reviewed bytes; GitHub's accompanying manifest is not an independently authenticated detached signature.

## 2. Owned state and non-owned state

| Component | Effect |
|---|---|
| `/etc/sysctl.d/99-aegis-bbr.conf` | Only managed permanent file; exact two sysctl keys. |
| `net.ipv4.tcp_congestion_control` | New TCP-connection default becomes `bbr`. |
| `net.core.default_qdisc` | System default becomes `fq`; not an existing interface queue rewrite. |
| `net.ipv4.tcp_allowed_congestion_control` | Kernel may add BBR to allowed set; tracked for recovery. |
| `/var/lib/fedora-hardening/tcp-bbr/transaction` | One-slot durable recovery record: original and proposed files, metadata, status. |
| `tcp_bbr` / `sch_fq` | Module loading is possible; module unloading not automated. |
| NetworkManager, firewalld, nftables, Sentinel, CUPS, Avahi | **Not modified by this module.** |

## 3. Transaction protocol

High-level intended sequence: acquire persistent lock → build plan/approval hash → compare inputs → publish recovery journal → set APPLYING → load approved modules → update owned persistent file → update live defaults → verify inputs, file and values → mark APPLIED. Source inspection confirms this structure; field success does **not** certify crash atomicity.

Journal states include `PREPARED`, `APPLYING`, `APPLIED`, `ROLLING_BACK`, `ROLLED_BACK` and `FILES_RESTORED`. Half-finished state is deliberately a refusal condition. Do not delete the transaction folder to bypass it.

## 4. Normal rollback: same boot, explicitly approved

```bash
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh rollback
```

Only consider when there is a real functional reason and a tested independent recovery path. The script checks journal identity, file fingerprints and live value conflict, prints a **new** `ROLLBACK_SHA256` and waits for `ROLLBACK <CURRENT_DIGEST>`.

**Expected upon genuine success:** `RESTORED: managed file and recorded runtime defaults/allowed set. Modules and existing sockets/queues were not undone.` Not observed live in the reported acceptance session.

## 5. Reboot boundary: files-only rollback

If original boot ID/kernel does not match, normal rollback refuses before restoring live values. The supported alternate operation is:

```bash
sudo /usr/bin/bash -p -- /usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh rollback --files-only
```

It uses a separate current rollback digest and restores **only** the owned configuration file after conflict checks.

**Expected upon genuine success:** `FILES RESTORED ONLY: current defaults, sockets, loaded modules and interface qdiscs were NOT restored. Reboot and review.`

The exact previous TCP behavior after reboot must be measured. The command does not promise immediately restored live kernel state or removal of modules.

## 6. Failure modes and safe response

| Symptom | Meaning | Response |
|---|---|---|
| `STOP: ...` / exit 2 | Failed preflight/validation/ownership/module plan/conflict. | Preserve evidence. Inspect, do not force sysctl/modprobe or delete journal. |
| `BUSY` / exit 75 | Another AEGIS writer holds `flock`. | Inspect running operation and wait; never unlink lock. |
| `NOT VERIFIED` / exit 3 | Current/persistent values are inconsistent. | Inspect `verify`, `status`, sysctl precedence; do not assume secure state. |
| `RECOVERY REQUIRED` | Automatic rollback failed/refused; journal retained. | Stop and review exact status, original boot, file fingerprints and external writers. |
| `FILES_RESTORED` | Persistent config restored; live defaults may differ. | Plan reboot, validate resulting defaults. |
| Unexpected new sysctl file or foreign change | Precedence and ownership may have changed. | Recompute plan and investigate source; do not rewrite unknown owner. |
| Power failure/SIGKILL | Shell traps may not execute. | Preserve durable journal, inspect on next boot; do not call apply blindly. |
| `module not found` | Mismatch between running kernel and module package; not necessarily missing headers. | Check `uname -r`, `modinfo`, `modprobe --dry-run`; no blind kernel-devel install. |

## 7. Privacy

Raw `audit` includes `ss -tin state established` and can leak local/remote network addresses. Do not commit real output, boot IDs, machine ID, usernames, interface identifiers or unredacted logs to public GitHub. Published acceptance is anonymized.

## 8. What is not measured

No guarantee of performance increase, battery saving, NVMe wear reduction, permanent security, unchanged per-interface queues, all-socket BBR, QUIC behavior, every remote sender or universal Fedora support. No AIDE/rkhunter baseline update.

**العربية:** [Full Arabic manual](../README_AR.md) · **Türkçe:** [İşlem ve kurtarma özeti](INSTALL_TR.md).
