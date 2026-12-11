# Fedora 44 field acceptance — sanitized record, 2026-12-11

**Release:** AEGIS TCP-BBR / FQ `0.3.1-rc2`, installed by the user step by step on a Surface Fedora 44 workstation. **Evidence source:** user-provided terminal outputs from this conversation; this document excludes exact machine ID, local IP, Wi-Fi interface name, boot IDs, unrelated services' socket identifiers and private logs. It is not a lab certification or an independent network benchmark.

## 1. Baseline — before apply

| Evidence | Observed state |
|---|---|
| Kernel | Fedora 44 Surface kernel `7.3.4-2.surface.fc44.x86_64` (one tested kernel; not a universal support promise). |
| TCP default | `net.ipv4.tcp_congestion_control = cubic` |
| Qdisc default | `net.core.default_qdisc = fq_codel` |
| Available algorithms | `reno cubic` |
| Allowed algorithms | `reno cubic` |
| `kernel.modules_disabled` | `0` |
| AEGIS-owned persistent config | Absent before initial install |
| Actual interface qdiscs | `noqueue` on loopback and the observed Wi-Fi interface |
| Module metadata | The running kernel exposed both `tcp_bbr.ko.xz` and `sch_fq.ko.xz` |
| Sample sockets | Before apply, sampled established TCP sockets reported `cubic`. |

**Meaning:** Missing BBR in `tcp_available_congestion_control` before module loading was not itself an error; module paths were present. No performance conclusions follow from these baseline observations.

## 2. Source identity and installation

- Reviewed source version `0.3.1-rc2`, 614 lines; SHA-256 `876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91` matched original recorded source.
- Shell syntax command returned `BASH_SYNTAX_OK`.
- User verified root-owned installed runtime `/usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh` matched source SHA-256 and file mode `root:root 755`.
- No claims that original historical ZIP test runner `tests/run.sh` ran during this field acceptance; the file listing was provided, but its contents/output were not delivered in the conversation.

## 3. Plan: no mutation, approved digest

The observed plan proposed:
```text
net.ipv4.tcp_congestion_control: cubic -> bbr
net.core.default_qdisc: fq_codel -> fq (default only; existing interface queues preserved)
Allowed algorithms, possible kernel side effect: cubic reno -> bbr cubic reno
```

A unified diff proposed three lines for the previously absent `/etc/sysctl.d/99-aegis-bbr.conf`: management comment, `net.core.default_qdisc = fq`, `net.ipv4.tcp_congestion_control = bbr`. A plan digest was generated and matched the current apply prompt. **The exact digest is deliberately omitted from this public record.**

## 4. Apply acceptance

The user entered exactly the digest requested for the current plan. Output:
```text
DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.
NOT a verdict on interface queues, every socket, reboot persistence, security or throughput.
APPLIED. No interface reset, connection migration or performance guarantee. Inspect audit and test your workload.
```

**PASS:** one controlled first apply, with the script's own immediate state verification. Does not prove crash recovery or performance improvement.

## 5. Independent verify and transaction record

Standalone `verify` output:
```text
DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.
NOT a verdict on interface queues, every socket, reboot persistence, security or throughput.
```

Standalone `status` output was `TRANSACTION=APPLIED`, with recorded/current boot identifiers equal **before** reboot. **PASS.**

## 6. Idempotency / NO-OP

Second `apply` found `bbr -> bbr` and `fq -> fq` and reported:
```text
NO-OP: no snapshot, persistent journal write, modprobe or sysctl write.
DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.
```

**PASS:** code path reported no new snapshot/module/sysctl write; there is no independent low-level storage I/O instrumentation. Do not generalize zero writes beyond this condition.

## 7. Reboot persistence

After a real Fedora restart:
```text
net.ipv4.tcp_congestion_control = bbr
net.core.default_qdisc = fq
DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.
TRANSACTION=APPLIED
```

The boot identity changed from the recorded pre-reboot value. **PASS** for the managed sysctl defaults and durable journal across one restart on this host.

## 8. Real TCP sockets

The user counted selected algorithms without publishing endpoints:
```text
BBR=14
CUBIC=0
RENO=0
TOTAL=14
```

**PASS:** 14 of 14 observed established TCP connections bearing the counted algorithm names used BBR at that instant. This does not test every socket, alternative algorithms, QUIC, server response, throughput, RTT or battery.

## 9. Existing Firewall Sentinel interoperability

After BBR reboot, standalone Sentinel `verify` returned:
```text
VERIFIED: base Network Hardening, Sentinel egress policy, manifest, quarantine state, units, and runtime table match.
```

A Sentinel `monitor-now` initially reported one new blocked public-discovery UDP packet (218 bytes) and wildcard listeners; two subsequent manual invocations briefly returned `BUSY` while lock was held; a later invocation succeeded with `INFO` only.

Its `oneshot` monitor service subsequently showed `inactive/dead`, `Result=success`, one execution lasting roughly ten seconds; both `aegis-firewall-sentinel-monitor.timer` and `aegis-firewall-sentinel-monitor.path` showed `active`.

**Interpretation:** Sentinel policy remained verifiable, and the monitor completed successfully. A blocked discovery packet was not demonstrated to be caused by BBR; temporary lock contention was not attributed conclusively to a particular process.

## 10. Untested acceptance criteria — OPEN

| Criterion | Status |
|---|---|
| Manual `rollback` within same boot | **NOT FIELD-TESTED** |
| `rollback --files-only` after reboot | **NOT FIELD-TESTED** |
| SIGKILL / power-loss transaction recovery | **NOT FIELD-TESTED** |
| System performance: throughput, RTT, bufferbloat, battery, SSD write rate | **NOT MEASURED** |
| Other kernels, Fedora variants, virtual machines, enterprise networks | **NOT FIELD-TESTED** |
| Exact original ZIP test harness, exporter and its historical development evidence | **NOT PUBLISHED IN THIS GITHUB PACKAGE** |

**Overall result:** RC2 successfully applied and survived one reboot, with verified defaults and BBR TCP socket observations, on a single Fedora 44 Surface. It remains a **review/field-verified candidate**, not a general production-certified optimizer.
