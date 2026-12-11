# AEGIS TCP-BBR 0.3.1-rc2 — Operator's reference / İşletim kılavuzu

**English/Türkçe:** full 24-panel [side-by-side command guide](../README.md). **Arabic:** [full independent guide](../README_AR.md).

## Command vocabulary / Komut sözlüğü

| Action | Effect | Expected result | Risk |
|---|---|---|---|
| `--help` | Prints CLI usage; no root required. / Yardım. | `Usage:`, supported actions | LOW |
| `audit` | Reads sysctl, module paths, qdisc and sockets. / Salt-okunur denetim. | `READ-ONLY OBSERVATIONS` | LOW to privacy: may reveal IPs |
| `plan` | Examines Fedora 44, modules, foreign sysctl precedence, proposed file and approval. / Planı inceler. | `PLAN_SHA256=` plus before/after diff | LOW, temporary `/run` files |
| `apply` | Authorized, journaled root modification of managed file, TCP/qdisc defaults. / Yetkili kalıcı değişiklik. | `APPLIED.` or `NO-OP` | HIGH |
| `verify` | Independent current TCP-defaults and owned-file verification. / Bağımsız doğrulama. | `DEFAULTS VERIFIED` or `NOT VERIFIED` | LOW |
| `status` | Reads prior journal state and boot IDs. / İşlem durumunu okur. | `TRANSACTION=APPLIED`, `NO JOURNAL` etc. | LOW |
| `rollback` | Approved conflict-aware restoration of file and live defaults within original boot. / Aynı boot'ta onaylı geri alma. | `ROLLBACK_SHA256`, `RESTORED` | HIGH, not field-tested |
| `rollback --files-only` | Approved managed-file restoration; NOT live TCP rollback. / Reboot sonrası yalnız dosya geri alma. | `FILES RESTORED ONLY` | HIGH, not field-tested |

## CLI options / CLI seçenekleri

- `--help` or `-h`: prints usage without root; valid as a single argument.
- `--approve <SHA256>`: bypasses typing the explicit verb plus hash by supplying the **current plan-specific** 64 lowercase hex SHA-256; valid for `apply` and `rollback` only. This is a real authorization of a mutation, not a dry-run switch.
- `--files-only`: valid **only** with `rollback`; restores managed file and deliberately leaves current live defaults as they are, pending separate review and reboot.
- `--internal-clean`: reserved implementation detail. Never use as a documented external action. The code still checks inherited exports even when the marker is supplied.

## Basic local commands / Temel kullanım

```bash
BBR=/usr/local/libexec/aegis/tcp-brp/aegis-net-bbr.sh
/usr/bin/bash -p -- "$BBR" --help
sudo /usr/bin/bash -p -- "$BBR" audit
sudo /usr/bin/bash -p -- "$BBR" plan
```

Expected help and the read-only audit/plan report. The `plan` is ephemeral until approval and application; `audit` may disclose IPs. / Yardım ve gözlem/plan raporu beklenir; `audit` gizli IP'ler içerebilir.

## First application / İlk uygulama — HIGH RISK

```bash
sudo /usr/bin/bash -p -- "$BBR" apply
```

Expected initial prompt: `Type exactly APPLY <CURRENT_SHA256> to continue:`. Recalculate for **each** invocation; never invent/reuse digest. On success: `DEFAULTS VERIFIED ...` followed by `APPLIED.`.

## Independent post-apply verification / Uygulama sonrası bağımsız doğrulama

```bash
sudo /usr/bin/bash -p -- "$BBR" verify
sudo /usr/bin/bash -p -- "$BBR" status
```

Expected: `DEFAULTS VERIFIED (snapshot): bbr / fq ...` and `TRANSACTION=APPLIED`. Before reboot, recorded/current boot IDs should match. After reboot, they should differ.

## Idempotent repeat / Aynı işlemi yineleme

```bash
sudo /usr/bin/bash -p -- "$BBR" apply
```

Expected on identical settings: `NO-OP: no snapshot, persistent journal write, modprobe or sysctl write.`. This is observed in one native Fedora acceptance session. If a new change appears, do not approve until understood.

## Post-reboot checks / Reboot sonrası

```bash
sysctl net.ipv4.tcp_congestion_control
sysctl net.core.default_qdisc
sudo /usr/bin/bash -p -- "$BBR" verify
sudo /usr/bin/bash -p -- "$BBR" status
```

Expected: `bbr`, `fq`, `DEFAULTS VERIFIED`, `TRANSACTION=APPLIED` and new boot identity. The file might be persistent while qdisc of an existing interface still shows `noqueue`.

## Sample actual connection algorithm / Gerçek bağlantı algoritması

```bash
ss -tin state established | awk '
/^[[:space:]]+(bbr|cubic|reno)([[:space:]]|$)/ {
    count[$1]++
    total++
}
END {
    printf "BBR=%d\nCUBIC=%d\nRENO=%d\nTOTAL=%d\n",
        count["bbr"], count["cubic"], count["reno"], total
}'
```

Observed once: `BBR=14`, `CUBIC=0`, `RENO=0`, `TOTAL=14`. This counts only these algorithm names at one instant. It does not test QUIC, all sockets or transfer speed.

## Rollback approval / Geri alma — NOT field-tested

Within the original boot and with intact journal:
```bash
sudo /usr/bin/bash -p -- "$BBR" rollback
```

A different boot/kernel:
```bash
sudo /usr/bin/bash -p -- "$BBR" rollback --files-only
```

**Neither command is a routine diagnostic.** They can change the installed config and/or live networking. Each first prints `ROLLBACK_SHA256` and requires `ROLLBACK <CURRENT_SHA256>` or an explicit `--approve` digest. `--files-only` does **not** restore running TCP defaults. Review [SECURITY_AND_RECOVERY](SECURITY_AND_RECOVERY.md) before trying.

## Status and exit semantics / Durum ve çıkış kodları

| Code | Meaning / Anlam |
|---|---|
| 0 | Requested action completed, not a speed/security guarantee. / İşlem tamamlandı. |
| 2 | STOP: invalid input, unsafe path, dependency or preflight. / Önkoşul veya sözleşme hatası. |
| 3 | Desired defaults not verified. / Hedef değerler doğrulanamadı. |
| 75 | Concurrent writer owns lock. / Kilit başka yazıcıda. |
| 129, 130, 143 | HUP, INT, TERM interruption path; examine durable transaction record. / Kesinti yolu; işlem kaydını incele. |

When `STOP`, conflict, incomplete transaction or recovery warning occurs, **do not** delete `/var/lib/fedora-hardening/tcp-bbr`, remove lock inode, change sysctl manually or unload modules just to silence an error. Capture the minimum private evidence and investigate.

## Fedora service interaction / Fedora servis etkileşimi

This release installs **no systemd service or timer** for BBR. Persistent values are managed through the Linux sysctl configuration mechanism. It does not disable printers, CUPS, Avahi, Sentinel or NetworkManager. If Sentinel is installed, check it with its **own** `verify`; a transient discovery packet WARNING is not automatically BBR breakage.

## Source of truth / Birincil kaynak

Source runtime `aegis-net-bbr.sh` SHA-256: `876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91`.

Historical full ZIP test suite and exporter could not be published byte-identical; public `tests/run.sh` is a narrower new smoke test, explicitly documented in [TESTING](TESTING.md).
