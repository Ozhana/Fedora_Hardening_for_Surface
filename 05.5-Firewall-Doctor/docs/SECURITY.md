# Security model, privacy and release limitations

## Trust boundaries
- **Privilege:** the original `0.7.1-review2` collector expects root and executes external tools with host privileges. Its read-only *intent* is not equivalent to an OS-level read-only capability.
- **Firewall data:** uses pinned read-only firewalld D-Bus method allowlist, numeric nftables JSON and structured summary checks. Incorrect/partial observations must not be interpreted as a secure/empty ruleset.
- **Host metadata:** unit arguments, journal content, listener IPs/ports, usernames, paths, labels and identifiers can be exposed. Output is **private**, not automatically sanitized.
- **ClamAV:** parses selected candidate config directives and bounded metadata, never uploads or runs malware scans; candidate configuration is not necessarily the live configuration. Header metadata is not signature authenticity.
- **Resource limits:** bounded reads/timeouts/CPU/address-space limits are not proof against all denial-of-service or side-channel risks.

## Threats / Risks
| Severity | Condition and evidence | Blast radius | Mitigation |
|:--|:--|:--|:--|
| HIGH (local root execution) | Running a sourced script with sudo gives it root privileges; exact file could be replaced after review unless protected. | Host-wide integrity. | Root-owned regular file, trusted source, SHA verification, review before execute; no execution from writable/untrusted locations as root. |
| MEDIUM (privacy) | Diagnostic output can include private operational data from `systemctl` and `journalctl`. | Data leakage when shared. | Keep report private, manually redact, never upload raw log to public GitHub issues. |
| MEDIUM (misinterpretation) | Socket `0.0.0.0` and observed nft hook do not establish remote reachability, nor completeness across namespaces / eBPF/XDP. | False assurance or unnecessary lockdown. | Treat output as evidence, corroborate externally using authorized tests where necessary. |
| MEDIUM (legacy assumptions) | Source examines `aegis-firewall-lockdown.service` and historic Docker/firewalld scenarios, not all current Sentinel semantics. | False alerts / missed Sentinel-specific regressions. | Use `Sentinel verify` for Sentinel, contextualize missing services, do not auto-repair. |
| LOW/MEDIUM (example unit) | A suggested systemd sandbox uses `CAP_NET_ADMIN` for nft reads; capability could permit network changes if executable compromised. | Potential host firewall changes. | Optional/manual only, do not claim sandbox removes all mutation capability; test environment first. |

## What this release explicitly does not do
No firewall rule installation, nft load/flush, daemon start/stop/restart, ClamAV scan/update, AIDE/rkhunter trust update, network kill-switch, live alerts, automatic repairs or report publishing. The bundled systemd unit is a **sample**, not an enabled monitor or proof that unit sandbox works on every system.

## Acceptance boundaries
Code was recovered from prior project files with identified original version `0.7.1-review2`; no new successful Fedora 44 live verification for the repackaged 05.5 release is claimed. Tests in `scripts/test-offline.sh` check syntax and static properties, not runtime correctness.

The historical `aegis-firewall-export.sh` has only metadata/hash references; its exact original source was unavailable. It is **not included, silently reimplemented, or claimed as tested**. No secret-bearing logs or actual device network identifiers are included.

## Disclosure and safe response
If report contains unexpected exposed services or suspicious state, preserve minimal local evidence and identify exact network route, zone, process owner and firewall chain before mutating policy. Do not invoke `nft flush ruleset`, reset all zones, or disable CUPS/Avahi. A newly formatted test host without printers/ClamAV/Docker is not inherently broken.
