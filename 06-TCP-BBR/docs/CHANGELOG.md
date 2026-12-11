# AEGIS TCP-BBR / FQ — revision and publication history

## 0.3.1-rc2 — published as GitHub layer 06 (2026-12-11)

- Published **exact reviewed 614-line Bash runtime** from the user's archive. SHA-256 remains `876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91`; **runtime not modified** during publication.
- Added a comprehensive primary `README.md` with **English LEFT / Turkish RIGHT** across 24 parallel HTML tables. Every public CLI action and option, specific expected outputs, installation, recovery and privacy concerns are documented.
- Added an independent full Arabic manual (`README_AR.md`), Turkish quick guide, sequential English/Turkish install guides, operator and recovery reference, source provenance, dependencies, source-review narrative and field evidence.
- Added **new non-root publication smoke tests**, including synthetic sysctl parser tests and two-column documentation checks. These are **not** represented as the original archived ZIP's full regression suite.
- Sanitized real machine IDs/IP addresses and disclosed that manual rollback, power-loss, throughput, battery and SSD-write comparisons have **not** been field-tested.

## 0.3.1-rc2 — prior security review

- Restored explicit dispatch: `status` never routes to `apply`.
- Restored manual rollback approval and conflict-aware digest comparison.
- Hardened transaction journal parsing and input/status integrity verification.
- Preserved input checks immediately before mutation and verified write effects.
- Retained single-slot recovery model and safe NO-OP semantics.
- Renamed durability helper `persist_batch` without pretending fewer NVMe writes or different fsync semantics.
- Repaired environment and option handling, preserving preflight fail-closed checks.

## 0.3.0-rc1 — historical baseline

- Introduced more controlled transaction/rollback and source-path checks relative to legacy V8 script.
- Earlier candidates were not shown to be field-approved on the current Fedora 44 workstation.

## Legacy V8 — DO NOT SUBSTITUTE

The older `Ozhana/Fedora_Hardening/TCP_BRP/aegis-net-bbr.sh` source had different behavior and unmeasured claims. It is not release `0.3.1-rc2`. Replacing reviewed rc2 with V8 invalidates this acceptance.

**State:** one-host field-verified candidate for successful apply/verify/reboot/NO-OP; **not** production-certified, and rollback remains untested on a real host.
