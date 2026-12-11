# Test contract & methodology — AEGIS TCP-BBR 0.3.1-rc2

## A. Test layers and what they mean

| Layer | Performed or supplied | Outcome / limitation |
|---|---|---|
| Archived source integrity | Original 614-line source from prior AEGIS project files, matched historical source SHA-256 | Byte-identical runtime, **not** detached signature or independent publisher authentication. |
| User field `bash -n` | User ran on Fedora 44 | `BASH_SYNTAX_OK`; syntax only. |
| User field `audit/plan/apply/verify/status/NO-OP` | User transcript | All reported expected markers; one real system. |
| User field reboot and sockets | User transcript | `bbr`/`fq` after reboot, 14/14 counted established TCP sockets using BBR. |
| User field Sentinel integration | User transcript | Sentinel `verify` PASS; monitor eventually INFO; temporary BUSY explained as possible lock contention. |
| **Original historical ZIP regressions** | Files reported in `Fedora_TCP-BBR_v0.3.1-rc2.zip`: `tests/run.sh`, `tests/test_bbr.py`, `tests/test_review.py`, `tests/check_docs.py`, fixtures, prior logs | **Exact original bytes unavailable in publishing runtime**; NOT bundled or claimed rerun. |
| **New publication smoke tests** | `tests/run.sh` + `tests/test_published_contract.py` | Source/manifest identity, Bash syntax, help, safe parsing of synthetic sysctl files, CLI/docs structure. Does **not** test root `apply` or rollback. |
| Full destructive rollback, power failure, performance measurements | Not completed | Mark as OPEN; no claims of success. |

## B. How to run public smoke suite (normal user)

From the `06-TCP-BBR` directory:

```bash
sha256sum -c SHA256SUMS
bash -n aegis-net-bbr.sh
bash tests/run.sh
```

Expected: all file hashes `OK`, no Bash syntax diagnostic, Python `unittest` success and `TCP_BBR_OFFLINE_PASS`.

**Do not use `sudo`** for `tests/run.sh`; it explicitly rejects EUID 0. No external downloads or host modifications are required.

## C. What the Python smoke test actually runs

- Confirms original source SHA-256 and version literal.
- Checks `bash -n` with no execution of the body.
- Executes only public `--help` (no root required).
- Sources the Bash script in isolated subprocesses (the entrypoint `main` is not invoked when sourced) and exercises only text-only `parse_keys` and `normal_list` on synthetic temporary files.
- Rejects duplicate managed sysctl settings, unrelated keys and unsafe values.
- Checks source structure for explicit `status`/rollback dispatch and the absence of unintended `tc qdisc add/replace/del` or `nft flush ruleset` commands.
- Checks bilingual HTML tables for raw unrendered Markdown, independent Arabic coverage and SHA-256 manifest consistency.
- Uses no root, no `modprobe`, no `sysctl -w`, no active `tc` commands and no host-network tests.

## D. Important limits

A successful unit test **is not** proof that real Fedora module loading, sysctl precedence, transaction journaling, power interruption, rollback or live interface queues behave correctly. The user-provided field acceptance partly covers module loading and successful apply on one host but not failure paths.

The original user's local ZIP may include a significantly more detailed regression suite, but these exact bytes were not accessible during this GitHub publication, so they were not replaced with fabricated copies. Their presence in the user's local extraction is **not evidence of execution**.

## E. Further tests required before a stable release

1. Reproduce original archive's comprehensive regression suite with exact checksums.
2. Fault-injection test: interruption before/after PREPARED, APPLYING, APPLIED and ROLLING_BACK without touching production host.
3. Confirm conflict-aware restoration with foreign sysctl changes and modified journal metadata.
4. Verify rollback on an isolated Fedora 44 VM with revertible snapshot, then cautiously on a supported physical machine only if approved.
5. Test sysctl precedence under vendor and administrator filenames (including masks and `/etc/sysctl.conf`).
6. Measure TCP throughput, RTT and bufferbloat against CUBIC/FQ-CoDel with repeatable workloads, while controlling VPN/QUIC/device variables.
7. Check behavior after kernel package updates and alternate hardware.
8. Confirm no unintended overlap with AEGIS Network Hardening and Firewall Sentinel on other network environments.

Do not turn a successful `apply` on one machine into a universal release claim.
