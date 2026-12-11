# Attribution and provenance

- **Original reviewed runtime:** `aegis-net-bbr.sh`, version `0.3.1-rc2`, recovered from the user's prior AEGIS Fedora project files, published byte-identical (SHA-256: `876b89b500901eecbf4ec86e0e656dc20da4908a90ad51ed87cce93ec1cdaf91`).
- **Historical old V8 version:** separate repository `Ozhana/Fedora_Hardening/TCP_BRP`. Not copied, not equivalent to this reviewed rc2 release, and must not be silently substituted.
- **Historical full ZIP:** `Fedora_TCP-BBR_v0.3.1-rc2.zip`. The user reported its structure including a pre-existing comprehensive `tests/run.sh`, `tests/test_bbr.py`, `tests/test_review.py`, source auditing docs and exporter. This publication environment could access the exact archived main Bash source but **not the complete raw ZIP bytes or those original internal tests**; their exact originals are not included or claimed reproduced here.
- **New public tests:** `tests/run.sh` and `tests/test_published_contract.py` are clearly labelled non-root *publication smoke tests*, not duplicates of the original historical regression suite.
- **License:** repository MIT license at `../LICENSE`. Preserve prior attributions and original file header.
- **Field acceptance:** from user-provided Fedora 44 terminal results; logs intentionally paraphrased and stripped of machine IDs and private address details. There is no host telemetry upload.

## Primary documentation
- Linux kernel IP sysctl: https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html
- systemd sysctl.d configuration precedence: https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html
- GNU coreutils: https://www.gnu.org/software/coreutils/manual/
- Bash Reference Manual: https://www.gnu.org/software/bash/manual/

No unmeasured battery, SSD-life, network-speed or zero-I/O assertion is made by this release.
