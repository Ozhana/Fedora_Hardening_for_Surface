# Revision history

## Documentation rendering maintenance (2026-12-02)

- Corrected GitHub README rendering inside the 70 bilingual HTML tables: converted unprocessed inline Markdown in **41 paragraphs and 44 headings** to explicit HTML `<strong>` and `<code>` formatting.
- Converted **four internal Markdown links in two HTML paragraphs** into actual `<a href>` anchors, preserving navigation to changelog and field acceptance evidence.
- Added an offline documentation contract check to prevent unrendered `**bold**` and backtick code markers inside HTML `<p>` / `<h3>` elements.
- Preserved every command, bilingual layout, independent Arabic guide, user safety notes, acceptance evidence, and preflight behavior.
- **The proven `0.9.0-alpha2-review5` Python runtime and firewall policy are unchanged.** No firewall command or service operation was executed by this documentation-only update.
- This release performs source-level structure and integrity checks; final GitHub browser rendering was not independently screenshot-validated.

## 0.9.0-alpha2-review5 — Fedora field-verified alpha (2026-11-21)

- Corrected nftables payload construction in `sync_trusted_interfaces()`: actual LF between `flush set` and `add element` commands, rather than literal `\n`.
- Added seven focused mocked regressions for empty/multiple/trusted interface sets, precheck-before-load and fail-closed parser behavior.
- Retained nine review4 session/zone regressions and original strict TTY audit gate.
- Passed live Fedora 44 preflight, physical-TTY `apply` → `COMMITTED`, explicit `verify` → `VERIFIED`, and normal-session monitoring → `INFO`.
- Post-apply service check **and one physical Fedora reboot persistence check** passed: `VERIFIED`, monitor `INFO`, five active services/units, `inet firewalld` + `inet aegis_sentinel`, working DNS, and zero failed units. Optional-feature acceptance remains pending.

### GitHub documentation and privacy hardening (2026-11-21)

- Published a fully bilingual two-column English/Turkish command reference and independent Arabic manual, each covering every CLI subcommand, user/systemd entrypoint, switch, examples and expected output markers.
- Added five automated documentation/manifest/privacy contract tests to the offline suite and preflight.
- Replaced a real machine-specific Wi-Fi interface name in a **non-mutating synthetic `nft --check` fixture** with portable `eth0`.
- **Runtime `aegis-firewall-sentinel.py` unchanged**; only publication/documentation, tests and preflight fixture changed.

## 0.9.0-alpha2-review4

- Kept fail-closed session protection and improved error explaining why `Class=manager` audit context is not evidence of local-seat provenance.
- Corrected firewalld live zone target inspection and introduced nine mocked regressions.
- Physical-TTY apply exposed literal-LF bug. Failure was rolled back.

## 0.9.0-alpha2-review3

- Prior strict-security baseline; verified source/static and installed runtime; GUI-terminal session mutating operations denied. Replaced by later review revisions.

**Upgrade note:** The review5 Python **application runtime** differs from review4 only in version text and trusted-interface payload newline handling. Documentation, smoke tests, fixture sanitization and repository layout are separate packaging work. The source byte hash is preserved in this GitHub package.
