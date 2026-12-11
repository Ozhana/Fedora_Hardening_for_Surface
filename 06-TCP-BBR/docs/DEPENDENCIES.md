# Fedora 44 dependencies and preflight / Bağımlılıklar ve ön kontrol

**Source of truth:** `aegis-net-bbr.sh` `0.3.1-rc2`. Dependencies are not auto-installed, removed or upgraded by this module.

## Tools needed by specific actions

| Utility | Purpose / Amaç | Typical Fedora origin (verify locally) |
|---|---|---|
| `/usr/bin/bash -p` | Privileged Bash entrypoint and strict-mode shell behavior | `bash` |
| `sysctl` | Read/write TCP/qdisc kernel defaults | `procps-ng` |
| `timeout`, `stat`, `sha256sum`, `cp`, `sync`, `sort`, `mktemp`, `mv`, `head`, `readlink` | Bounded subprocesses, protected file handling, checksums and persistence | `coreutils` |
| `getfattr` | Query complete xattr information for source fingerprint | `attr` |
| `lsattr` | Check unexpected inode flags | `e2fsprogs` tools |
| `flock` | AEGIS writer serialization | `util-linux` |
| `awk`, `sed`, `paste`, `diff` | Parse/select/diff relevant settings | distro standard tools |
| `modprobe`, `modinfo` | Kernel module metadata and controlled load | `kmod` |
| `systemd-detect-virt` | Reject container/WSL on mutating operations | `systemd` |
| `getenforce`, `matchpathcon`, `chcon` | SELinux status/label management when enabled | SELinux policy/tools |
| `restorecon` | Align installed script label with Fedora policy during manual install | SELinux tools |
| `tc` | Observe existing network interface qdisc from audit | `iproute-tc` / iproute2 |
| `ss` | Read established TCP sockets from audit (privacy-sensitive) | `iproute` / iproute2 |
| `python3` | Public offline contract test runner (not runtime requirement) | Fedora Python |

Do not infer a missing module is solved by installing `kernel-devel`. Compare `uname -r` with `modinfo -F filename tcp_bbr` and `modinfo -F filename sch_fq` for the **currently running kernel**. Packages must match that kernel and the approved Fedora release.

## Explicit, read-only dependency discovery

Run as normal user:

```bash
for cmd in bash timeout sysctl stat sha256sum getfattr lsattr cp sync flock awk sort sed paste mktemp mv diff readlink modprobe modinfo systemd-detect-virt getenforce tc ss; do
    command -v "$cmd" || printf 'MISSING: %s\n' "$cmd"
done
```

**Expected:** a command path for each existing tool, or an explicit `MISSING` to investigate. This check **does not install** packages.

```bash
uname -r
modinfo -F filename tcp_bbr
modinfo -F filename sch_fq
```

**Expected:** module file path (such as `/lib/modules/<kernel>/...`) or `(builtin)`. In one Fedora 44 Surface acceptance, both `.ko.xz` files were found. A filepath does not establish secure signing, loading or performance until separately tested.

## Runtime support rules

- `audit`: has fewer platform requirements; prints information including privacy-sensitive `ss` connections.
- `plan`, `apply`, `verify`, `status`, `rollback`: require root, approved Fedora 44, no container/WSL/OSTree and protected paths. Some read-style commands may reject unsupported hosts because source `preflight` applies strict checks.
- `apply`: may load `tcp_bbr` and `sch_fq`, updates the two defaults and its own persistent config.
- **No systemd unit** is installed by this TCP-BBR module. Persisted sysctl settings are loaded by the system's normal sysctl processing.
- Any `STOP` must be investigated before continuing; never auto-run `dnf install` indiscriminately.

## References

- https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html
- https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html
