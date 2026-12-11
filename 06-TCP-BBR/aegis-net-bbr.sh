#!/usr/bin/bash -p
# AEGIS TCP-BBR 0.3.1-rc2 — review candidate; not a hardware certification.
# Runtime: Bash + Fedora tools. Read: main -> make_plan -> apply_plan -> rollback_impl.
# Scope: ONE sysctl.d file and TCP/qdisc defaults. Never replace live interface qdiscs.
set -Eeuo pipefail
IFS=$'\n\t'
shopt -s inherit_errexit
umask 077

VERSION=0.3.1-rc2
CONF=/etc/sysctl.d/99-aegis-bbr.conf
STATE=/var/lib/fedora-hardening/tcp-bbr
TX=$STATE/transaction
ANCHOR=/ OWNER_UID=0 RUNROOT=/run
MACHINE=/etc/machine-id BOOT=/proc/sys/kernel/random/boot_id
SYS_DIRS=(/usr/lib/sysctl.d /usr/local/lib/sysctl.d /run/sysctl.d /etc/sysctl.d)
LEGACY=/etc/sysctl.conf
CC=net.ipv4.tcp_congestion_control QD=net.core.default_qdisc
AL=net.ipv4.tcp_allowed_congestion_control
AV=net.ipv4.tcp_available_congestion_control
WORK= STAGING= OPEN_TX=0 SELINUX=0 ACTION=audit APPROVE= FILES_ONLY=0
BEFORE_FP= AFTER_FP= BEFORE_CC= BEFORE_QD= BEFORE_AL= AFTER_AL= FOREIGN= PLAN_ID=
declare -A J=()

say() { printf '%s\n' "$*"; }
die() { printf 'STOP: %s\n' "$*" >&2; exit 2; }
need() { command -v "$1" >/dev/null 2>&1 || die "Missing command: $1; no automatic installation."; }
# Scoped fd closure; the writer/recovery shell retains fd 9. This is not global CLOEXEC.
bounded() { timeout --signal=TERM --kill-after=2s 15s "$@" 9>&-; }
hash_stream() { local s; s=$(sha256sum) || die 'SHA256 failed'; [[ $s =~ ^[a-f0-9]{64}[[:space:]] ]] || die 'Bad SHA256 output'; say "${s%% *}"; }
# One GNU sync process, still one fsync per operand. This is NOT zero I/O.
# Keep file durability, directory durability, and journal publication separate.
persist_batch() {
    (( $# > 0 )) || die 'Refusing argumentless global sync'
    sync -- "$@" || die 'Persistence failed; do not publish or advance the transaction'
}
exists() { [[ -e $1 || -L $1 ]]; }

# Protected parents exclude races by unprivileged writers. Concurrent root writers,
# hostile mounts, compromised executable/library files, and filesystem failure are
# NOT defeated by Bash path checks. No claim of openat2-level path resolution.
check_dir() {
    local p=$1 cur=$ANCHOR part data uid mode
    local -a parts
    [[ $p == /* && $p != *$'\n'* && $p != *$'\r'* && $p != *$'\t'* ]] || die 'Unsafe directory name'
    [[ $ANCHOR == / || $p == "$ANCHOR" || $p == "$ANCHOR/"* ]] || die 'Outside trust anchor'
    [[ -d $cur && ! -L $cur ]] || die 'Unsafe trust anchor'
    data=$(stat -c '%u %a' -- "$cur") || die 'Cannot stat anchor'
    IFS=' ' read -r uid mode <<< "$data"
    [[ $uid == "$OWNER_UID" ]] && (( (8#$mode & 0022) == 0 )) || die 'Foreign/writable anchor'
    IFS=/ read -r -a parts <<< "${p#"$ANCHOR"}"
    for part in "${parts[@]}"; do
        [[ -n $part ]] || continue
        [[ $part != . && $part != .. ]] || die 'Dot component in protected path'
        cur=${cur%/}/$part
        [[ -d $cur && ! -L $cur ]] || die "Missing/symlink directory: $cur"
        data=$(stat -c '%u %a' -- "$cur") || die "Cannot stat $cur"
        IFS=' ' read -r uid mode <<< "$data"
        [[ $uid == "$OWNER_UID" ]] && (( (8#$mode & 0022) == 0 )) || die "Foreign/writable directory: $cur"
    done
}
check_file() {
    local data uid mode links size
    check_dir "${1%/*}"
    [[ -f $1 && ! -L $1 ]] || die "Not a regular non-symlink file: $1"
    data=$(stat -c '%u %a %h %s' -- "$1") || die "Cannot stat $1"
    IFS=' ' read -r uid mode links size <<< "$data"
    [[ $uid == "$OWNER_UID" && $links == 1 ]] || die "Foreign owner/hardlink: $1"
    (( (8#$mode & 07022) == 0 && size <= 1048576 )) || die "Unsafe permissions/size: $1"
}
check_flags() {
    local data flags
    data=$(lsattr -d -- "$1") || die 'Cannot read inode flags'
    IFS=' ' read -r flags _ <<< "$data"
    [[ $flags =~ ^[-e]+$ ]] || die "Non-default inode flags need manual review: $1"
}
fingerprint() {
    local p=$1 attrs
    check_dir "${p%/*}"
    if ! exists "$p"; then say ABSENT; return; fi
    check_file "$p"
    attrs=$(getfattr --absolute-names --dump --match=- --encoding=hex -- "$p") || die "Cannot read xattrs: $p"
    {
        stat -c '%u:%g:%a:%h' -- "$p"
        sha256sum < "$p"
        printf '%s\n' "$attrs" | sed '/^# file: /d; /^$/d' | sort
    } | hash_stream
}
copy_exact() {
    local a=$1 b=$2
    local -a opts=(--preserve=mode,ownership,timestamps,xattr)
    (( SELINUX == 0 )) || opts=(--preserve=mode,ownership,timestamps,xattr,context)
    cp "${opts[@]}" --reflink=auto -- "$a" "$b"
    [[ $(fingerprint "$a") == "$(fingerprint "$b")" ]] || die 'Copy content/metadata differs'
}
private_dir() {
    if ! exists "$1"; then
        check_dir "${1%/*}"
        if ! mkdir -m 700 -- "$1"; then [[ -d $1 ]] || die "Cannot create $1"; fi
        persist_batch "${1%/*}"
    fi
    check_dir "$1"
    [[ $(stat -c %a -- "$1") == 700 ]] || die "Directory must be private (0700): $1"
}
acquire_lock() {
    private_dir "${STATE%/*}"; private_dir "$STATE"
    if ! exists "$STATE/lock"; then
        if ! (set -C; : > "$STATE/lock") 2>/dev/null; then check_file "$STATE/lock"; fi
    fi
    check_file "$STATE/lock"
    [[ $(stat -c %a -- "$STATE/lock") == 600 ]] || die 'Lock mode must be 0600'
    exec 9>> "$STATE/lock"
    if ! flock -n -x 9; then say 'BUSY: another TCP-BBR writer holds the lock.' >&2; exit 75; fi
    local p
    for p in "$STATE"/.prepare.*; do
        ! exists "$p" || die "Unpublished journal remains; inspect before retrying: $p"
    done
    # Never unlink the lock inode.
}
atomic_text() {
    local p=$1 text=$2 tmp
    check_dir "${p%/*}"
    if exists "$p"; then check_file "$p"; fi
    tmp=$(mktemp "${p%/*}/.status.XXXXXXXX")
    printf '%s\n' "$text" > "$tmp"
    persist_batch "$tmp"
    mv -T -- "$tmp" "$p"
    persist_batch "${p%/*}"
}
read_status() {
    check_file "$TX/status"
    local s rc
    # read -d '' returns 0 on NUL and 1 at EOF; do not silently drop NULs.
    if IFS= read -r -d '' s < "$TX/status"; then die 'NUL byte in journal status'; else
        rc=$?; (( rc == 1 )) || die 'Cannot read journal status'
    fi
    case $s in
        $'PREPARED\n'|$'APPLYING\n'|$'APPLIED\n'|$'ROLLING_BACK\n'|$'ROLLED_BACK\n'|$'FILES_RESTORED\n')
            say "${s%$'\n'}";;
        *) die 'Unknown/malformed transaction status';;
    esac
}
set_status() { atomic_text "$TX/status" "$1"; }
read_key() {
    local v; v=$(bounded sysctl -n "$1") || die "Cannot read $1"
    [[ $v =~ ^[a-zA-Z0-9_]{1,15}$ ]] || die "Invalid kernel name for $1"
    say "$v"
}
normal_list() {
    # Canonical set ordering; do not infer an algorithm's version from its name.
    awk 'BEGIN {RS="[ \t\n]+"} NF {if ($0 !~ /^[A-Za-z0-9_]+$/ || length($0)>15) exit 2; print}' | sort -u | paste -sd ' ' -
}
read_allowed() { local v; v=$(bounded sysctl -n "$AL") || die 'Cannot read allowed algorithms'; printf '%s\n' "$v" | normal_list; }
read_available() { local v; v=$(bounded sysctl -n "$AV") || die 'Cannot read available algorithms'; printf '%s\n' "$v" | normal_list; }
host_id() { local x; x=$(<"$MACHINE"); [[ $x =~ ^[a-f0-9]{32}$ ]] || die 'Invalid machine-id'; printf '%s' "$x" | hash_stream; }
boot_id() { local x; x=$(<"$BOOT"); [[ $x =~ ^[a-f0-9-]{36}$ ]] || die 'Invalid boot-id'; say "$x"; }

# Parse ONLY the two owned keys. Reject unrelated data in our managed file.
# In foreign files glob entries cannot override explicit owned keys (systemd rules).
# Slash/dot conversion follows the FIRST separator, rather than blindly replacing dots.
parse_keys() {
    local p=$1 owned=${2:-no}
    awk -v owned="$owned" '
    function trim(s) {sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s}
    function norm(s, d,b,i,c,o) {
        d=index(s,"."); b=index(s,"/"); if(!d || (b && b<d)) return s;
        o=""; for(i=1;i<=length(s);i++){c=substr(s,i,1);o=o (c=="."?"/":c=="/"?".":c)}; return o
    }
    {s=trim($0); if(s=="" || s ~ /^[#;]/) next;
     if(s ~ /\r/ || s ~ /\\$/) {if(owned=="yes") exit 2}
     n=index(s,"="); k=trim(n?substr(s,1,n-1):s); sub(/^-/,"",k); k=norm(k);
     if(k=="net/core/default_qdisc" || k=="net/ipv4/tcp_congestion_control") {
         if(!n){print k "\t<excluded>"; next}
         v=trim(substr(s,n+1)); if(v !~ /^[a-zA-Z0-9_]+$/ || length(v)>15) exit 2;
         print k "\t" v; seen[k]++
     } else if(owned=="yes") exit 2
    }
    END {if(owned=="yes" && (seen["net/core/default_qdisc"]>1 || seen["net/ipv4/tcp_congestion_control"]>1)) exit 2}
    ' "$p"
}
# Resolve only foreign config leaves; validate resolved parents. /dev/null is an
# explicit systemd mask. The managed target itself may never be a symlink.
foreign_path() {
    local p=$1 r
    check_dir "${p%/*}"
    if [[ -L $p ]]; then
        r=$(readlink -e -- "$p") || die "Broken sysctl link: $p"
        if [[ $r == /dev/null ]]; then say MASK; return; fi
        check_file "$r"; say "$r"
    else check_file "$p"; say "$p"; fi
}
foreign_manifest() {
    local d p b r k v data name sorted_names
    local -A selected=()
    local -a names=()
    for d in "${SYS_DIRS[@]}"; do
        exists "$d" || continue
        check_dir "$d"
        for p in "$d"/*.conf; do
            exists "$p" || continue
            b=${p##*/}; [[ $b =~ ^[A-Za-z0-9_.-]+\.conf$ ]] || die 'Unusual sysctl filename needs review'
            selected[$b]=$p
        done
    done
    # Our proposed /etc file wins basename precedence, including when absent now.
    selected[${CONF##*/}]=$CONF
    # Capture producer status: process substitution would hide a failing sort.
    sorted_names=$(printf '%s\n' "${!selected[@]}" | sort) || die 'Cannot sort sysctl filenames'
    mapfile -t names <<< "$sorted_names"
    (( ${#names[@]} <= 512 )) || die 'Too many sysctl files'
    for name in "${names[@]}"; do
        p=${selected[$name]}; [[ $p != "$CONF" ]] || continue
        r=$(foreign_path "$p") || die 'Unsafe foreign sysctl file'
        printf '%s\t%s\t' "$p" "$r"
        if [[ $r == MASK ]]; then say MASK; continue; fi
        fingerprint "$r"
        data=$(parse_keys "$r") || die "Cannot parse relevant sysctl entry: $p"
        if [[ $name > ${CONF##*/} ]]; then
            while IFS=$'\t' read -r k v; do
                [[ -n $k ]] || continue
                case $k:$v in net/core/default_qdisc:fq|net/ipv4/tcp_congestion_control:bbr) ;; *) die "Later sysctl conflicts with this module: $p ($k=$v)";; esac
            done <<< "$data"
        fi
    done
    # procps sysctl --system also reads this last; do not certify a conflicting one.
    if exists "$LEGACY"; then
        r=$(foreign_path "$LEGACY") || die 'Unsafe legacy sysctl file'
        printf 'LEGACY\t%s\t' "$r"
        if [[ $r == MASK ]]; then say MASK; else
            fingerprint "$r"
            data=$(parse_keys "$r") || die 'Malformed legacy sysctl'
            while IFS=$'\t' read -r k v; do
                [[ -n $k ]] || continue
                case $k:$v in net/core/default_qdisc:fq|net/ipv4/tcp_congestion_control:bbr) ;; *) die "Legacy /etc/sysctl.conf conflicts ($k=$v)";; esac
            done <<< "$data"
        fi
    fi
}
module_plan() {
    local m output config file
    config=$(bounded modprobe --showconfig) || die 'Cannot inspect module configuration'
    for m in tcp_bbr sch_fq; do
        if printf '%s\n' "$config" | awk -v m="$m" '{gsub(/-/, "_", $2)} ($1=="blacklist" || $1=="install") && $2==m {found=1} END {exit !found}'; then
            die "Module $m is blacklisted or has an install hook; no bypass"
        fi
        output=$(bounded modprobe --dry-run --verbose --use-blacklist "$m") || die "No module plan for $m; inspect this running kernel"
        if [[ $output == *$'\ninstall '* || $output == 'install '* ]]; then die 'Custom module install commands need review'; fi
        # dry-run output depends on whether a module is already loaded: do NOT
        # hash it into the approval or retain it as an immutable baseline.
        file=$(bounded modinfo -F filename "$m") || die "No module metadata: $m"
        printf '%s\t' "$m"
        if [[ $file == '(builtin)' ]]; then say BUILTIN; else
            file=$(readlink -e -- "$file") || die 'Module file cannot be resolved'
            printf '%s\t' "$file"; fingerprint "$file"
        fi
    done
    # Bind all kmod configuration to approval; never execute it as shell data here.
    printf '%s' "$config" | hash_stream
}
input_stamp() {
    { host_id; uname -r; boot_id; foreign_manifest; module_plan; } | hash_stream
}
preflight() {
    local c virt rc os sel
    (( EUID == 0 )) || die 'Use sudo for plan/apply/verify/rollback/status'
    os=$(awk -F= '$1=="ID" || $1=="VERSION_ID" {gsub(/"/,"",$2); print $1 "=" $2}' /etc/os-release) || die 'Cannot identify OS'
    [[ $'\n'$os$'\n' == *$'\nID=fedora\n'* && $'\n'$os$'\n' == *$'\nVERSION_ID=44\n'* ]] || die 'Writes/plans support Fedora 44 only; audit is portable'
    ! exists /run/ostree-booted || die 'Atomic/OSTree host is outside write scope'
    need systemd-detect-virt
    if virt=$(systemd-detect-virt --container); then die "Container/WSL is audit-only: $virt"; else rc=$?; (( rc == 1 )) || die 'Virtualization detection failed'; fi
    for c in net mnt user; do
        [[ $(readlink "/proc/self/ns/$c") == "$(readlink "/proc/1/ns/$c")" ]] || die 'Different namespace from host PID 1'
    done
    for c in timeout sysctl stat sha256sum getfattr lsattr cp sync flock awk sort sed paste mktemp mv diff readlink modprobe modinfo; do need "$c"; done
    check_dir "${CONF%/*}"; check_dir "$RUNROOT"
    if exists "$CONF"; then check_file "$CONF"; check_flags "$CONF"; fi
    if command -v getenforce >/dev/null 2>&1; then
        sel=$(getenforce) || die 'SELinux query failed'
        case $sel in Enforcing|Permissive) SELINUX=1; need matchpathcon; need chcon;; Disabled) SELINUX=0;; *) die 'Unknown SELinux status';; esac
    else die 'getenforce is required on supported Fedora'; fi
}
make_plan() {
    local parsed ctx q c
    [[ -n $WORK ]] || WORK=$(mktemp -d "$RUNROOT/fh-tcp-bbr.XXXXXXXX")
    BEFORE_FP=$(fingerprint "$CONF")
    BEFORE_CC=$(read_key "$CC"); BEFORE_QD=$(read_key "$QD"); BEFORE_AL=$(read_allowed)
    AFTER_AL=$(printf '%s bbr\n' "$BEFORE_AL" | normal_list)
    if [[ $BEFORE_CC == bbr ]]; then AFTER_AL=$BEFORE_AL; fi
    FOREIGN=$(input_stamp)
    if [[ $BEFORE_FP != ABSENT ]]; then
        parsed=$(parse_keys "$CONF" yes) || die 'Managed file has unrelated/duplicate/unsupported settings; no overwrite'
        copy_exact "$CONF" "$WORK/before.conf"
        copy_exact "$CONF" "$WORK/after.conf"
        q=$(awk -F '\t' '$1=="net/core/default_qdisc" {print $2}' <<< "$parsed")
        c=$(awk -F '\t' '$1=="net/ipv4/tcp_congestion_control" {print $2}' <<< "$parsed")
    else
        : > "$WORK/before.conf"; : > "$WORK/after.conf"
        chmod 644 "$WORK/after.conf"
        if (( SELINUX )); then
            ctx=$(matchpathcon -n "$CONF") || die 'No SELinux target context'
            chcon -- "$ctx" "$WORK/after.conf"
        fi
        q= c=
    fi
    if [[ $q != fq || $c != bbr ]]; then
        printf '%s\n' '# Managed by aegis-net-bbr: TCP defaults, not a security boundary.' \
            'net.core.default_qdisc = fq' 'net.ipv4.tcp_congestion_control = bbr' > "$WORK/after.conf"
    fi
    AFTER_FP=$(fingerprint "$WORK/after.conf")
    [[ $BEFORE_FP == "$(fingerprint "$CONF")" && $FOREIGN == "$(input_stamp)" ]] || die 'Inputs changed while planning'
    PLAN_ID=$(printf '%s\n' "TCP-BBR APPLY $VERSION" "$BEFORE_FP" "$AFTER_FP" "$BEFORE_CC" "$BEFORE_QD" "$BEFORE_AL" "$AFTER_AL" "$FOREIGN" | hash_stream)
}
show_plan() {
    local rc
    say "TCP-BBR $VERSION | PLAN_SHA256=$PLAN_ID"
    say "$CC: $BEFORE_CC -> bbr"
    say "$QD: $BEFORE_QD -> fq (default only; existing interface queues preserved)"
    say "Allowed algorithms, possible kernel side effect: $BEFORE_AL -> $AFTER_AL"
    say 'Kernel modules may be loaded; never unloaded automatically. No network restart, benchmark, firewall or buffer-size changes.'
    if diff -u --label "$CONF.before($BEFORE_FP)" --label "$CONF.proposed" "$WORK/before.conf" "$WORK/after.conf"; then :; else rc=$?; (( rc == 1 )) || die 'diff failed'; fi
}
confirm() {
    local verb=$1 digest=$2 answer
    if [[ -n $APPROVE ]]; then [[ $APPROVE == "$digest" ]] || die 'Approval SHA256 does not match current plan'; return; fi
    printf 'Type exactly %s %s to continue: ' "$verb" "$digest" >&2
    if ! read -r answer < /dev/tty; then die 'No terminal; --approve requires the reviewed plan SHA256'; fi
    [[ $answer == "$verb $digest" ]] || die 'Cancelled; no TCP configuration changed'
}
load_tx() {
    local k v count=0 p meta line rc
    check_dir "$STATE"; check_dir "$TX"
    [[ $(stat -c %a "$STATE") == 700 && $(stat -c %a "$TX") == 700 ]] || die 'Journal must be private'
    for p in meta before.conf after.conf status; do check_file "$TX/$p"; done
    if IFS= read -r -d '' meta < "$TX/meta"; then die 'NUL byte in journal metadata'; else
        rc=$?; (( rc == 1 )) || die 'Cannot read journal metadata'
    fi
    [[ $meta == *$'\n' && $meta != *$'\r'* ]] || die 'Truncated/noncanonical journal metadata'
    J=()
    while IFS= read -r line; do
        [[ $line == *$'\t'* ]] || die 'Metadata field lacks separator'
        k=${line%%$'\t'*}; v=${line#*$'\t'}
        [[ $v != *$'\t'* ]] || die 'Extra metadata separator'
        case $k in schema|machine|kernel|boot|before_fp|after_fp|before_cc|before_qd|before_al|after_al|inputs) ;; *) die 'Unknown metadata field';; esac
        [[ ! ${J[$k]+present} ]] || die 'Duplicate metadata field'
        J[$k]=$v; count=$((count+1))
    done <<< "${meta%$'\n'}"
    (( count == 11 )) && [[ ${J[schema]} == 1 ]] || die 'Incomplete/unknown journal schema'
    [[ ${J[machine]} == "$(host_id)" ]] || die 'Journal belongs to another machine'
    [[ ${J[before_fp]} == ABSENT || ${J[before_fp]} =~ ^[a-f0-9]{64}$ ]] || die 'Bad before fingerprint'
    [[ ${J[after_fp]} =~ ^[a-f0-9]{64}$ && ${J[inputs]} =~ ^[a-f0-9]{64}$ ]] || die 'Bad metadata digest'
    [[ ${J[before_cc]} =~ ^[A-Za-z0-9_]{1,15}$ && ${J[before_qd]} =~ ^[A-Za-z0-9_]{1,15}$ ]] || die 'Bad prior runtime names'
    [[ ${J[boot]} =~ ^[a-f0-9-]{36}$ && ${J[kernel]} =~ ^[A-Za-z0-9_.+-]+$ ]] || die 'Bad boot/kernel metadata'
    [[ ${J[before_al]} == "$(printf '%s\n' "${J[before_al]}" | normal_list)" && ${J[after_al]} == "$(printf '%s\n' "${J[after_al]}" | normal_list)" ]] || die 'Bad allowed algorithm lists'
    if [[ ${J[before_fp]} == ABSENT ]]; then [[ ! -s $TX/before.conf ]] || die 'Absent-file backup contains data'; else
        [[ ${J[before_fp]} == "$(fingerprint "$TX/before.conf")" ]] || die 'Before snapshot changed'
    fi
    [[ ${J[after_fp]} == "$(fingerprint "$TX/after.conf")" ]] || die 'After snapshot changed'
    read_status >/dev/null
}
prepare_tx() {
    local stage
    if exists "$TX"; then
        load_tx
        [[ $(read_status) == ROLLED_BACK && ${J[boot]} == "$(boot_id)" && ${J[kernel]} == "$(uname -r)" && ${J[inputs]} == "$FOREIGN" && \
           ${J[before_fp]} == "$BEFORE_FP" && ${J[after_fp]} == "$AFTER_FP" && ${J[before_cc]} == "$BEFORE_CC" && \
           ${J[before_qd]} == "$BEFORE_QD" && ${J[before_al]} == "$BEFORE_AL" && ${J[after_al]} == "$AFTER_AL" ]] || die 'One-slot journal cannot overwrite a different baseline; inspect status/rollback'
        set_status PREPARED; return
    fi
    stage=$(mktemp -d "$STATE/.prepare.XXXXXXXX"); STAGING=$stage
    copy_exact "$WORK/before.conf" "$stage/before.conf"
    copy_exact "$WORK/after.conf" "$stage/after.conf"
    {
        printf 'schema\t1\nmachine\t%s\nkernel\t%s\nboot\t%s\n' "$(host_id)" "$(uname -r)" "$(boot_id)"
        printf 'before_fp\t%s\nafter_fp\t%s\n' "$BEFORE_FP" "$AFTER_FP"
        printf 'before_cc\t%s\nbefore_qd\t%s\nbefore_al\t%s\nafter_al\t%s\ninputs\t%s\n' "$BEFORE_CC" "$BEFORE_QD" "$BEFORE_AL" "$AFTER_AL" "$FOREIGN"
    } > "$stage/meta"
    printf 'PREPARED\n' > "$stage/status"
    persist_batch "$stage/before.conf" "$stage/after.conf" "$stage/meta" "$stage/status"
    persist_batch "$stage"
    mv -T -- "$stage" "$TX"
    STAGING=
    persist_batch "$STATE"
}
install_snapshot() {
    local source=$1 expected=$2 tmp
    [[ $(fingerprint "$CONF") == "$expected" ]] || die 'Configuration changed; no overwrite'
    if [[ $source == ABSENT ]]; then
        if exists "$CONF"; then rm -- "$CONF"; persist_batch "${CONF%/*}"; fi
        return
    fi
    tmp=$(mktemp "${CONF%/*}/.aegis-bbr-tmp.XXXXXXXX"); STAGING=$tmp
    copy_exact "$source" "$tmp"
    persist_batch "$tmp"
    [[ $(fingerprint "$CONF") == "$expected" ]] || die 'Configuration changed before rename'
    mv -T -- "$tmp" "$CONF"
    STAGING=
    persist_batch "${CONF%/*}"
    [[ $(fingerprint "$CONF") == "$(fingerprint "$source")" ]] || die 'Installed file differs'
}
write_key() { bounded sysctl -q -w "$1=$2"; }
rollback_impl() {
    load_tx
    local current cc qd al source mid_before mid_after
    current=$(fingerprint "$CONF")
    [[ $current == "${J[before_fp]}" || $current == "${J[after_fp]}" ]] || die 'Rollback conflict: managed file was edited; preserved'
    if (( FILES_ONLY == 0 )); then
        [[ ${J[boot]} == "$(boot_id)" && ${J[kernel]} == "$(uname -r)" ]] || die 'Different boot/kernel: only --files-only is allowed'
        # Recovery does not load new modules or re-run a module plan.
        cc=$(read_key "$CC"); qd=$(read_key "$QD"); al=$(read_allowed)
        [[ $cc == "${J[before_cc]}" || $cc == bbr ]] || die 'Rollback conflict: CC changed externally'
        [[ $qd == "${J[before_qd]}" || $qd == fq ]] || die 'Rollback conflict: qdisc default changed externally'
        # Restoring a deliberately non-allowed old default can temporarily add it.
        mid_before=$(printf '%s %s\n' "${J[before_al]}" "${J[before_cc]}" | normal_list)
        mid_after=$(printf '%s %s\n' "${J[after_al]}" "${J[before_cc]}" | normal_list)
        [[ $al == "${J[before_al]}" || $al == "${J[after_al]}" || $al == "$mid_before" || $al == "$mid_after" ]] || die 'Rollback conflict: allowed algorithms changed externally'
    fi
    if [[ $(read_status) == ROLLED_BACK && $current == "${J[before_fp]}" && $FILES_ONLY == 0 && \
          $cc == "${J[before_cc]}" && $qd == "${J[before_qd]}" && $al == "${J[before_al]}" ]]; then
        say 'NO-OP: baseline file and recorded defaults already restored.'; return
    fi
    set_status ROLLING_BACK
    if [[ $current != "${J[before_fp]}" ]]; then
        source=$TX/before.conf; [[ ${J[before_fp]} != ABSENT ]] || source=ABSENT
        install_snapshot "$source" "$current"
    fi
    if (( FILES_ONLY )); then
        [[ $(fingerprint "$CONF") == "${J[before_fp]}" ]] || die 'File-only rollback verification failed'
        set_status FILES_RESTORED
        say 'FILES RESTORED ONLY: current defaults, sockets, loaded modules and interface qdiscs were NOT restored. Reboot and review.'
        return
    fi
    [[ $(read_key "$CC") == "${J[before_cc]}" ]] || write_key "$CC" "${J[before_cc]}"
    [[ $(read_key "$QD") == "${J[before_qd]}" ]] || write_key "$QD" "${J[before_qd]}"
    # Setting a default CC or loading BBR may expand the allowed set; restore it LAST.
    [[ $(read_allowed) == "${J[before_al]}" ]] || write_key "$AL" "${J[before_al]}"
    [[ $(fingerprint "$CONF") == "${J[before_fp]}" && $(read_key "$CC") == "${J[before_cc]}" && \
       $(read_key "$QD") == "${J[before_qd]}" && $(read_allowed) == "${J[before_al]}" ]] || die 'Rollback verification failed'
    set_status ROLLED_BACK
    say 'RESTORED: managed file and recorded runtime defaults/allowed set. Modules and existing sockets/queues were not undone.'
}
verify_defaults() {
    local c q data
    c=$(read_key "$CC"); q=$(read_key "$QD")
    [[ $c == bbr && $q == fq ]] || { say "NOT VERIFIED: current defaults are $c / $q"; return 3; }
    exists "$CONF" || { say 'NOT VERIFIED: persistent file missing'; return 3; }
    check_file "$CONF"
    data=$(parse_keys "$CONF" yes) || die 'Invalid managed configuration'
    [[ $(awk -F '\t' '$1=="net/core/default_qdisc" {print $2}' <<< "$data") == fq && \
       $(awk -F '\t' '$1=="net/ipv4/tcp_congestion_control" {print $2}' <<< "$data") == bbr ]] || { say 'NOT VERIFIED: persistent values differ'; return 3; }
    foreign_manifest >/dev/null
    say 'DEFAULTS VERIFIED (snapshot): bbr / fq + managed configuration and inspected sysctl precedence.'
    say 'NOT a verdict on interface queues, every socket, reboot persistence, security or throughput.'
}
apply_plan() {
    if exists "$TX"; then
        load_tx
        case $(read_status) in APPLIED|ROLLED_BACK) ;; *) die 'Unfinished/partial transaction; inspect status and rollback';; esac
    fi
    show_plan
    if [[ $BEFORE_FP == "$AFTER_FP" && $BEFORE_CC == bbr && $BEFORE_QD == fq ]]; then
        say 'NO-OP: no snapshot, persistent journal write, modprobe or sysctl write.'
        verify_defaults; return
    fi
    confirm APPLY "$PLAN_ID"
    [[ $BEFORE_FP == "$(fingerprint "$CONF")" && $BEFORE_CC == "$(read_key "$CC")" && \
       $BEFORE_QD == "$(read_key "$QD")" && $BEFORE_AL == "$(read_allowed)" && $FOREIGN == "$(input_stamp)" ]] || die 'Approved inputs changed'
    prepare_tx
    OPEN_TX=1
    set_status APPLYING
    # Kernel support is exercised ONLY after the rollback record is durable.
    bounded modprobe --use-blacklist tcp_bbr
    bounded modprobe --use-blacklist sch_fq
    [[ " $(read_available) " == *' bbr '* ]] || die 'BBR was not registered by this running kernel'
    [[ $BEFORE_FP == "$AFTER_FP" ]] || install_snapshot "$TX/after.conf" "$BEFORE_FP"
    [[ $(read_key "$QD") == fq ]] || write_key "$QD" fq
    [[ $(read_key "$CC") == bbr ]] || write_key "$CC" bbr
    [[ $(read_allowed) == "$AFTER_AL" ]] || die 'Unexpected allowed-algorithm side effect; rollback needs review'
    [[ $(fingerprint "$CONF") == "$AFTER_FP" ]] || die 'Post-apply file mismatch'
    verify_defaults
    set_status APPLIED
    OPEN_TX=0
    say 'APPLIED. No interface reset, connection migration or performance guarantee. Inspect audit and test your workload.'
}
audit() {
    local k rc=0 c
    say "TCP-BBR $VERSION — READ-ONLY OBSERVATIONS (not a successful apply)"
    uname -srmo
    for k in "$CC" "$QD" "$AV" "$AL" kernel.modules_disabled; do
        if command -v sysctl >/dev/null 2>&1; then bounded sysctl "$k" || rc=1; else rc=1; fi
    done
    if [[ -e $CONF && ! -L $CONF && -f $CONF ]]; then
        say "--- $CONF ---"; bounded head -c 65536 -- "$CONF" || rc=1
    elif exists "$CONF"; then say 'Managed pathname is not a regular non-symlink file; not read.'; rc=1
    else say 'Managed configuration not present.'; fi
    if command -v tc >/dev/null 2>&1; then say '--- ACTUAL INTERFACE QDISCS (unchanged) ---'; bounded tc -s qdisc show || rc=1; else say 'tc unavailable'; rc=1; fi
    if command -v ss >/dev/null 2>&1; then
        say '--- LOCAL TCP SOCKETS (may reveal peer addresses; review before sharing) ---'
        bounded ss -tin state established || rc=1
    else say 'ss unavailable'; rc=1; fi
    if command -v modinfo >/dev/null 2>&1; then
        for c in tcp_bbr sch_fq; do
            say "--- module metadata: $c (not loaded by audit) ---"
            bounded modinfo -F filename "$c" || rc=1
        done
    fi
    say 'BBR name does not identify BBRv1/v2/v3. Remote download sender and QUIC CC are not changed.'
    say 'Host TCP defaults can affect host-network workloads; bridge/veth queues and container namespace settings are not managed.'
    return "$rc"
}
cleanup() {
    local rc=$? recovery
    trap - EXIT ERR
    trap '' INT TERM HUP
    if (( OPEN_TX )); then
        say 'Failure/interruption: trying conflict-aware rollback; durable journal is retained.' >&2
        (set -Eeuo pipefail; trap 'exit 2' ERR; rollback_impl) &
        recovery=$!
        if wait "$recovery"; then :; else say 'RECOVERY REQUIRED: automatic rollback failed/refused; inspect status. Do not delete the journal.' >&2; fi
    fi
    if [[ -n $STAGING ]]; then
        case $STAGING in "$STATE"/.prepare.*) rm -rf --one-file-system -- "$STAGING";; "${CONF%/*}"/.aegis-bbr-tmp.*) rm -f -- "$STAGING";; esac
    fi
    if [[ -n $WORK && $WORK == "$RUNROOT"/fh-tcp-bbr.* ]]; then rm -rf --one-file-system -- "$WORK"; fi
    exit "$rc"
}
usage() {
    cat <<'HELP'
Usage: sudo /usr/bin/bash -p -- ./aegis-net-bbr.sh ACTION [OPTIONS]
Actions: audit (default), plan, apply, verify, rollback, status
  --approve SHA256   Approval of the current apply/rollback digest
  --files-only       rollback: restore only managed file, not live values
  --help             Help; no privilege or configuration change
Fedora 44, native/full VM host (not container/WSL/OSTree). Review candidate.
No auto-install, remote fetch, speed test, interface reset, tc write, firewall
change, module removal, BBR upgrade, or immutable file attribute is performed.
HELP
}
rollback_digest() {
    local runtime=not-read
    if (( FILES_ONLY == 0 )); then
        runtime=$(printf '%s\n' "$(read_key "$CC")" "$(read_key "$QD")" "$(read_allowed)" | hash_stream)
    fi
    printf '%s\n' "TCP-BBR ROLLBACK $VERSION" \
        "$(fingerprint "$TX/meta")" "$(fingerprint "$TX/status")" \
        "$(fingerprint "$TX/before.conf")" "$(fingerprint "$TX/after.conf")" \
        "$(fingerprint "$CONF")" "$(boot_id)" "$(uname -r)" "$FILES_ONLY" "$runtime" | hash_stream
}

main() {
    [[ $- == *p* ]] || die 'Use /usr/bin/bash -p -- ./aegis-net-bbr.sh audit'
    if [[ ${1-} != --internal-clean ]]; then
        local self=$0
        [[ $self == /* ]] || self=$PWD/$self
        [[ -f $self && ! -L $self ]] || die 'Entrypoint must be a regular non-symlink file'
        exec -c /usr/bin/bash -p -- "$self" --internal-clean "$@"
    fi
    shift
    local name digest exported_names
    # compgen is a builtin, not a dynamic-loader boundary. Capture its status.
    # --internal-clean is not a secret: a forged marker must still pass this check.
    exported_names=$(compgen -e) || die 'Cannot enumerate exported environment'
    while IFS= read -r name; do
        case $name in PWD|SHLVL|_) ;; *) die "Unexpected exported environment: $name";; esac
    done <<< "$exported_names"
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    if [[ ${1-} == --help || ${1-} == -h ]]; then (( $# == 1 )) || die 'Unexpected arguments after help'; usage; return; fi
    if (( $# )); then ACTION=$1; shift; fi
    case $ACTION in audit|plan|apply|verify|rollback|status) ;; *) die 'Unknown action; see --help';; esac
    while (( $# )); do
        case $1 in
            --approve) (( $# >= 2 )) && [[ -z $APPROVE && $2 =~ ^[a-f0-9]{64}$ ]] || die 'Missing/invalid/duplicate approval'; APPROVE=$2; shift 2;;
            --files-only) (( FILES_ONLY == 0 )) || die 'Duplicate --files-only'; FILES_ONLY=1; shift;;
            *) die "Unknown option: $1";;
        esac
    done
    [[ -z $APPROVE || $ACTION == apply || $ACTION == rollback ]] || die '--approve only supports apply/rollback'
    (( FILES_ONLY == 0 )) || [[ $ACTION == rollback ]] || die '--files-only only supports rollback'
    need timeout
    if [[ $ACTION == audit ]]; then audit; return; fi
    preflight
    case $ACTION in
        status)
            if exists "$TX"; then
                load_tx; say "TRANSACTION=$(read_status)"
                say "RECORDED_BOOT=${J[boot]} CURRENT_BOOT=$(boot_id)"
            else say 'NO JOURNAL'; fi
            ;;
        rollback)
            acquire_lock; exists "$TX" || die 'No rollback journal'; load_tx
            digest=$(rollback_digest)
            say "ROLLBACK_SHA256=$digest | files-only=$FILES_ONLY"
            confirm ROLLBACK "$digest"
            # A human prompt is not a lock on outside configuration/runtime writers.
            [[ $digest == "$(rollback_digest)" ]] || die 'Rollback inputs changed after approval'
            rollback_impl
            ;;
        verify)
            if exists "$TX"; then
                load_tx
                case $(read_status) in APPLIED|ROLLED_BACK) ;; *) die 'Unfinished/partial journal; inspect recovery state';; esac
            fi
            verify_defaults
            ;;
        plan) make_plan; show_plan;;
        apply) acquire_lock; make_plan; apply_plan;;
        *) die 'Internal dispatch error';;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
