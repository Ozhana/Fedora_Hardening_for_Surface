#!/usr/bin/bash -p
# AEGIS Firewall & ClamAV Evidence Reader 0.7.1-review2
# Scope: Read-only restart diagnosis, typed nftables/zone observations,
# ClamAV candidate config and unverified database header review. No exposure attestation.
# No install/start/stop/reload/scan/update or policy mutation.
set -Eeuo pipefail
IFS=$'\n\t'
shopt -s inherit_errexit
umask 077

VERSION='0.7.1-review2'
LIMIT=262144 COMMAND_SECONDS=8 KILL_AFTER=2
AS_KIB=786432 CPU_SECONDS=15 CPU_HARD_SECONDS=17
ROOT_UID=0 ANCHOR='/' PROBLEMS=0 OBSERVATIONS=0
READ_DATA='' READ_RC=0 READ_TRUNCATED=0 READ_BINARY=0 CAPTURED=''
CONF='/etc/firewalld/firewalld.conf'
FWBUS='org.fedoraproject.FirewallD1' FWPATH='/org/fedoraproject/FirewallD1'
FWOWNER='' JSON='' VALUE='' BOOT_INITIAL='' BOOT_FINAL=''
NFT_RULESET='' SS_OUTPUT=''
declare -A STATES=()
declare -A FW_CFG=()
declare -a AV_UNITS=()
declare -a ACTIVE_ZONES=()
CAPTURE_OK=0 DEFAULT_ZONE=''
CLAMD_CONF='/etc/clamd.d/scan.conf' FRESHCLAM_CONF='/etc/freshclam.conf'
DB_FALLBACK='/var/lib/clamav' HEADER_MAX_AGE=259200
CLAMD_DB='' FRESHCLAM_DB='' HEADER_VERSION='' HEADER_SIGS='' HEADER_EPOCH=''
DB_META='' DB_UID='' DB_SIZE='' DB_DIR_META=''
declare -a AV_DB_DIRS=() AV_MULTI=()
declare -A AV_CFG=()

say() { printf '%s\n' "$*"; }
die() { printf 'STOP: %s\n' "$*" >&2; exit 2; }
warn() { printf 'OBSERVATION_WARNING: %s\n' "$*"; PROBLEMS=$((PROBLEMS+1)); }
need() { command -v "$1" >/dev/null 2>&1 || die "Missing read-only dependency: $1"; }
section() { printf '\n=== %s ===\n' "$1"; }
emit() { LC_ALL=C sed -n 'l 0' | LC_ALL=C sed 's/^/| /'; }

bounded_cmd() { timeout --signal=TERM --kill-after="${KILL_AFTER}s" "${COMMAND_SECONDS}s" "$@"; }

read_bounded() {
    local maximum=$1 data rc=0; shift
    READ_DATA='' READ_RC=0 READ_TRUNCATED=0 READ_BINARY=0
    [[ $maximum =~ ^[1-9][0-9]{0,8}$ ]] || die 'Invalid byte bound'
    if data=$(
        set +e
        bounded_cmd "$@" 2>&1 | head -c "$((maximum+1))" | tr '\000' '\001'
        pipeline_rc=$?
        printf '.'
        exit "$pipeline_rc"
    ); then :; else rc=$?; fi
    if [[ $data != *. ]]; then READ_RC=2; return 0; fi
    data=${data%.}
    if (( ${#data} > maximum )); then READ_TRUNCATED=1; fi
    if [[ $data == *$'\001'* ]]; then READ_BINARY=1; fi
    READ_RC=$rc
    if (( READ_TRUNCATED || READ_BINARY )); then
        (( READ_RC != 0 )) || READ_RC=3
        return 0
    fi
    READ_DATA=$data
}

limit_pair() {
    local flag=$1 soft_cap=$2 hard_cap=$3 soft hard new_soft new_hard
    soft=$(ulimit -S -"$flag") || die 'Cannot inspect soft resource limit'
    hard=$(ulimit -H -"$flag") || die 'Cannot inspect hard resource limit'
    [[ $soft == unlimited || $soft =~ ^[0-9]+$ ]] || die 'Invalid soft limit'
    [[ $hard == unlimited || $hard =~ ^[0-9]+$ ]] || die 'Invalid hard limit'
    new_hard=$hard_cap
    if [[ $hard != unlimited ]] && (( hard < new_hard )); then new_hard=$hard; fi
    new_soft=$soft_cap
    if [[ $soft != unlimited ]] && (( soft < new_soft )); then new_soft=$soft; fi
    if (( new_hard < new_soft )); then new_soft=$new_hard; fi
    ulimit -S -"$flag" "$new_soft" || die 'Cannot lower soft resource limit'
    ulimit -H -"$flag" "$new_hard" || die 'Cannot lower hard resource limit'
    [[ $(ulimit -S -"$flag") == "$new_soft" && $(ulimit -H -"$flag") == "$new_hard" ]] || die 'Resource limit verification failed'
}

resource_limits() {
    limit_pair v "$AS_KIB" "$AS_KIB"
    limit_pair t "$CPU_SECONDS" "$CPU_HARD_SECONDS"
    limit_pair c 0 0
}

# Batched path metadata; no measured thermal claim.
metadata_stat() {
    # One trusted numeric stat for the entire path; preserve a wall-time budget.
    LC_ALL=C /usr/bin/timeout --signal=TERM --kill-after="${KILL_AFTER}s" \
        "${COMMAND_SECONDS}s" /usr/bin/stat -c '%u %g %f %h %s' -- "$@" 2>/dev/null
}

checked_path() {
    local p=$1 kind=$2 cur=$ANCHOR part data line uid gid raw links size m i=0
    local -a parts=() paths=("$ANCHOR") records=()
    META_UID='' META_GID='' META_MODE=''
    [[ $kind == directory || $kind == file ]] || return 1
    [[ $p == /* && ${#p} -le 4096 && ! $p =~ [[:cntrl:]] ]] || return 1
    [[ $ANCHOR == / || $p == "$ANCHOR" || $p == "$ANCHOR/"* ]] || return 1
    IFS=/ read -r -a parts <<< "${p#"$ANCHOR"}"
    for part in "${parts[@]}"; do
        [[ -n $part ]] || continue
        [[ $part != . && $part != .. ]] || return 1
        cur=${cur%/}/$part
        paths+=("$cur")
        (( ${#paths[@]} <= 128 )) || return 1
    done
    data=$(metadata_stat "${paths[@]}") || return 1
    (( ${#data} <= ${#paths[@]} * 100 )) || return 1
    mapfile -t records <<< "$data"
    (( ${#records[@]} == ${#paths[@]} )) || return 1
    for line in "${records[@]}"; do
        [[ $line =~ ^([0-9]{1,10})\ ([0-9]{1,10})\ ([0-9a-fA-F]{4,6})\ ([0-9]{1,10})\ ([0-9]{1,19})$ ]] || return 1
        uid=${BASH_REMATCH[1]} gid=${BASH_REMATCH[2]} raw=${BASH_REMATCH[3]}
        links=${BASH_REMATCH[4]} size=${BASH_REMATCH[5]}
        [[ $uid == "$ROOT_UID" ]] || return 1
        m=$((16#$raw))
        if [[ $kind == file ]] && (( i == ${#paths[@]} - 1 )); then
            (( (m & 0170000) == 0100000 && (m & 07022) == 0 )) || return 1
            [[ $links == 1 && $size =~ ^[0-9]{1,9}$ ]] || return 1
            (( 10#$size <= LIMIT )) || return 1
            META_UID=$uid META_GID=$gid META_MODE=$m
        else
            (( (m & 0170000) == 0040000 && (m & 0022) == 0 )) || return 1
        fi
        i=$((i+1))
    done
    return 0
}

check_dir() { checked_path "$1" directory; }
check_file() { checked_path "$1" file; }

cleanup() {
    local rc=$?
    trap - EXIT ERR INT TERM HUP PIPE XCPU
    if (( rc != 0 && rc != 3 )); then
        printf 'Audit interrupted/failed (exit %d); any report may be incomplete.\n' "$rc" >&2
    fi
    exit "$rc"
}

install_traps() {
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    trap 'exit 141' PIPE
    trap 'exit 152' XCPU
}

capture() {
    local label=$1; shift
    section "$label"; CAPTURED=''; CAPTURE_OK=0; OBSERVATIONS=$((OBSERVATIONS+1))
    if ! command -v "$1" >/dev/null 2>&1; then warn "Missing tool: $1"; return 0; fi
    read_bounded "$LIMIT" "$@"
    if (( READ_TRUNCATED || READ_BINARY )); then
        warn "Output omitted (truncated=$READ_TRUNCATED binary=$READ_BINARY)"; return 0
    fi
    printf '%s' "$READ_DATA" | emit
    if (( READ_RC != 0 )); then
        warn "Command exit=$READ_RC; displayed text is diagnostic, not success"; return 0
    fi
    CAPTURED=$READ_DATA; CAPTURE_OK=1
}

read_protected() {
    local path=$1 optional=${2:-no}
    CAPTURED=''
    section "On-disk file: $path (not proof of loaded state)"
    if [[ ! -e $path && ! -L $path && $optional == yes ]]; then say 'ABSENT (optional)'; return 0; fi
    if ! check_file "$path"; then warn "Unsafe/missing/oversized file: $path; contents omitted"; return 0; fi
    read_bounded "$LIMIT" head -c "$((LIMIT+1))" -- "$path"
    if (( READ_RC != 0 )); then warn "Protected file read failed/changed: $path"; return 0; fi
    CAPTURED=$READ_DATA
    printf '%s' "$CAPTURED" | emit
}

# firewalld.conf dosyasını çalıştırmadan (source etmeden) ayrıştırır ve tehlikeli ayarları yakalar.
parse_firewalld_conf() {
    local input=$1 line k v
    local -A parsed=()
    FW_CFG=()
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line != *$'\r'* ]] || return 1
        [[ $line =~ ^[[:space:]]*($|#) ]] && continue
        [[ $line =~ ^[[:space:]]*([A-Za-z][A-Za-z0-9_]*)[[:space:]]*=[[:space:]]*(.*)$ ]] || return 1
        k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
        v="${v%"${v##*[!$' \t']}"}"
        [[ -n $v && ! ${parsed[$k]+x} ]] || return 1
        parsed[$k]=$v
    done <<< "$input"
    for k in "${!parsed[@]}"; do FW_CFG[$k]=${parsed[$k]}; done
    section 'Explicit firewalld disk settings; not proof of loaded backend'
    for k in FirewallBackend FlushAllOnReload CleanupOnExit LogDenied StrictForwardPorts NftablesTableOwner; do
        if [[ ${FW_CFG[$k]+x} ]]; then printf 'DISK_CONFIG %s=%s\n' "$k" "${FW_CFG[$k]}" | emit
        else printf 'DISK_CONFIG %s=UNSPECIFIED (no local default inferred)\n' "$k"; fi
    done
    [[ ${FW_CFG[LogDenied]-} != all ]] || warn 'LOG_VOLUME_REVIEW: LogDenied=all; measure journal volume, not assumed SSD wear'
    say 'FlushAllOnReload concerns firewalld runtime configuration; it is not proof that unrelated tables are globally flushed.'
    say 'CleanupOnExit=no may intentionally retain rules. Inspect shutdown intent and actual kernel state; no automatic change.'
    return 0
}

unit_name_ok() { [[ $1 =~ ^[A-Za-z0-9_.@:-]{1,200}\.service$ ]]; }
unit_property() {
    local text=$1 key=$2 line count=0
    VALUE=''
    while IFS= read -r line; do
        if [[ $line == "$key="* ]]; then VALUE=${line#*=}; count=$((count+1)); fi
    done <<< "$text"
    (( count == 1 ))
}
has_word() { [[ " $1 " == *" $2 "* ]]; }

unit_snapshot() {
    local unit=$1
    unit_name_ok "$unit" || die 'Invalid unit name'
    capture "Unit state: $unit" systemctl --system --no-pager show "$unit" \
        -p Id -p LoadState -p ActiveState -p SubState -p Type -p RemainAfterExit \
        -p Result -p ExecMainCode -p ExecMainStatus -p MainPID -p InvocationID \
        -p ExecMainStartTimestamp -p ExecMainExitTimestamp -p NRestarts \
        -p UnitFileState -p FragmentPath -p DropInPaths -p NeedDaemonReload \
        -p After -p Before -p Wants -p Requires -p Conflicts -p PartOf \
        -p ExecStart -p ExecReload -p Restart -p TimeoutStartUSec -p TimeoutStopUSec \
        -p MemoryCurrent -p MemoryPeak -p MemoryMax -p LimitAS -p LimitCPU \
        -p CapabilityBoundingSet -p ProtectSystem -p ReadWritePaths -p User -p Group -p DynamicUser
    STATES[$unit]=$CAPTURED
}

unit_findings() {
    local unit text load active sub result code after before docker_after
    for unit in firewalld.service aegis-firewall-lockdown.service; do
        text=${STATES[$unit]-}
        if [[ -z $text ]]; then warn "UNIT_UNKNOWN: $unit observation unavailable"; continue; fi
        if ! unit_property "$text" LoadState; then warn "UNIT_SCHEMA: $unit missing/duplicate LoadState"; continue; fi
        load=$VALUE
        if [[ $load == not-found && $unit == aegis-firewall-lockdown.service ]]; then
            say 'LEGACY_UNIT_ABSENT: no installed unit under the inspected name.'; continue
        fi
        if ! unit_property "$text" ActiveState; then warn "UNIT_SCHEMA: $unit ActiveState"; continue; fi
        active=$VALUE
        if ! unit_property "$text" SubState; then warn "UNIT_SCHEMA: $unit SubState"; continue; fi
        sub=$VALUE
        if ! unit_property "$text" Result; then warn "UNIT_SCHEMA: $unit Result"; continue; fi
        result=$VALUE
        if [[ ! $load =~ ^[a-z-]{1,48}$ || ! $active =~ ^[a-z-]{1,48}$ || ! $sub =~ ^[a-z-]{1,48}$ || ! $result =~ ^[a-z-]{1,48}$ ]]; then
            warn 'Noncanonical unit state token; not interpreted'; continue
        fi
        if [[ $unit == firewalld.service && ( $load != loaded || $active != active || $sub != running ) ]]; then
            warn "FIREWALLD_NOT_RUNNING: load=$load active=$active sub=$sub; packet state must be inspected separately"
        fi
        [[ $result == success ]] || warn "UNIT_RESULT: $unit result=$result; inspect its own boot log"
        if [[ $unit == aegis-firewall-lockdown.service && $active == active && $sub == exited ]]; then
            say 'LEGACY_ONESHOT_COMPLETED: active(exited) is expected for RemainAfterExit=yes, NOT a packet filtering test.'
        fi
        if unit_property "$text" ExecMainCode && [[ $VALUE == 1 ]]; then
            if unit_property "$text" ExecMainStatus; then
                code=$VALUE
                case $code in
                    203) warn "EXEC_FAILURE: $unit: inspect executable path/mode, interpreter, SELinux and fapolicyd denials";;
                    226) warn "NAMESPACE_FAILURE: $unit: inspect sandbox/mount paths; do not blindly relax protections";;
                esac
            fi
        fi
    done
    text=${STATES[aegis-firewall-lockdown.service]-}
    after='' before='' docker_after=''
    if unit_property "$text" After; then after=$VALUE; fi
    if unit_property "$text" Before; then before=$VALUE; fi
    if unit_property "${STATES[docker.service]-}" After; then docker_after=$VALUE; fi
    if has_word "$after" docker.service && has_word "$before" network-online.target && has_word "$docker_after" network-online.target; then
        warn 'ORDERING_CYCLE_CANDIDATE: network-online -> docker -> legacy -> network-online when these jobs share a transaction'
    fi
    say 'After= orders scheduled jobs; it does not subscribe a oneshot to every subsequent restart.'
    say 'Neither MainPID nor active(exited) proves correct INPUT/OUTPUT/FORWARD rules.'
}

# Explicit read-only method allowlist. Pin unique bus name; never activate firewalld.
bus_read() {
    local destination=$1 interface=$2 method=$3; shift 3
    local path=$FWPATH
    JSON=''
    case "$destination:$interface:$method:$#" in
        org.freedesktop.DBus:org.freedesktop.DBus:GetNameOwner:2)
            [[ $1 == s && $2 == "$FWBUS" ]] || die 'Unexpected name-owner query'
            path=/org/freedesktop/DBus;;
        *)
            [[ $destination =~ ^:[0-9]+\.[0-9]+$ ]] || die 'Unpinned firewall read'
            case "$interface:$method:$#" in
                org.fedoraproject.FirewallD1:getDefaultZone:0|\
                org.fedoraproject.FirewallD1:getLogDenied:0|\
                org.fedoraproject.FirewallD1:queryPanicMode:0|\
                org.fedoraproject.FirewallD1.zone:getActiveZones:0) ;;
                org.fedoraproject.FirewallD1.zone:getZoneSettings2:2)
                    [[ $1 == s && $2 =~ ^[A-Za-z0-9_-]{1,64}$ ]] || die 'Invalid zone name argument';;
                *) die 'Unknown or mutating D-Bus method refused';;
            esac;;
    esac
    OBSERVATIONS=$((OBSERVATIONS+1))
    if ! command -v busctl >/dev/null 2>&1; then warn 'busctl unavailable'; return 1; fi
    read_bounded "$LIMIT" busctl --system --no-pager --auto-start=no \
        --allow-interactive-authorization=no --timeout=6s --json=short \
        call "$destination" "$path" "$interface" "$method" "$@"
    if (( READ_RC != 0 )); then
        if (( !READ_TRUNCATED && !READ_BINARY )); then printf '%s' "$READ_DATA" | emit; fi
        warn "DBUS_UNAVAILABLE: $method exit=$READ_RC; no daemon started"; return 1
    fi
    if ! printf '%s' "$READ_DATA" | jq -e -s 'length==1 and (.[0]|type)=="object"' >/dev/null; then
        warn 'Malformed or multiple bus messages'; return 1
    fi
    JSON=$READ_DATA
}

resolve_fw_owner() {
    FWOWNER=''
    bus_read org.freedesktop.DBus org.freedesktop.DBus GetNameOwner s "$FWBUS" || return 1
    if ! FWOWNER=$(printf '%s' "$JSON" | jq -er 'select(.type=="s" and (.data|type)=="array" and (.data|length)==1) | .data[0] | select(type=="string")'); then
        warn 'Invalid firewalld bus owner response'; FWOWNER=''; return 1
    fi
    [[ $FWOWNER =~ ^:[0-9]+\.[0-9]+$ ]] || { warn 'Invalid unique owner'; FWOWNER=''; return 1; }
}

active_zone_names() {
    # Empty dictionary is valid. No bindings != no default-zone policy.
    jq -er '
      if .type=="a{sa{sas}}" and (.data|type)=="array" and (.data|length)==1
        and (.data[0]|type)=="object" and (.data[0]|length)<=32
        and all(.data[0]|to_entries[]; (.key|test("^[A-Za-z0-9_-]{1,64}$"))
          and (.value|type)=="object"
          and all(.value[]; type=="array" and length<=128
            and all(.[]; type=="string" and length<=256 and (test("[\\u0000-\\u001f\\u007f]")|not))))
      then .data[0]|keys|join("\n") else error("zone binding schema/bound") end'
}

zone_summary() {
    # Retain all typed fields, including rich_rules/protocols/forward/priorities.
    # Never manufacture []/false for missing or incorrectly typed properties.
    jq -e '
      if .type=="a{sv}" and (.data|type)=="array" and (.data|length)==1
         and (.data[0]|type)=="object"
         and all(.data[0][]; type=="object" and (.type|type)=="string" and has("data"))
      then {scope:"runtime zone settings, NOT remote reachability; missing fields remain missing",
            typed_fields:.data[0]}
      else error("zone settings schema") end'
}

firewall_observations() {
    local owner method iface scalar z zlist='' default='' got_zones=0 present=0 summary
    local -a inspect=()
    ACTIVE_ZONES=(); DEFAULT_ZONE=''
    section 'Current firewalld runtime state (pinned D-Bus)'
    if ! resolve_fw_owner; then return 0; fi
    owner=$FWOWNER
    for method in getDefaultZone getLogDenied queryPanicMode getActiveZones; do
        iface=$FWBUS; [[ $method != getActiveZones ]] || iface=$FWBUS.zone
        section "Pinned firewalld: $method"
        if bus_read "$owner" "$iface" "$method"; then
            printf '%s' "$JSON" | jq . | emit
            case $method in
                getDefaultZone|getLogDenied)
                    if scalar=$(printf '%s' "$JSON" | jq -er 'select(.type=="s" and (.data|type)=="array" and (.data|length)==1) | .data[0] | select(type=="string" and test("^[A-Za-z0-9_-]{1,64}$"))'); then
                        if [[ $method == getDefaultZone ]]; then default=$scalar; DEFAULT_ZONE=$scalar; fi
                        if [[ $method == getLogDenied && $scalar == all ]]; then warn 'LOG_VOLUME_REVIEW: runtime LogDenied=all; no measured SSD-wear conclusion'; fi
                    else warn 'Unexpected scalar state response'; fi;;
                queryPanicMode)
                    if scalar=$(printf '%s' "$JSON" | jq -er 'select(.type=="b" and (.data|type)=="array" and (.data|length)==1 and (.data[0]|type)=="boolean") | .data[0] | tostring'); then
                        [[ $scalar != true ]] || warn 'PANIC_MODE_REPORTED: daemon reports panic; independent packet test not performed'
                    else warn 'Unexpected panic response'; fi;;
                getActiveZones)
                    if zlist=$(printf '%s' "$JSON" | active_zone_names); then
                        got_zones=1
                        if [[ -n $zlist ]]; then mapfile -t ACTIVE_ZONES <<< "$zlist"; fi
                    else warn 'ZONE_BINDINGS_UNKNOWN: schema, names or 32-zone bound failed'; fi;;
            esac
        fi
    done
    if (( got_zones && ${#ACTIVE_ZONES[@]} == 0 )); then
        say 'NO_EXPLICIT_ACTIVE_BINDINGS: default-zone policy may still apply; not an unprotected-host finding.'
    fi
    inspect=("${ACTIVE_ZONES[@]}")
    if [[ -n $default ]]; then
        for z in "${inspect[@]}"; do [[ $z != "$default" ]] || present=1; done
        (( present )) || inspect+=("$default")
    fi
    for z in "${inspect[@]}"; do
        section "Runtime zone fields: $z (not effective exposure proof)"
        if bus_read "$owner" "$FWBUS.zone" getZoneSettings2 s "$z"; then
            if summary=$(printf '%s' "$JSON" | zone_summary); then printf '%s\n' "$summary" | emit
            else warn 'ZONE_SETTINGS_UNKNOWN: no safe defaults substituted'; fi
        fi
    done
    if resolve_fw_owner; then
        [[ $owner == "$FWOWNER" ]] || warn 'FIREWALLD_RESTARTED_DURING_READ: owner changed'
    else warn 'FIREWALLD_DISAPPEARED_DURING_READ'; fi
    say 'Default/zone data is sequential; policies, direct rules, routing and other hooks affect packet behavior.'
}

# Typed kernel observations; comments cannot masquerade as table objects.
nft_summary() {
    jq -e -s '
      if length!=1 or (.[0]|type)!="object" or (.[0].nftables|type)!="array"
        or (all(.[0].nftables[]; type=="object" and length==1)|not)
      then error("nft JSON envelope") else .[0].nftables end |
      if all(.[] | select(has("table")); (.table|type)=="object"
             and (.table.family|type)=="string" and (.table.name|type)=="string")
         and all(.[] | select(has("chain")); (.chain|type)=="object"
             and (.chain.family|type)=="string" and (.chain.table|type)=="string" and (.chain.name|type)=="string"
             and (if .chain|has("hook") then (.chain.hook|type)=="string" and (.chain.type|type)=="string" else true end))
      then . else error("nft table/chain schema") end |
      {objects: ([.[]|select(has("metainfo")|not)]|length),
       tables:[.[]|select(has("table"))|.table|{family,name}],
       base_chains:[.[]|select(has("chain"))|.chain|select(has("hook"))|{family,table,name,type,hook,prio,policy}],
       firewalld_inet_tables:([.[]|select(has("table"))|.table|select(.family=="inet" and .name=="firewalld")]|length),
       firewalld_inet_base_chains:([.[]|select(has("chain"))|.chain|select(.family=="inet" and .table=="firewalld" and has("hook"))]|length),
       docker_named_tables:[.[]|select(has("table"))|.table|select(.name=="docker-bridges")|{family,name}],
       docker_named_chains:[.[]|select(has("chain"))|.chain|select(.name|test("^DOCKER($|-)"))|{family,table,name}],
       scope:"names/hooks observed in host namespace; not ownership, path evaluation or reachability verification"}'
}

socket_summary() {
    # The chosen ss command includes Netid; column 5 is the local endpoint.
    awk '
      NF==0 {next}
      ($1!="tcp" && $1!="udp") || NF!=6 || $3!~/^[0-9]+$/ || $4!~/^[0-9]+$/ {bad=1;next}
      {n++; a=$5; if(a~/^(0[.]0[.]0[.]0:|\[::\]:|:::|\*:)/) {c++; lines=lines $1 " " a "\n"}}
      END {if(bad) exit 2; print "SOCKET_ROWS=" n+0; print "WILDCARD_LISTENERS_COUNT=" c+0; printf "%s",lines}'
}

kernel_firewall_observations() {
    local fw_active='' summary n tables chains sockets nft_ok=0 ss_ok=0
    NFT_RULESET='' SS_OUTPUT=''
    capture 'Current numeric host rules as JSON (no flush, no load)' nft -j -nn list ruleset
    NFT_RULESET=$CAPTURED; nft_ok=$CAPTURE_OK
    capture 'Current listening TCP/UDP endpoints (not remote reachability)' ss -H -lntu
    SS_OUTPUT=$CAPTURED; ss_ok=$CAPTURE_OK
    section 'Daemon and kernel observations; no split-brain or bypass conclusion from names alone'
    if unit_property "${STATES[firewalld.service]-}" ActiveState; then fw_active=$VALUE; fi
    if (( !nft_ok )); then
        warn 'KERNEL_RULESET_UNKNOWN: nft failed/missing/over bound; this is NOT a successfully read empty ruleset'
    elif summary=$(printf '%s' "$NFT_RULESET" | nft_summary); then
        printf '%s\n' "$summary" | emit
        n=$(printf '%s' "$summary" | jq -r .objects)
        tables=$(printf '%s' "$summary" | jq -r .firewalld_inet_tables)
        chains=$(printf '%s' "$summary" | jq -r .firewalld_inet_base_chains)
        if (( n == 0 )); then warn 'NO_NFT_OBJECTS_OBSERVED: successful empty sample; legacy iptables/XDP/other namespaces not examined'; fi
        if (( tables == 0 )); then
            say 'NO_NAMED_INET_FIREWALLD_TABLE: correlate loaded backend, family and version; not proof the host is unprotected.'
        elif (( chains == 0 )); then
            warn 'NAMED_TABLE_WITHOUT_BASE_HOOKS: table name alone does not establish packet filtering'
        else say 'FIREWALLD_NAMED_HOOKS_OBSERVED: names and hooks are not a behavior test.'; fi
        printf 'DAEMON_ACTIVE_TOKEN=%s\n' "${fw_active:-UNKNOWN}" | emit
    else warn 'KERNEL_RULESET_UNKNOWN: nft JSON schema invalid; no text-match fallback'; fi
    say 'Docker iptables and native nftables backends differ. DOCKER-USER is not mandatory for the native nftables backend.'
    say 'Container DNAT/FORWARD and host INPUT are separate paths; no Docker API, publish-port or bypass test was performed.'
    if (( !ss_ok )); then warn 'LISTENERS_UNKNOWN: ss observation failed; count is not zero'
    elif sockets=$(printf '%s' "$SS_OUTPUT" | socket_summary); then
        printf '%s\n' "$sockets" | emit
        say 'Wildcard bindings are local endpoints, not proven remote exposure or attribution to clamd.'
    else warn 'LISTENERS_UNKNOWN: unsupported ss layout; no guessed column count'; fi
}

journal_summary() {
    jq -e -s '
      if all(.[]; type=="object" and (.MESSAGE|type)=="string") then
        {sample_records:length,
         categories:{
          ordering_cycle:[.[]|select(.MESSAGE|test("ordering cycle|cyclic ordering";"i"))]|length,
          deprecated_lockdown:[.[]|select(.MESSAGE|test("lockdown feature.*(deprecated|removed)";"i"))]|length,
          memory_kill:[.[]|select(.MESSAGE|test("out of memory|oom-kill|oom killer|killed process";"i"))]|length,
          startup_failure:[.[]|select(.MESSAGE|test("failed at step|failed to start|start-limit-hit|timed out";"i"))]|length,
          antivirus_database:[.[]|select(.MESSAGE|test("(database|signature).*(missing|fail|error)|no supported database";"i"))]|length},
         scope:"bounded log messages; hints, not root cause or distinct-incident counts",
         records:map({boot:._BOOT_ID,monotonic:.__MONOTONIC_TIMESTAMP,time:.__REALTIME_TIMESTAMP,unit:._SYSTEMD_UNIT,message:.MESSAGE})}
      else error("Unexpected journal schema; counts unknown") end'
}

journal_sample() {
    local boot=$1 category=$2 summary n
    local -a options=()
    case $boot in 0|-1) ;; *) die 'Invalid boot scope';; esac
    case $category in
        services) options=(-u aegis-firewall-lockdown.service -u firewalld.service -u docker.service -u 'clam*.service' -u '*freshclam*.service');;
        kernel) options=(-k --grep='oom|out of memory|killed process|nf_tables|netfilter|avc:');;
        manager) options=(_PID=1 --grep='ordering cycle|cyclic ordering|aegis-firewall-lockdown|firewalld|clam|freshclam');;
        *) die 'Invalid journal scope';;
    esac
    section "Boot $boot / $category messages; last 201 matching records at most"
    OBSERVATIONS=$((OBSERVATIONS+1))
    if ! command -v journalctl >/dev/null 2>&1; then warn 'journalctl missing'; return 0; fi
    read_bounded "$LIMIT" journalctl --system --no-pager --quiet -b "$boot" -n 201 -o json \
        --output-fields=MESSAGE,_BOOT_ID,__MONOTONIC_TIMESTAMP,__REALTIME_TIMESTAMP,_SYSTEMD_UNIT "${options[@]}"
    if (( READ_RC != 0 )); then
        if (( !READ_TRUNCATED && !READ_BINARY )); then printf '%s' "$READ_DATA" | emit; fi
        warn "JOURNAL_UNAVAILABLE_OR_NO_MATCH: boot=$boot group=$category exit=$READ_RC; no clean-state inference"; return 0
    fi
    if ! summary=$(printf '%s' "$READ_DATA" | journal_summary); then warn 'Journal parse failed: counts UNKNOWN'; return 0; fi
    n=$(printf '%s' "$summary" | jq -r .sample_records)
    (( n < 201 )) || warn 'Journal entry limit reached; boot history incomplete'
    printf '%s\n' "$summary" | emit
}

discover_av_units() {
    local mode names='' line unit rest
    local -A seen=()
    AV_UNITS=()
    for mode in list-unit-files list-units; do
        read_bounded 16384 systemctl --system --no-pager --no-legend --plain --all \
            --type=service "$mode" 'clam*.service' '*freshclam*.service'
        if (( READ_RC != 0 )); then warn "AV_UNIT_DISCOVERY_INCOMPLETE: $mode"; continue; fi
        names+=$'\n'$READ_DATA
    done
    while IFS= read -r line; do
        IFS=$' \t' read -r unit rest <<< "$line"
        [[ -n $unit ]] || continue
        unit_name_ok "$unit" || { warn 'Malformed AV unit name omitted'; continue; }
        [[ $unit == clam*.service || $unit == *freshclam*.service ]] || { warn 'Out-of-scope AV unit omitted'; continue; }
        [[ $unit != *@.service ]] || continue
        [[ ! ${seen[$unit]+x} ]] || continue
        seen[$unit]=1; AV_UNITS+=("$unit")
        if (( ${#AV_UNITS[@]} > 16 )); then warn 'AV unit limit reached; list omitted'; AV_UNITS=(); return 0; fi
    done <<< "$names"
    return 0
}

# Candidate configuration reading; findings do not enforce any protection.
load_clam_config() {
    # Unlike read_protected(), NEVER echo a raw ClamAV config or read error text.
    # freshclam.conf can contain proxy credentials and credential-bearing URLs.
    local path=$1
    CAPTURED=''; CAPTURE_OK=0
    if ! check_file "$path"; then warn 'CLAM_CONFIG_UNREADABLE: unsafe/missing/oversized candidate; no raw content displayed'; return 1; fi
    read_bounded "$LIMIT" head -c "$((LIMIT+1))" -- "$path"
    if (( READ_RC != 0 )); then warn 'CLAM_CONFIG_UNREADABLE: read failed/changed; content and diagnostics omitted'; return 1; fi
    CAPTURED=$READ_DATA; CAPTURE_OK=1
}

clam_config_fields() {
    # Limited, non-executing reader; not a replacement for the native config parser.
    # Omit all unselected values, not only known password option names.
    local text=$1 kind=$2 line k v count=0 omitted=0
    local -A parsed=()
    local -a multi=()
    AV_CFG=(); AV_MULTI=()
    [[ $kind == clamd || $kind == freshclam ]] || return 1
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line != *$'\r'* && ${#line} -le 16384 ]] || return 1
        [[ $line =~ ^[[:space:]]*($|#) ]] && continue
        [[ $line =~ ^[[:space:]]*([A-Za-z][A-Za-z0-9]*)([[:space:]]+(.*))?$ ]] || return 1
        k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[3]-}
        v="${v%"${v##*[!$' \t']}"}"
        count=$((count+1)); (( count <= 1024 )) || return 1
        case $k in
            User|DatabaseOwner|LocalSocket|LocalSocketMode|LocalSocketGroup|TCPSocket|TCPAddr|ConcurrentDatabaseReload|DatabaseDirectory|MaxScanSize|MaxFileSize|MaxRecursion|MaxFiles|OnAccessIncludePath|OnAccessMountPath|OnAccessExcludeUname|OnAccessExcludeUID|OnAccessPrevention|TestDatabases|Checks|Example) ;;
            *) omitted=$((omitted+1)); continue;;
        esac
        if [[ $k == Example ]]; then [[ -z $v ]] || return 1
        else [[ -n $v && ${#v} -le 4096 && ! $v =~ [[:cntrl:]] ]] || return 1; fi
        case $k in
            TCPAddr|OnAccessIncludePath|OnAccessMountPath|OnAccessExcludeUname|OnAccessExcludeUID)
                (( ${#multi[@]} < 64 )) || return 1
                multi+=("$k=$v");;
            *) [[ ! ${parsed[$k]+x} ]] || return 1; parsed[$k]=$v;;
        esac
    done <<< "$text"
    for k in "${!parsed[@]}"; do AV_CFG[$k]=${parsed[$k]}; done
    AV_MULTI=("${multi[@]}")
    printf 'UNSELECTED_DIRECTIVES_OMITTED=%s (values never emitted)\n' "$omitted"
    for k in Example User DatabaseOwner LocalSocket LocalSocketMode LocalSocketGroup TCPSocket ConcurrentDatabaseReload DatabaseDirectory MaxScanSize MaxFileSize MaxRecursion MaxFiles OnAccessPrevention TestDatabases Checks; do
        if [[ ${AV_CFG[$k]+x} ]]; then printf 'EXPLICIT_%s %s=%s\n' "$kind" "$k" "${AV_CFG[$k]}" | emit; fi
    done
    for line in "${AV_MULTI[@]}"; do printf 'EXPLICIT_%s %s\n' "$kind" "$line" | emit; done
    [[ ! ${AV_CFG[Example]+x} ]] || warn 'EXAMPLE_DIRECTIVE: this candidate would be rejected if used by the native daemon; file-in-use not established'
    if [[ $kind == clamd ]]; then
        [[ ${AV_CFG[User]-} != root ]] || warn 'PRIVILEGE_REVIEW: candidate User=root; actual running credentials are not inferred from this file'
        if [[ ${AV_CFG[TCPSocket]+x} ]]; then
            warn 'TCP_CONFIGURATION_REVIEW: TCPSocket declared; correlate address, running listener, authorization boundary and routing. No exposure proof.'
        elif [[ ${AV_MULTI[*]-} == *TCPAddr=* ]]; then
            say 'TCPADDR_WITHOUT_EXPLICIT_PORT: address declaration alone does not prove a listener.'
        fi
        if [[ ${AV_CFG[ConcurrentDatabaseReload]+x} ]]; then
            say 'RELOAD_TRADEOFF: concurrent reload may temporarily retain old/new engines; disabling it may pause scans. Peak RAM unmeasured.'
        else say 'RELOAD_SETTING_UNSPECIFIED: do not infer disabled; compiled default and loaded config need verification.'; fi
        if [[ ${AV_MULTI[*]-} == *OnAccess* || ${AV_CFG[OnAccessPrevention]+x} ]]; then
            say 'ON_ACCESS_SCOPE_REVIEW: config declaration alone proves neither an active scanner nor a fanotify collision.'
        fi
    fi
    return 0
}

candidate_db_path() {
    local p=$1 component
    local -a parts=()
    [[ $p == /* && $p != / && ${#p} -le 4096 && ! $p =~ [[:cntrl:]] ]] || return 1
    [[ $p != *'"'* && $p != *"'"* ]] || return 1
    IFS=/ read -r -a parts <<< "$p"
    for component in "${parts[@]}"; do [[ $component != . && $component != .. ]] || return 1; done
    return 0
}

clamav_config_audit() {
    local cfg kind db line present old
    CLAMD_DB=''; FRESHCLAM_DB=''; AV_DB_DIRS=()
    for kind in clamd freshclam; do
        if [[ $kind == clamd ]]; then cfg=$CLAMD_CONF; else cfg=$FRESHCLAM_CONF; fi
        section "ClamAV candidate config: $cfg (selected fields only; not proven loaded)"
        if [[ ! -e $cfg && ! -L $cfg ]]; then say 'CANDIDATE_ABSENT; custom paths in unit arguments have not been followed'; continue; fi
        if ! load_clam_config "$cfg"; then continue; fi
        if ! clam_config_fields "$CAPTURED" "$kind"; then
            AV_CFG=(); AV_MULTI=(); warn 'CLAM_CONFIG_UNPARSED: duplicate/unsupported syntax or input bounds; values suppressed'; continue
        fi
        if [[ ${AV_CFG[DatabaseDirectory]+x} && ! ${AV_CFG[Example]+x} ]]; then
            db=${AV_CFG[DatabaseDirectory]%/}
            if candidate_db_path "$db"; then
                if [[ $kind == clamd ]]; then CLAMD_DB=$db; else FRESHCLAM_DB=$db; fi
                present=0; for old in "${AV_DB_DIRS[@]}"; do [[ $old != "$db" ]] || present=1; done
                (( present )) || AV_DB_DIRS+=("$db")
            else warn 'DATABASE_PATH_NOT_FOLLOWED: unsupported explicit path; review locally'; fi
        fi
    done
    if [[ -n $CLAMD_DB && -n $FRESHCLAM_DB && $CLAMD_DB != "$FRESHCLAM_DB" ]]; then
        warn 'DATABASE_DIRECTORY_MISMATCH: two candidate configs name different directories; confirm actual loaded paths before repair'
    fi
    if (( ${#AV_DB_DIRS[@]} == 0 )); then
        AV_DB_DIRS=("$DB_FALLBACK")
        say 'DATABASE_PATH_FALLBACK: /var/lib/clamav is only a candidate; compiled/loaded directory is UNKNOWN.'
    fi
    say 'Custom configs, socket activation and overrides may change behavior. No raw freshclam.conf is printed.'
}

# Fixed-size untrusted header metadata; not a cryptographic integrity check.
db_stat() {
    LC_ALL=C /usr/bin/timeout --signal=TERM --kill-after="${KILL_AFTER}s" \
        "${COMMAND_SECONDS}s" /usr/bin/stat -c '%u %g %f %h %s %d %i %Y %Z' -- "$1" 2>/dev/null
}

db_record() {
    local p=$1 kind=$2 owner=${3-} data uid gid raw links size dev ino mt ct m
    DB_META=''; DB_UID=''; DB_SIZE=''
    data=$(db_stat "$p") || return 1
    [[ $data =~ ^([0-9]{1,10})\ ([0-9]{1,10})\ ([0-9a-fA-F]{4,6})\ ([0-9]{1,10})\ ([0-9]{1,18})\ ([0-9]{1,20})\ ([0-9]{1,20})\ (-?[0-9]{1,12})\ (-?[0-9]{1,12})$ ]] || return 1
    uid=${BASH_REMATCH[1]} gid=${BASH_REMATCH[2]} raw=${BASH_REMATCH[3]}
    links=${BASH_REMATCH[4]} size=${BASH_REMATCH[5]}
    m=$((16#$raw))
    (( (m & 07022) == 0 )) || return 1
    case $kind in
        directory) (( (m & 0170000) == 0040000 )) || return 1;;
        file) (( (m & 0170000) == 0100000 && 10#$size >= 512 )) || return 1
              [[ $links == 1 && ( $uid == "$ROOT_UID" || $uid == "$owner" ) ]] || return 1;;
        *) return 1;;
    esac
    DB_META=$data; DB_UID=$uid; DB_SIZE=$size
}

parse_cvd_header() {
    local h=$1 field
    local -a f=()
    HEADER_VERSION=''; HEADER_SIGS=''; HEADER_EPOCH=''
    [[ ${#h} == 512 && $h != *[!\ -~]* ]] || return 1
    h="${h%"${h##*[! ]}"}"
    IFS=: read -r -a f <<< "$h"
    (( ${#f[@]} == 9 )) || return 1
    [[ ${f[0]} == ClamAV-VDB && ${#f[1]} -ge 1 && ${#f[1]} -le 48 ]] || return 1
    for field in 2 3 4; do [[ ${f[field]} =~ ^[0-9]{1,12}$ ]] || return 1; done
    [[ ${f[5]} =~ ^[A-Za-z0-9]{1,64}$ && ${f[6]} =~ ^[A-Za-z0-9+/=]{1,256}$ && ${f[7]} =~ ^[A-Za-z0-9_.-]{1,64}$ ]] || return 1
    [[ ${f[8]} =~ ^[1-9][0-9]{8,11}$ ]] || return 1
    HEADER_VERSION=${f[2]}; HEADER_SIGS=${f[3]}; HEADER_EPOCH=${f[8]}
    return 0
}

header_age() {
    local epoch=$1 now=$2 elapsed
    [[ $epoch =~ ^[1-9][0-9]{8,11}$ && $now =~ ^[1-9][0-9]{8,11}$ ]] || return 1
    elapsed=$((10#$now - 10#$epoch))
    if (( elapsed < 0 )); then
        warn 'HEADER_TIME_IN_FUTURE: check local clock and unverified metadata; no fresh verdict'
        return 0
    fi
    printf 'DAILY_HEADER_AGE_SECONDS=%s HOURS_FLOOR=%s\n' "$elapsed" "$((elapsed/3600))"
    if (( elapsed > HEADER_MAX_AGE )); then
        warn 'HEADER_AGE_REVIEW: exceeds the local 72-hour review threshold; not a measured malware-detection loss'
    fi
    say 'Header build age is NOT last successful update, latest published version, loaded daemon DB or signature authenticity.'
}

clamav_signature_audit() {
    local dir f owner directory_before before after now='' found=0 daily=0
    local header version signatures epoch
    section 'ClamAV archive metadata: exactly 512 header bytes, no payload verification or database engine'
    read_bounded 32 date -u +%s
    if (( READ_RC == 0 )) && [[ ${READ_DATA%$'\n'} =~ ^[1-9][0-9]{8,11}$ ]]; then now=${READ_DATA%$'\n'}
    else warn 'CLOCK_UNKNOWN: header age cannot be calculated'; fi
    for dir in "${AV_DB_DIRS[@]}"; do
        printf 'DATABASE_CANDIDATE=%s\n' "$dir" | emit
        # A protected parent may deliberately contain an updater-owned directory.
        # That directory is NOT a root trust anchor: its contents remain untrusted data.
        if ! check_dir "${dir%/*}" || ! db_record "$dir" directory; then
            warn 'DATABASE_PATH_UNOBSERVED: parent/type/permissions unsupported, absent or inaccessible'; continue
        fi
        owner=$DB_UID; directory_before=$DB_META; found=0; daily=0
        for f in "$dir"/daily.cld "$dir"/daily.cvd "$dir"/main.cld "$dir"/main.cvd "$dir"/bytecode.cld "$dir"/bytecode.cvd; do
            [[ -e $f || -L $f ]] || continue
            found=$((found+1)); [[ ${f##*/} != daily.* ]] || daily=$((daily+1))
            if ! db_record "$f" file "$owner"; then warn 'ARCHIVE_METADATA_UNSAFE: special/symlink/hardlink/permissions/short file; not read'; continue; fi
            before=$DB_META
            # nofollow protects the leaf; nonblock avoids waiting on a swapped FIFO.
            # No archive payload is read. Parent updater races remain outside Bash atomic guarantees.
            read_bounded 512 dd "if=$f" bs=512 count=1 iflag=fullblock,nonblock,nofollow status=none
            if (( READ_RC != 0 )) || ! parse_cvd_header "$READ_DATA"; then
                warn 'HEADER_UNKNOWN: short/binary/unsupported 512-byte header; raw content omitted'; continue
            fi
            version=$HEADER_VERSION; signatures=$HEADER_SIGS; epoch=$HEADER_EPOCH
            if ! db_record "$f" file "$owner" || [[ $before != "$DB_META" ]]; then
                warn 'ARCHIVE_CHANGED: metadata changed across header read; observation discarded'; continue
            fi
            if ! db_record "$dir" directory || [[ $directory_before != "$DB_META" ]]; then
                warn 'DATABASE_DIRECTORY_CHANGED: updater activity/race; observation discarded'; continue
            fi
            printf 'UNVERIFIED_HEADER file=%s version=%s signatures=%s build_epoch=%s\n' "${f##*/}" "$version" "$signatures" "$epoch"
            if [[ ${f##*/} == daily.* && -n $now ]]; then header_age "$epoch" "$now" || warn 'HEADER_AGE_UNKNOWN'; fi
        done
        (( found )) || warn 'NO_STANDARD_ARCHIVES_IN_SAMPLE: not proof directory is empty; custom signatures not enumerated'
        (( daily <= 1 )) || warn 'MULTIPLE_DAILY_ARCHIVES: both CLD/CVD exist; active daemon choice is UNKNOWN'
    done
    say 'NO_CRYPTOGRAPHIC_VERIFICATION: no payload hashing, sigtool verification, engine load, scan, update or online freshness check.'
    say 'Metadata double-checks reduce stale observations; they are not atomic snapshots or a sandbox for a compromised updater/root.'
}

antivirus_status() {
    local unit
    section 'ClamAV service, candidate config and archive metadata (no scan/update)'
    if command -v systemctl >/dev/null 2>&1; then
        discover_av_units
        for unit in "${AV_UNITS[@]}"; do
            unit_snapshot "$unit"
            if unit_property "${STATES[$unit]-}" ActiveState && [[ $VALUE == failed ]]; then
                warn "AV_UNIT_FAILED: $unit; inspect OOM, missing signatures, or Example directive"
            fi
            if unit_property "${STATES[$unit]-}" Result && [[ -n $VALUE && $VALUE != success ]]; then
                printf 'AV_LAST_RESULT unit=%s result=' "$unit"; printf '%s\n' "$VALUE" | emit
            fi
            if [[ $unit == *clamonacc* ]] && unit_property "${STATES[$unit]-}" ActiveState && [[ $VALUE == active ]]; then
                say 'CLAMONACC_ACTIVE: examine scope and exclusions; coexistence alone does not prove a fanotify collision.'
            fi
        done
        if (( ${#AV_UNITS[@]} == 0 )); then say 'No concrete matching AV unit was discovered; not proof ClamAV is absent.'; fi
    else warn 'Cannot discover AV units'; fi

    clamav_config_audit
    clamav_signature_audit
    say 'Separate clamd from privileged clamonacc. Review least privilege, socket authorization and measured reload memory; no blanket setting is applied.'
}

legacy_files() {
    local p
    read_protected "$CONF" yes
    if [[ -n $CAPTURED ]] && ! parse_firewalld_conf "$CAPTURED"; then warn 'FIREWALL_CONFIG_UNPARSED: duplicate/unsupported syntax; no settings inferred'; fi
    for p in /etc/firewalld/zones/aegis-secure.xml /etc/firewalld/lockdown-whitelist.xml; do
        read_protected "$p" yes
    done
    for p in /usr/local/bin/aegis-firewall-secure.sh /etc/systemd/system/aegis-firewall-lockdown.service; do
        section "Installed legacy artifact fingerprint: $p"
        if [[ ! -e $p && ! -L $p ]]; then say 'ABSENT'; continue; fi
        if ! check_file "$p"; then warn 'Unsafe/oversized legacy artifact; not opened'; continue; fi
        capture 'SHA256 of installed artifact (comparison, not authenticity)' sha256sum -- "$p"
        if [[ $CAPTURED == c78e7b9b9e99b34981c7ff361bcad685d9d58e16cc4b9d19914c104b399324fe\ * || $CAPTURED == a38ff455a9204723e96b6e8bf030cdf9dad89f2299d5ce89a40161bdf66f4ede\ * ]]; then
            warn 'EXACT_V7_ARTIFACT: matches the reviewed duplicate source; not replaced or disabled'
        fi
    done
}

native_validate() {
    section 'Local permanent configuration validation -- no daemon start or reload'
    capture 'Native XML/semantic check' firewall-offline-cmd --check-config
    if [[ -n $CAPTURED ]]; then say 'Parser output above concerns disk configuration, not runtime packet behavior.'; fi
    say 'Do not use --runtime-to-permanent, --reset-to-defaults, --complete-reload or database removal as diagnosis.'
}

boot_id() {
    read_bounded 128 head -c 129 /proc/sys/kernel/random/boot_id
    (( READ_RC == 0 )) || return 1
    VALUE=${READ_DATA%$'\n'}
    [[ $VALUE =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]]
}

audit() {
    local unit group b initial_service final_service
    say "AEGIS Firewall & ClamAV Evidence Reader $VERSION -- DIAGNOSIS, NOT ENFORCEMENT"
    say 'PRIVATE: IPs, paths, UUIDs, comments, usernames and unit command lines may appear. Escaped, not anonymized.'
    say 'No package install, daemon start/restart, firewall change, scan, DNS query or signature update.'
    if boot_id; then BOOT_INITIAL=$VALUE; else warn 'Boot identity unavailable'; fi
    capture 'Kernel' uname -srmo
    capture 'Network namespace identity: observer and PID 1' readlink /proc/self/ns/net /proc/1/ns/net
    capture 'Installed related package versions' rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n' \
        firewalld nftables iproute systemd NetworkManager 'clamav*' 'clamd*'
    capture 'Available journal boots' journalctl --system --no-pager --list-boots -n 4
    for unit in firewalld.service aegis-firewall-lockdown.service docker.service NetworkManager.service nftables.service iptables.service; do
        unit_snapshot "$unit"
    done
    initial_service=${STATES[firewalld.service]-}
    unit_findings
    capture 'Legacy unit plus local drop-ins' systemctl --system --no-pager cat aegis-firewall-lockdown.service
    capture 'Firewalld unit plus local drop-ins' systemctl --system --no-pager cat firewalld.service
    legacy_files
    firewall_observations
    kernel_firewall_observations
    antivirus_status
    for b in 0 -1; do for group in services manager kernel; do journal_sample "$b" "$group"; done; done
    capture 'SELinux mode (not altered)' getenforce
    capture 'Recent relevant SELinux denial query' ausearch --input-logs -m AVC,USER_AVC -ts recent --raw
    unit_snapshot firewalld.service
    final_service=${STATES[firewalld.service]-}
    for group in InvocationID ActiveState; do
        if ! unit_property "$initial_service" "$group"; then warn 'Initial firewalld identity unavailable'; continue; fi
        unit=$VALUE
        if ! unit_property "$final_service" "$group" || [[ $unit != "$VALUE" ]]; then warn "FIREWALLD_CHANGED_DURING_REPORT: $group"; fi
    done
    if boot_id; then BOOT_FINAL=$VALUE; else warn 'Final boot identity unavailable'; fi
    [[ -n $BOOT_INITIAL && $BOOT_INITIAL == "$BOOT_FINAL" ]] || warn 'Boot identity inconsistent/unavailable'
    say 'This collection is sequential; no atomic snapshot, remote reachability test, protection score or full journal coverage is claimed.'
}

advisory_plan() {
    section 'Conditional Firewall & ClamAV review plan -- no apply in this release'
    say '1. Preserve restart logs. Correlate actual units, runtime/permanent policy, nft objects and backend; names are not protection proof.'
    say '2. Retire duplicate V7 boot mutators only in a separately approved migration with local console and tested independent recovery.'
    say '3. Separate INPUT/OUTPUT/FORWARD. Determine Docker backend before using DOCKER-USER; native nftables uses another design.'
    say '4. Review actual clamd identity/config path. Prefer least privilege and a permission-controlled local socket for this workstation; do not rename package users blindly.'
    say '5. TCPSocket is a configuration declaration, not proven remote exposure. clamd TCP has no built-in client authentication; avoid untrusted access.'
    say '6. ConcurrentDatabaseReload: measure peak memory and scan-pause tolerance before choosing. No Surface-specific fixed RAM claim or automatic toggle.'
    say '7. clamonacc is separate from clamd and may require root. Verify scope and exclusion of the scanning user; two fanotify clients do not alone establish deadlock.'
    say '8. Compare scanner/updater database directories and actual loaded version. A 72-hour header review threshold is not latest-version or authenticity verification.'
    say '9. Updater may be a service, timer or another approved mechanism. No freshclam service is started by the collector.'
    say '10. New diagnostics do not repair firewall policy, accept trust, update ClamAV or change other hardening layers.'
}

usage() {
    cat <<'HELP'
Usage: sudo /usr/bin/bash -p -- ./aegis-firewall-doctor.sh [audit|validate|plan]
       /usr/bin/bash -p -- ./aegis-firewall-doctor.sh --help
Default audit: restart logs, typed firewalld/nft objects, local listening endpoints,
ClamAV candidate configs (selected fields only), unverified 512-byte archive headers.
validate: installed firewall-offline-cmd --check-config; disk validation only.
plan: audit plus conditional guidance; NOT an executable/applicable transaction.
No apply/start/stop/enable/reload/scan/update/repair action is implemented.
0: collection ended without reported findings, NOT a security certificate.
3: findings or incomplete observations. 2: invocation/dependency error.
Direct shell execution does NOT acquire the optional service sandbox.
PRIVATE: logs, unit command lines, IPs, paths, labels and usernames may remain.
HELP
}

main() {
    [[ $- == *p* ]] || die 'Use /usr/bin/bash -p'

    # Re-exec before external tools; no unset can undo initial loader execution.

    if [[ ${1-} != --internal-clean ]]; then
        local self=$0
        [[ $self == /* ]] || self=$PWD/$self
        [[ -f $self && ! -L $self ]] || die 'Entrypoint must be a regular non-symlink file'
        exec -c /usr/bin/bash -p -- "$self" --internal-clean "$@"
    fi
    shift

    local names name fd first action c
    names=$(compgen -e) || die 'Cannot enumerate exported names'
    while IFS= read -r name; do
        case $name in PWD|SHLVL|_) ;; *) die "Unexpected exported environment: $name";; esac
    done <<< "$names"
    exec {fd}< /proc/self/environ || die 'Cannot inspect initial environment'
    if IFS= read -r -d '' -n 1 first <&"$fd"; then exec {fd}<&-; die 'Unexpected inherited environment'; fi
    exec {fd}<&-
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C TZ=UTC PYTHONDONTWRITEBYTECODE=1

    install_traps
    (( $# <= 1 )) || die 'Too many arguments'
    action=${1:-audit}
    case $action in --help|-h) usage; return;; audit|validate|plan) ;; *) die 'Only audit/validate/plan; no mutation';; esac
    (( EUID == 0 )) || die 'Root required for protected evidence'
    for c in timeout head tr sed awk stat jq date sha256sum dd; do need "$c"; done
    resource_limits
    case $action in audit) audit;; validate) native_validate;; plan) audit; advisory_plan;; esac
    section 'Result'
    say "OBSERVATIONS=$OBSERVATIONS FINDINGS_OR_WARNINGS=$PROBLEMS"
    say 'Nothing repaired or activated. A report ending early is incomplete, regardless of an earlier success line.'
    (( PROBLEMS == 0 )) || return 3
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
