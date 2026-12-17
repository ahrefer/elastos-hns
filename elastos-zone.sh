#!/usr/bin/env bash
# elastos-zone.sh - authoritative DNS (Knot, DNSSEC-signed) for a Handshake TLD you own,
# plus a publish flow that only accepts buyer-signed "elastos-id1" records.
#
#   sudo ./elastos-zone.sh install            install + configure + start Knot, sign the zone
#   sudo ./elastos-zone.sh glue               print the on-chain records to set (GLUE4 + DS)
#   sudo ./elastos-zone.sh add <label> <rec>  verify a buyer's signed record, then publish it
#   sudo ./elastos-zone.sh remove <label>
#   sudo ./elastos-zone.sh list
#   sudo ./elastos-zone.sh check              self-test (aa flag, DNSSEC validation, resolver)
#   sudo ./elastos-zone.sh install-hnsd       build + run a local Handshake SPV resolver (systemd)
#   sudo ./elastos-zone.sh backup [file]      archive DNSSEC keys + zone + registry (SECRET: store offline)
#   sudo ./elastos-zone.sh restore <file>     restore such an archive on a (new) server
#
# <rec> is the TXT value the buyer produced with `hns-resolver sign`; pass it literally,
# as '@file', or '-' for stdin. The buyer's SECRET KEY never comes near this server.
#
# Environment (all optional):
#   ZONE=elastos        the TLD you own (single label)
#   LISTEN_IP=...       address Knot binds to (default: primary IPv4 of this host)
#   PUBLIC_IP=...       address published as glue (default: LISTEN_IP; set it behind NAT)
#   PORT=53             only change for testing
#   TTL=300             TTL of published records
#   TRANSFER=1          allow `add` to change the DID of an existing label (name transfer)
#   FORCE=1             overwrite a foreign knot.conf (a backup is made) / allow reserved labels
#   NO_SYSTEMD=1        start knotd directly instead of via systemd (containers, tests)
#   HNS_RESOLVER_BIN    path to the hns-resolver binary
#   HNSD_REF=...        git ref of handshake-org/hnsd to build (default: repository default branch)
#   HNSD_RS=127.0.0.1:5350  recursive listener of the local hnsd   HNSD_NS=127.0.0.1:5349  its root listener

set -Eeuo pipefail
umask 022

ZONE="${ZONE:-elastos}"
PORT="${PORT:-53}"
TTL="${TTL:-300}"
KNOT_CONF="${KNOT_CONF:-/etc/knot/knot.conf}"
KNOT_STORAGE="/var/lib/knot"
STATE_DIR="${STATE_DIR:-/var/lib/elastos-zone}"
REGISTRY="$STATE_DIR/registry.tsv"
RESERVED_FILE="${RESERVED_FILE:-/etc/elastos-zone/reserved.txt}"
LOCK_FILE="${LOCK_FILE:-/run/lock/elastos-zone.lock}"
MARKER="# managed-by: elastos-zone.sh"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_RESERVED="ns1 ns2 ns3 ns4 www mail smtp imap hostmaster postmaster webmaster admin root localhost dns nic whois registry registrar abuse"

die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
info() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo)"; }

validate_zone() {
  [[ "$ZONE" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die "ZONE must be a single lowercase label (got '$ZONE')"
}

detect_ip() {
  local ip=""
  if have ip; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
  fi
  printf '%s' "$ip"
}

is_private_ip() {
  [[ "$1" =~ ^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]
}

resolve_addresses() {
  LISTEN_IP="${LISTEN_IP:-$(detect_ip)}"
  [ -n "$LISTEN_IP" ] || die "cannot detect this host's IPv4 address; set LISTEN_IP"
  PUBLIC_IP="${PUBLIC_IP:-$LISTEN_IP}"
  if is_private_ip "$PUBLIC_IP" && [ "${ALLOW_PRIVATE_IP:-0}" != 1 ]; then
    die "glue address $PUBLIC_IP is private/loopback and would be unreachable from Handshake resolvers. Set PUBLIC_IP=<your public IPv4> (and LISTEN_IP if it differs). For local tests set ALLOW_PRIVATE_IP=1."
  fi
}

# Read the address Knot is actually using from our own config (for non-install commands).
load_listen_from_conf() {
  [ -r "$KNOT_CONF" ] || die "$KNOT_CONF not found; run 'install' first"
  grep -q "$MARKER" "$KNOT_CONF" || die "$KNOT_CONF is not managed by this script; run 'install' first"
  local l
  l="$(sed -n 's/^[[:space:]]*listen:[[:space:]]*\[[[:space:]]*\([^@ ]*\)@\([0-9]*\).*/\1 \2/p' "$KNOT_CONF" | head -n1)"
  [ -n "$l" ] || die "cannot read listen address from $KNOT_CONF"
  LISTEN_IP="${l% *}"
  PORT="${l#* }"
  if [ -z "${PUBLIC_IP:-}" ] && [ -r "$STATE_DIR/env" ]; then
    PUBLIC_IP="$(sed -n 's/^PUBLIC_IP=//p' "$STATE_DIR/env" | head -n1)"
  fi
  PUBLIC_IP="${PUBLIC_IP:-$LISTEN_IP}"
}

find_bin() {
  local c probe
  for c in "${HNS_RESOLVER_BIN:-}" "$SCRIPT_DIR/bin/hns-resolver" /usr/local/bin/hns-resolver; do
    if [ -n "$c" ] && [ -x "$c" ]; then
      probe="$("$c" 2>&1 || true)"
      if grep -q 'hns-resolve' <<<"$probe"; then printf '%s' "$c"; return 0; fi
    fi
  done
  if [ -f "$SCRIPT_DIR/hns-resolver/Cargo.toml" ] && have cargo; then
    info "building hns-resolver from source (no usable prebuilt binary)" >&2
    (cd "$SCRIPT_DIR/hns-resolver" && cargo build --release >&2) && {
      printf '%s' "$SCRIPT_DIR/hns-resolver/target/release/hns-resolver"; return 0; }
  fi
  die "no usable hns-resolver binary. The bundled one is x86_64 Linux only. Install Rust (rustup) and run: cd $SCRIPT_DIR/hns-resolver && cargo build --release, then set HNS_RESOLVER_BIN=\$PWD/target/release/hns-resolver"
}

knotc_() { knotc -c "$KNOT_CONF" "$@"; }

TMP_DIRS=()
TMP=""
new_tmp() { TMP="$(mktemp -d)"; TMP_DIRS+=("$TMP"); }
cleanup() { [ "${#TMP_DIRS[@]}" -eq 0 ] || rm -rf "${TMP_DIRS[@]}"; }
trap cleanup EXIT

wait_for_dns() {
  for _ in $(seq 1 40); do
    if [ -n "$(dig +short +time=2 +tries=1 @"$LISTEN_IP" -p "$PORT" "$ZONE." DNSKEY 2>/dev/null)" ]; then return 0; fi
    sleep 1
  done
  return 1
}

# ---------------------------------------------------------------- install
cmd_install() {
  need_root; validate_zone; resolve_addresses
  have apt-get || die "this installer supports Debian/Ubuntu (apt). On other systems install Knot DNS 3.x manually and use the config printed by 'install --print-config'."
  info "installing packages (knot, knot-dnsutils, bind9-dnsutils)"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq knot knot-dnsutils bind9-dnsutils >/dev/null

  if [ -f "$KNOT_CONF" ] && ! grep -q "$MARKER" "$KNOT_CONF"; then
    if grep -Eq '^[[:space:]]*-[[:space:]]*domain:' "$KNOT_CONF" && [ "${FORCE:-0}" != 1 ]; then
      die "$KNOT_CONF already serves other zones. Set FORCE=1 to replace it (a backup is made)."
    fi
    cp -a "$KNOT_CONF" "$KNOT_CONF.bak.$(date +%s)"
    info "backed up existing $KNOT_CONF"
  fi

  info "writing $KNOT_CONF"
  cat >"$KNOT_CONF" <<EOF
$MARKER
server:
    rundir: /run/knot
    user: knot:knot
    listen: [ ${LISTEN_IP}@${PORT} ]

log:
  - target: syslog
    any: info

policy:
  - id: hns
    algorithm: rsasha256
    ksk-size: 2048
    zsk-size: 2048

template:
  - id: default
    storage: ${KNOT_STORAGE}
    dnssec-signing: on
    dnssec-policy: hns

zone:
  - domain: ${ZONE}
EOF

  install -d -o knot -g knot "$KNOT_STORAGE"
  if [ ! -s "$KNOT_STORAGE/$ZONE.zone" ]; then
    info "creating zone file $KNOT_STORAGE/$ZONE.zone"
    cat >"$KNOT_STORAGE/$ZONE.zone" <<EOF
\$ORIGIN ${ZONE}.
\$TTL 3600
@    SOA ns1.${ZONE}. hostmaster.${ZONE}. ( $(date +%Y%m%d)01 7200 3600 1209600 3600 )
@    NS  ns1.${ZONE}.
ns1  A   ${PUBLIC_IP}
EOF
    chown knot:knot "$KNOT_STORAGE/$ZONE.zone"
  else
    info "keeping existing zone file"
  fi

  install -d -m 750 -o root -g root "$STATE_DIR" "$(dirname "$RESERVED_FILE")"
  [ -e "$REGISTRY" ] || : >"$REGISTRY"
  printf 'PUBLIC_IP=%s\n' "$PUBLIC_IP" >"$STATE_DIR/env"
  [ -e "$RESERVED_FILE" ] || printf '# one label per line; these cannot be sold\n' >"$RESERVED_FILE"

  knotc_ conf-check >/dev/null || die "knot config check failed"

  if [ "${NO_SYSTEMD:-0}" = 1 ] || ! have systemctl || [ ! -d /run/systemd/system ]; then
    info "starting knotd directly (no systemd)"
    install -d -o knot -g knot /run/knot
    pkill -x knotd 2>/dev/null || true; sleep 1
    knotd -d -c "$KNOT_CONF"
  else
    info "enabling and restarting knot via systemd"
    systemctl enable knot >/dev/null 2>&1 || true
    systemctl restart knot
  fi

  if ! wait_for_dns; then
    die "Knot did not answer on ${LISTEN_IP}:${PORT}. See: journalctl -u knot -n 50"
  fi

  if have ufw && ufw status 2>/dev/null | grep -q 'Status: active' && [ "$PORT" = 53 ]; then
    ufw allow 53/tcp >/dev/null && ufw allow 53/udp >/dev/null && info "opened 53/tcp+udp in ufw"
  fi

  info "zone '$ZONE' is up and DNSSEC-signed"
  echo
  cmd_glue
  cat <<EOF

Next:
  1. On your own computer (NOT this server) add the records above to the Handshake name '${ZONE}'
     with your wallet. They become visible to resolvers after the next tree interval (36 blocks, ~6h).
  2. Meanwhile test directly:   sudo $0 check
  3. Publish a buyer's record:  sudo $0 add <label> '<elastos-id1 ... sig=...>'
EOF
}

# ---------------------------------------------------------------- glue / ds
# keymgr prints: <zone>. DS <keytag> <alg> <digesttype> <digest>   (we publish digest type 2 = SHA-256)
ds_records() {
  keymgr -c "$KNOT_CONF" "$ZONE" ds 2>/dev/null | awk '$2=="DS" && $5==2 {printf "%s %s %s %s\n", $3, $4, $5, tolower($6)}'
}

cmd_glue() {
  need_root; validate_zone; load_listen_from_conf
  local ds keytag alg dtype digest
  ds="$(ds_records | head -n1)"
  [ -n "$ds" ] || die "no DS record available yet (is the zone signed? try: keymgr -c $KNOT_CONF $ZONE list)"
  read -r keytag alg dtype digest <<<"$ds"
  cat <<EOF
Records to set on the Handshake name '${ZONE}' (on-chain, from your wallet):

  Bob Wallet / Namebase UI
    GLUE4   ns1.${ZONE}.   ${PUBLIC_IP}
    DS      ${keytag} ${alg} ${dtype} ${digest}

  hsd (hsw-rpc sendupdate ${ZONE} '<json>')
    {"records":[
      {"type":"GLUE4","ns":"ns1.${ZONE}.","address":"${PUBLIC_IP}"},
      {"type":"DS","keyTag":${keytag},"algorithm":${alg},"digestType":${dtype},"digest":"${digest}"}
    ]}

Keep a copy of ${KNOT_STORAGE}/keys: if the KSK is lost, the on-chain DS must be replaced.
EOF
}

cmd_ds() { need_root; validate_zone; load_listen_from_conf; ds_records; }

# ---------------------------------------------------------------- add / remove / list
valid_label() { [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; }

is_reserved() {
  local l="$1" r
  for r in $DEFAULT_RESERVED; do [ "$r" = "$l" ] && return 0; done
  [ -r "$RESERVED_FILE" ] && grep -Eqx "[[:space:]]*${l}[[:space:]]*" "$RESERVED_FILE" && return 0
  return 1
}

read_record_arg() {
  local arg="$1" rec
  case "$arg" in
    -)  rec="$(cat)" ;;
    @*) [ -r "${arg#@}" ] || die "cannot read ${arg#@}"; rec="$(cat "${arg#@}")" ;;
    *)  rec="$arg" ;;
  esac
  rec="${rec//\"/}"                       # drop quotes the buyer may have pasted
  rec="$(printf '%s' "$rec" | tr -d '\r\n' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
  [[ "$rec" == elastos-id1\ * ]] || die "record must start with 'elastos-id1 '"
  [[ "$rec" =~ ^[A-Za-z0-9\ =:_.-]+$ ]] || die "record contains characters outside [A-Za-z0-9 =:_.-]"
  [ "${#rec}" -le 1000 ] || die "record is unreasonably long"
  printf '%s' "$rec"
}

to_rdata() {
  local s="$1" out=""
  while [ -n "$s" ]; do out+="\"${s:0:255}\" "; s="${s:255}"; done
  printf '%s' "${out% }"
}

lock() { install -d "$(dirname "$LOCK_FILE")"; exec 9>"$LOCK_FILE"; flock -w 30 9 || die "another elastos-zone operation is running"; }

# Read the complete zone: a failed filtered read is not proof of absence.
read_zone() {
  local rows
  rows="$(knotc_ zone-read "$ZONE")" || die "cannot read zone $ZONE"
  awk -v apex="$ZONE." 'tolower($2)==apex && $4=="SOA" {found=1} END {exit !found}' <<<"$rows" ||
    die "missing SOA in zone read for $ZONE"
  printf '%s\n' "$rows"
}

existing_txt() {
  local rows
  rows="$(read_zone)" || return 1
  awk -v owner="_elastos.$1.$ZONE." '
    tolower($2)==owner && $4=="TXT" {
      sub(/^[^ ]+[[:space:]]+[^ ]+[[:space:]]+[0-9]+[[:space:]]+TXT[[:space:]]+/, "")
      gsub(/"[[:space:]]*"/, "")
      gsub(/"/, "")
      if (++count > 1 || $0 !~ /^elastos-id1 / || $0 !~ / did=[^ ]+/ || $0 !~ / seq=[0-9]+( |$)/) exit 1
      print
    }' <<<"$rows" || die "invalid or ambiguous TXT for $1.$ZONE"
}

field() { sed -n "s/.*[[:space:]]$1=\([^[:space:]]*\).*/\1/p" <<<" $2" | head -n1; }

log_registry() { printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$1" "$2" "${3:-}" "${4:-}" "${5:-}" >>"$REGISTRY"; }

cmd_add() {
  need_root; validate_zone; load_listen_from_conf
  [ $# -eq 2 ] || die "usage: add <label> <record|@file|->"
  local label="$1" rec new_did new_seq old old_did old_seq action=add out bin
  label="$(printf '%s' "$label" | tr 'A-Z' 'a-z')"
  valid_label "$label" || die "invalid label '$label' (a-z, 0-9, '-', max 63, no leading/trailing '-')"
  if is_reserved "$label" && [ "${FORCE:-0}" != 1 ]; then die "'$label' is reserved"; fi
  rec="$(read_record_arg "$2")"
  bin="$(find_bin)"

  # 1) cryptographic verification with the same code clients use
  new_tmp
  printf '{"_elastos.%s.%s":["%s"]}\n' "$label" "$ZONE" "$rec" >"$TMP/z.json"
  if ! out="$("$bin" resolve "$label.$ZONE" --static "$TMP/z.json" --pins "$TMP/pins.json" --no-save --require-signed "$ZONE" 2>&1)"; then
    die "record rejected: ${out#error: }"
  fi
  new_did="$(sed -n 's/.*"did": "\([^"]*\)".*/\1/p' <<<"$out")"
  new_seq="$(sed -n 's/.*"seq": \([0-9]*\).*/\1/p' <<<"$out")"
  [ -n "$new_did" ] && [ -n "$new_seq" ] || die "could not read did/seq from verifier output"

  # 2) server-side ownership rules (clients enforce the same with pins)
  lock
  old="$(existing_txt "$label")" || die "ownership check failed"
  if [ -n "$old" ]; then
    old_did="$(field did "$old")"; old_seq="$(field seq "$old")"
    if [ "$old_did" != "$new_did" ]; then
      [ "${TRANSFER:-0}" = 1 ] || die "label '$label' belongs to $old_did; this record is for a different DID. Re-run with TRANSFER=1 only after verifying the new owner out-of-band."
      action=transfer
    else
      [ "${old_seq:-0}" -lt "$new_seq" ] || die "seq $new_seq is not higher than the published seq $old_seq (rollback/replay refused)"
      action=update
    fi
  fi

  # 3) publish atomically (Knot re-signs the zone on commit)
  local rdata; rdata="$(to_rdata "$rec")"
  if ! { knotc_ zone-begin "$ZONE" >/dev/null &&
         { [ -z "$old" ] || knotc_ zone-unset "$ZONE" "_elastos.$label.$ZONE." TXT >/dev/null; } &&
         knotc_ zone-set "$ZONE" "_elastos.$label.$ZONE." "$TTL" TXT "$rdata" >/dev/null &&
         knotc_ zone-commit "$ZONE" >/dev/null; }; then
    knotc_ zone-abort "$ZONE" >/dev/null 2>&1 || true
    die "publishing failed; zone left unchanged"
  fi
  log_registry "$action" "$label" "$new_did" "$new_seq"
  info "$action ok: $label.$ZONE -> $new_did (seq $new_seq)"
}

cmd_remove() {
  need_root; validate_zone; load_listen_from_conf
  [ $# -eq 1 ] || die "usage: remove <label>"
  local label old
  label="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"; valid_label "$label" || die "invalid label"
  lock
  old="$(existing_txt "$label")" || die "ownership check failed"
  [ -n "$old" ] || die "no published record for '$label'"
  if ! { knotc_ zone-begin "$ZONE" >/dev/null &&
         knotc_ zone-unset "$ZONE" "_elastos.$label.$ZONE." TXT >/dev/null &&
         knotc_ zone-commit "$ZONE" >/dev/null; }; then
    knotc_ zone-abort "$ZONE" >/dev/null 2>&1 || true
    die "removal failed; zone left unchanged"
  fi
  log_registry remove "$label" "$(field did "$old")" "$(field seq "$old")"
  info "removed $label.$ZONE"
}

cmd_list() {
  need_root; validate_zone; load_listen_from_conf
  printf '%-24s %-58s %s\n' LABEL DID SEQ
  local rows
  rows="$(read_zone)" || die "zone listing failed"
  awk '$4=="TXT" && /elastos-id1/' <<<"$rows" | while read -r line; do
    local owner txt
    owner="$(awk '{print $2}' <<<"$line")"; owner="${owner#_elastos.}"; owner="${owner%.$ZONE.}"
    txt="$(sed -n 's/.*TXT[[:space:]]\+//p' <<<"$line" | tr -d '"')"
    printf '%-24s %-58s %s\n' "$owner" "$(field did "$txt")" "$(field seq "$txt")"
  done
}

# ---------------------------------------------------------------- check
cmd_check() {
  need_root; validate_zone; load_listen_from_conf
  local fails=0 out ok
  new_tmp
  pass() { printf '  ok    %s\n' "$*"; }
  fail() { printf '  FAIL  %s\n' "$*"; fails=$((fails+1)); }
  D() { dig +norecurse +time=3 +tries=1 @"$LISTEN_IP" -p "$PORT" "$@"; }

  info "checking $ZONE on ${LISTEN_IP}:${PORT}"
  out="$(D "$ZONE." SOA +noall +comments +answer 2>&1 || true)"
  grep -q ' aa' <<<"$(grep -m1 'flags:' <<<"$out")" && pass "answers authoritatively (aa flag)" || fail "no aa flag on SOA answer"
  grep -q 'SOA' <<<"$out" && pass "SOA present" || fail "no SOA"

  local dnskeys; dnskeys="$(D "$ZONE." DNSKEY +short || true)"
  grep -q '^257 3 8 ' <<<"$dnskeys" && pass "KSK present (flags 257, RSASHA256)" || fail "KSK missing"
  grep -q '^256 3 8 ' <<<"$dnskeys" && pass "ZSK present (flags 256, RSASHA256)" || fail "ZSK missing"
  D "$ZONE." SOA +dnssec +noall +answer | grep -q RRSIG && pass "SOA is signed (RRSIG)" || fail "SOA not signed"

  if have delv; then
    local ksk; ksk="$(grep '^257 3 8 ' <<<"$dnskeys" | head -n1 | awk '{k=""; for(i=4;i<=NF;i++) k=k $i; print $1, $2, $3, k}')"
    if [ -n "$ksk" ]; then
      read -r f p a key <<<"$ksk"
      printf 'trust-anchors { "%s." static-key %s %s %s "%s"; };\n' "$ZONE" "$f" "$p" "$a" "$key" >"$TMP/anchor"
      ok="$(delv @"$LISTEN_IP" -p "$PORT" -a "$TMP/anchor" "+root=$ZONE" "$ZONE." SOA 2>&1 || true)"
      grep -q 'fully validated' <<<"$ok" && pass "DNSSEC chain validates from the zone KSK (delv)" || { fail "delv could not validate the zone: $(head -n2 <<<"$ok" | tr '\n' ' ')"; }
    fi
  else
    warn "delv not installed; skipping DNSSEC validation test"
  fi

  local bin labels l n=0
  bin="$(find_bin)"
  labels="$(cmd_list 2>/dev/null | awk 'NR>1 {print $1}' | head -n 5)"
  if [ -z "$labels" ]; then
    printf '  info  no records published yet; add one with: add <label> <record>\n'
  else
    for l in $labels; do
      if out="$("$bin" resolve "$l.$ZONE" --dns "$LISTEN_IP:$PORT" --pins "$TMP/pins.json" --no-save --require-signed "$ZONE" 2>&1)"; then
        pass "resolver verifies $l.$ZONE ($(sed -n 's/.*"assurance": "\([^"]*\)".*/\1/p' <<<"$out"))"
      else
        fail "resolver rejects $l.$ZONE: ${out#error: }"
      fi
      n=$((n+1))
    done
  fi
  echo
  if [ "$fails" -eq 0 ]; then
    echo "All local checks passed."
    cat <<EOF
Not testable from this server (needs the Handshake chain): once your GLUE4+DS are on-chain and a tree
interval has passed, run from any machine:
    hns-resolver resolve <label>.${ZONE} --require-signed ${ZONE}
EOF
  else
    echo "$fails check(s) failed."; return 1
  fi
}

# ---------------------------------------------------------------- install-hnsd
HNSD_RS="${HNSD_RS:-127.0.0.1:5350}"
HNSD_NS="${HNSD_NS:-127.0.0.1:5349}"
HNSD_HOME="/var/lib/hnsd"
HNSD_UNIT="/etc/systemd/system/hnsd.service"

hnsd_unit() {
  cat <<EOF
[Unit]
Description=hnsd - Handshake SPV resolver (managed by elastos-zone.sh)
After=network-online.target
Wants=network-online.target

[Service]
User=hnsd
Group=hnsd
ExecStart=/usr/local/bin/hnsd -t -x ${HNSD_HOME} -r ${HNSD_RS} -n ${HNSD_NS}
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${HNSD_HOME}

[Install]
WantedBy=multi-user.target
EOF
}

cmd_install_hnsd() {
  if [ "${1:-}" = "--print-unit" ]; then hnsd_unit; return 0; fi
  need_root
  have systemctl || die "systemd is required for install-hnsd"
  if [ ! -x /usr/local/bin/hnsd ]; then
    info "installing build dependencies"
    DEBIAN_FRONTEND=noninteractive apt-get install -y git build-essential autoconf automake libtool libunbound-dev >/dev/null
    new_tmp
    info "building hnsd from github.com/handshake-org/hnsd (this takes a few minutes)"
    git clone --quiet https://github.com/handshake-org/hnsd "$TMP/hnsd"
    [ -z "${HNSD_REF:-}" ] || git -C "$TMP/hnsd" checkout --quiet "$HNSD_REF"
    ( cd "$TMP/hnsd" && ./autogen.sh >/dev/null 2>&1 && ./configure >/dev/null && make -j"$(nproc)" >/dev/null )
    install -m 0755 "$TMP/hnsd/hnsd" /usr/local/bin/hnsd
  else
    info "/usr/local/bin/hnsd already present; keeping it"
  fi
  id hnsd >/dev/null 2>&1 || useradd --system --home "$HNSD_HOME" --shell /usr/sbin/nologin hnsd
  install -d -o hnsd -g hnsd -m 0750 "$HNSD_HOME"
  hnsd_unit >"$HNSD_UNIT"
  systemctl daemon-reload
  systemctl enable hnsd >/dev/null 2>&1
  systemctl restart hnsd
  info "waiting for hnsd to sync (usually 1-5 minutes)"
  local host="${HNSD_RS%:*}" port="${HNSD_RS##*:}"
  for _ in $(seq 1 90); do
    if [ -n "$(dig +short +time=2 +tries=1 @"$host" -p "$port" nathan.woodburn 2>/dev/null)" ]; then
      info "hnsd is resolving Handshake names on $HNSD_RS"
      cat <<EOF
Use it with:
    hns-resolver resolve <label>.${ZONE} --dns ${HNSD_RS} --require-signed ${ZONE}
Root (on-chain records, no recursion):  dig @${HNSD_NS%:*} -p ${HNSD_NS##*:} ${ZONE} DS +short
Note: a Handshake name change becomes visible only after the next tree interval (36 blocks, ~6-7h).
EOF
      return 0
    fi
    sleep 4
  done
  die "hnsd did not start resolving in 6 minutes; see: journalctl -u hnsd -n 50"
}

# ---------------------------------------------------------------- backup / restore
cmd_backup() {
  need_root; validate_zone
  local out="${1:-/root/elastos-zone-backup-$(date +%Y%m%d-%H%M%S).tar.gz}"
  [ -d "$KNOT_STORAGE" ] || die "$KNOT_STORAGE not found; nothing to back up"
  lock
  local paths=("$KNOT_STORAGE" "$STATE_DIR")
  [ ! -r "$KNOT_CONF" ] || paths+=("$KNOT_CONF")
  [ ! -f "$RESERVED_FILE" ] || paths+=("$RESERVED_FILE")
  ( umask 077; tar -czf "$out" --hard-dereference -C / "${paths[@]#/}" )
  chmod 600 "$out"
  info "backup written: $out"
  cat <<EOF
This archive contains the zone's PRIVATE DNSSEC keys. Anyone holding it can forge records for .${ZONE}
(until you roll the DS on-chain). Copy it off this server, encrypt it (e.g. gpg -c), and delete extra copies.
EOF
}

# Extract only regular files into a private directory. Never trust archived
# ownership, permissions, links or absolute paths, including in legacy backups.
stage_backup() {
  python3 -I - "$1" "$2" "$KNOT_STORAGE" "$STATE_DIR" "$KNOT_CONF" "$RESERVED_FILE" "$ZONE" <<'PYTHON'
import os
import shutil
import sys
import tarfile
from pathlib import Path

archive, dest, storage, state, conf, reserved, zone = sys.argv[1:]
os.umask(0o077)
roots = (storage, state)
seen = set()
with tarfile.open(archive, "r:gz") as tar:
    for entry in tar:
        name = entry.name.removeprefix("/")
        if any(part in ("", ".", "..") for part in name.split("/")) or name in seen:
            sys.exit("invalid or duplicate backup path")
        seen.add(name)
        path = "/" + name
        if entry.isdir() and path == str(Path(reserved).parent):
            continue
        if not (path in (conf, reserved) or any(path == r or path.startswith(r + "/") for r in roots)):
            sys.exit("unexpected backup path")
        target = Path(dest) / name
        if entry.isdir() and path not in (conf, reserved):
            target.mkdir(parents=True, exist_ok=True)
        elif entry.isfile() and path not in roots:
            target.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(entry) as src, target.open("xb") as output:
                shutil.copyfileobj(src, output)
        else:
            sys.exit("unsupported backup member")
if not (Path(dest) / storage.lstrip("/") / (zone + ".zone")).is_file():
    sys.exit("backup is missing the requested zone")
PYTHON
}

cmd_restore() {
  need_root
  local f="${1:-}"
  [ -n "$f" ] && [ -r "$f" ] || die "usage: restore <backup.tar.gz>"
  lock
  new_tmp
  stage_backup "$f" "$TMP" || die "backup validation failed"
  info "stopping knot"
  systemctl stop knot || die "could not stop knot"
  # Replace whole trees instead of traversing any existing symlinks inside.
  local path previous
  for path in "$KNOT_STORAGE" "$STATE_DIR" "$KNOT_CONF" "$RESERVED_FILE"; do
    [ -e "$TMP$path" ] || continue
    mkdir -p "$(dirname "$path")"
    if [ -e "$path" ] || [ -L "$path" ]; then
      previous="$(mktemp -d "${path}.previous.XXXXXXXX")"
      mv -T "$path" "$previous/original"
      info "previous $path saved in $previous"
    fi
    mv -T "$TMP$path" "$path"
  done
  chown -R knot:knot "$KNOT_STORAGE"
  if [ -f "$KNOT_CONF" ]; then chown root:knot "$KNOT_CONF"; chmod 640 "$KNOT_CONF"; fi
  systemctl enable --now knot >/dev/null 2>&1 || systemctl start knot
  info "restored. If this server's IP changed, update GLUE4 on-chain (see: glue); the DS stays the same."
}

usage() { sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; }

main() {
  local cmd="${1:-}"; shift || true
  case "$cmd" in
    install) cmd_install "$@" ;;
    glue)    cmd_glue "$@" ;;
    ds)      cmd_ds "$@" ;;
    add)     cmd_add "$@" ;;
    remove)  cmd_remove "$@" ;;
    list)    cmd_list "$@" ;;
    check)   cmd_check "$@" ;;
    install-hnsd) cmd_install_hnsd "$@" ;;
    backup)  cmd_backup "$@" ;;
    restore) cmd_restore "$@" ;;
    ""|-h|--help|help) usage ;;
    *) usage; exit 64 ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
