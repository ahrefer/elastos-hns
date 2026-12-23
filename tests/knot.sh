#!/usr/bin/env bash
# Run as a normal user with an isolated Knot instance and throwaway keys.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PATH:/usr/sbin"
work=$(mktemp -d)
export HNS_RESOLVER_BIN="$PWD/hns-resolver/target/release/hns-resolver"
export ZONE=elastos KNOT_CONF="$work/knot.conf" STATE_DIR="$work/state"
export LOCK_FILE="$work/locks/zone" RESERVED_FILE="$work/reserved"
mkdir "$work/db" "$STATE_DIR"
cleanup() {
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

cat >"$KNOT_CONF" <<CONF
# managed-by: elastos-zone.sh
server:
    user: $(id -un):$(id -gn)
    rundir: $work
    listen: [ 127.0.0.1@15354 ]
database:
    storage: $work/db
log:
  - target: stdout
    any: info
zone:
  - domain: elastos
    storage: $work
    file: elastos.zone
    dnssec-signing: on
CONF
cat >"$work/elastos.zone" <<'ZONEFILE'
$ORIGIN elastos.
$TTL 300
@ SOA ns1.elastos. hostmaster.elastos. ( 1 7200 3600 1209600 300 )
@ NS ns1.elastos.
ns1 A 127.0.0.1
ZONEFILE
knotd -c "$KNOT_CONF" &
pid=$!
for _ in {1..30}; do
  kill -0 "$pid"
  if knotc -c "$KNOT_CONF" zone-read elastos 2>/dev/null | grep -q ' SOA '; then break; fi
  sleep 1
done
# Only skip the production uid check. Use real knotc for each transaction.
zone() (
  source ./elastos-zone.sh
  need_root() { :; }
  main "$@"
)
r=$HNS_RESOLVER_BIN
did=$("$r" keygen --out "$work/test.key")
resolve() {
  "$r" resolve alice.elastos --dns 127.0.0.1:15354 --require-signed-all --pins "$work/pins.json"
}
for seq in 1 2; do
  record=$("$r" sign --key "$work/test.key" --name alice.elastos --seq "$seq")
  zone add alice "$record"
  resolve | jq -e --arg did "$did" --argjson seq "$seq" \
    '.did == $did and .seq == $seq and .signature == "valid"'
done
dig @127.0.0.1 -p 15354 _elastos.alice.elastos. TXT +dnssec +noall +answer |
  grep -E 'RRSIG[[:space:]]+TXT'
if zone add alice "$record"; then
  echo "Replay was accepted" >&2
  exit 1
fi
# Verify a multi-string agent TXT against the already published signed parent.
agent=$("$r" keygen --out "$work/agent.key")
name=bot.alice.elastos
request=$("$r" agent-request --name "$name" --key "$work/agent.key" --owner "$did" \
  --seq 1 --exp "$(( $(date +%s) + 600 ))")
grant=$("$r" delegate --name "$name" --key "$work/test.key" --request "$request")
rdata=$(source ./elastos-zone.sh; to_rdata "$grant")
knotc -c "$KNOT_CONF" zone-begin elastos
knotc -c "$KNOT_CONF" zone-set elastos "_agent.$name." 300 TXT "$rdata"
knotc -c "$KNOT_CONF" zone-commit elastos
"$r" resolve-agent "$name" --owner "$did" --dns 127.0.0.1:15354 --pins "$work/pins.json" |
  jq -e --arg agent "$agent" '.status == "active" and .did == $agent'

zone remove alice
status=0
resolve || status=$?
test "$status" -eq 3
