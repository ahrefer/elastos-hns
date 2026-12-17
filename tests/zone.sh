#!/usr/bin/env bash
# Run as an ordinary user. All paths are private temporary fixtures.
set -eu
cd "$(dirname "$0")/.."
source ./elastos-zone.sh
new_tmp
root=$TMP
KNOT_STORAGE=$root/data
STATE_DIR=$root/state
KNOT_CONF=$root/config
RESERVED_FILE=$root/reserved
LOCK_FILE=$root/locks/zone
ZONE=elastos
need_root() { :; }
knotc_() { return 1; }
if (existing_txt alice) 2>/dev/null; then exit 1; fi
knotc_() { echo "[elastos.] elastos. 3600 SOA ns1.elastos."; }
[[ -z "$(existing_txt alice)" ]]
knotc_() {
  echo "[elastos.] elastos. 3600 SOA ns1.elastos."
  echo '[elastos.] _elastos.alice.elastos. 300 TXT "elastos-id1 did=x " "seq=1"'
}
[[ "$(existing_txt alice)" == "elastos-id1 did=x seq=1" ]]
mkdir -p "$KNOT_STORAGE" "$STATE_DIR"
echo test >"$KNOT_STORAGE/elastos.zone"
echo config >"$KNOT_CONF"
echo log >"$STATE_DIR/registry.tsv"
(cmd_backup "$root/backup.tar.gz") >/dev/null
mkdir "$root/check"
stage_backup "$root/backup.tar.gz" "$root/check"
cmp "$root/check$KNOT_STORAGE/elastos.zone" "$KNOT_STORAGE/elastos.zone"
cmp "$root/check$STATE_DIR/registry.tsv" "$STATE_DIR/registry.tsv"
touch "$root/unexpected"
tar -czf "$root/bad.tar.gz" -C / "${KNOT_STORAGE#/}" "${root#/}/unexpected"
if stage_backup "$root/bad.tar.gz" "$root/reject" 2>/dev/null; then exit 1; fi
ln -s "$KNOT_CONF" "$KNOT_STORAGE/link"
tar -czf "$root/link.tar.gz" -C / "${KNOT_STORAGE#/}"
if stage_backup "$root/link.tar.gz" "$root/reject2" 2>/dev/null; then exit 1; fi
echo "Zone reads and backup staging passed"
