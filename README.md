# elastos-hns

Prototype: resolve Handshake (HNS) names to ElastOS identities (DID / capsule CID) using
**signed records** and TOFU pins, plus one script to run a DNSSEC-signed zone for an HNS TLD you
own and publish only buyer-signed `elastos-id1` records. A name is a discovery hint, never
authorization. See `SPEC.md` for the record format and trust rules.

```
elastos-zone.sh        operator script (Debian/Ubuntu, run as root)
hns-resolver/          Rust crate: resolver, keygen/sign tools, tests
SPEC.md                record format v1
```

Build the tool (needs Rust 1.89+): `cd hns-resolver && cargo build --release && cargo test`.
The script builds it automatically if `cargo` is present, or use `HNS_RESOLVER_BIN=/path/to/hns-resolver`.

Status: prototype, no ElastOS runtime changes. Tested end to end on the real Handshake chain.
License: Apache-2.0.

## Server (once)

```bash
sudo PUBLIC_IP=<your public IPv4> ./elastos-zone.sh install   # installs Knot, signs the zone, starts it
sudo ./elastos-zone.sh glue                                   # prints GLUE4 + DS to set on-chain
sudo ./elastos-zone.sh check                                  # self-test
```

Set the printed records on the Handshake name from your wallet on another machine
(the TLD owner key must never be on this server). Resolvers see them after the next tree
interval (36 blocks, about 6 hours; in practice allow up to ~12 h: a local resolver uses a "safe
height" that is the last multiple of 36, so your change shows after the *next* boundary).

## A trusted Handshake resolver (recommended)

Public DoH/DNS gateways go down (we saw 502s and timeouts). Run your own SPV node:
```bash
sudo ./elastos-zone.sh install-hnsd          # builds hnsd, systemd unit, waits for sync (1-5 min)
hns-resolver resolve <label>.<zone> --dns 127.0.0.1:5350 --require-signed <zone>
dig @127.0.0.1 -p 5349 <zone> DS +short      # on-chain records as the node sees them
```

## Selling a name

Buyer (on their own machine; the secret key never leaves it):
```bash
hns-resolver keygen --out me.key
hns-resolver sign --key me.key --name <label>.<zone> --seq 1 [--cap <cid>]
```
Operator:
```bash
sudo ./elastos-zone.sh add <label> '<the elastos-id1 line>'     # or @file, or - for stdin
sudo ./elastos-zone.sh list | remove <label>
```
`add` refuses: bad or missing signatures, a signature made for another name, expired records,
replayed or lower `seq`, a different DID on an existing label (unless `TRANSFER=1`), reserved
labels (`ns1`, `www`, ... plus `/etc/elastos-zone/reserved.txt`), and anything outside a safe
character set. Every change is appended to `/var/lib/elastos-zone/registry.tsv`.

## Updating a record
The buyer signs a new record with a higher `--seq`; the operator runs `add` again.

## Notes
- Behind NAT (many cloud VPS): set `PUBLIC_IP` (glue) and, if needed, `LISTEN_IP` (bind).
- Another architecture than x86_64: build `hns-resolver/` with cargo and set `HNS_RESOLVER_BIN`.
- Backup: `sudo ./elastos-zone.sh backup` (archive holds the PRIVATE DNSSEC keys: encrypt it and keep it off the
  server). Restore on a fresh server with `restore <file>`; if its IP differs, update GLUE4 on-chain (DS unchanged).
  Losing the KSK without a backup means replacing the DS on-chain.
- Second nameserver (do it before selling names; one VPS is a single point of failure): `install` on server B,
  then `restore` the backup from server A there so both serve the same signed zone and keys, keep the registry
  in sync (re-run `add` or rsync `/var/lib/knot` after each sale, or use Knot zone transfer), and add
  `NS ns2.<zone>.` + `GLUE4 ns2.<zone>. <B's IP>` to the on-chain records (the update replaces everything, so
  resend ns1 and the DS too).
- Delete any `*.key` you generated for tests on the server; buyers keep their own keys.

## Operational checks

- Run `bash tests/zone.sh` as a regular user to test zone reads and backup validation.
- Verify a first-contact DID independently even with `--require-signed-all`.
  The DNS backend accepts direct IN/TXT answers only. CNAME aliases are unsupported.
- The CLI serializes updates with a lock next to the pins file. Keep its directory
  private and writable. Library users sharing a store should hold `PinStore::lock`
  across the entire load, resolve and save operation.
- Ownership checks read the entire zone and require an SOA before treating a label
  as absent. This favors correctness over performance on large zones.
- Restore requires Python 3.9+ and a trusted, authenticated backup. Keep the archive
  outside the backed-up paths. Use the original zone and paths. Restore stages
  regular files before stopping Knot and replaces whole directories. Previous
  trees are kept in private sibling directories named `*.previous.*`. Protect
  these copies like the backup. Replacement across paths is not transactional.
  Check the service and DNSSEC keys before retiring previous copies.

## Experimental agent names

See the [dual-signature delegation protocol and local gateway demo](AGENTS-PROTOCOL.md).
