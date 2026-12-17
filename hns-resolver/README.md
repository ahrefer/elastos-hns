# hns-resolver (prototype)

Resolves Handshake (HNS) names to DIDs using signed DNS TXT records, with trust-on-first-use
pins. Standalone: it does not depend on ElastOS runtime code. See [SPEC.md](SPEC.md).

```bash
cargo test                                   # offline tests (Rust 1.89+)
cargo build --release

# identity for a name holder (buyer)
hns-resolver keygen --out drew.key           # prints the DID, writes secret key (0600)
hns-resolver sign --key drew.key --name drew.elastos --seq 1 --cap <cid>
#   -> elastos-id1 did=did:key:z6Mk... seq=1 cap=<cid> sig=...
#   publish this as a TXT record at _elastos.drew.elastos

# resolve (default backend: DoH https://hnsdoh.com/dns-query; or --dns host:port for a local/own DNS server)
hns-resolver resolve drew.elastos --require-signed elastos
hns-resolver resolve somename                # any HNS name; unsigned records are labelled "unsigned"

# offline demo: --static zone.json  with  {"_elastos.drew.elastos": ["elastos-id1 ..."]}
```

Exit codes: 0 ok, 2 rejected by a trust rule (bad/missing signature, pin changed, rollback,
equivocation, downgrade, expired, ambiguous), 3 not found, 1 other errors, 64 usage.

Not implemented yet: SPV/DNSSEC backend, key rotation with continuity, ElastOS integration
(WebSpace adapter). The live DoH path was not exercised in the build sandbox (no outbound
access to the gateway); the DNS wire parser is covered by unit tests.
