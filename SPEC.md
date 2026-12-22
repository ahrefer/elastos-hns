# ElastOS name record v1 (draft)

Status: draft for discussion. This is an external prototype; it does not depend on
ElastOS runtime code. Everything here is a proposal, not an ElastOS standard.

## Goals

- Map a human-readable Handshake (HNS) name to a DID (and optionally a content CID)
  so people and agents can discover each other.
- Names are **discovery only**. A name never grants authority. After resolving, the
  caller must still authenticate the DID's keys (and Runtime still checks grants).
- The party that publishes the DNS record (an HNS TLD owner, or a zone operator who
  sells subdomains) must not be able to silently re-point a name to a different DID.

## Where the record lives

A single DNS TXT record. Lookup order for a name `N`:

1. `_elastos.N` (preferred: leaves the apex TXT space free; works in zones you operate)
2. `N` (apex; for on-chain TLD names where only apex records exist)

The first of the two names that has at least one `elastos-id1` record is used; the
resolver does not mix the two. A TXT record may consist of several character strings;
they are concatenated before parsing.

Names are normalized: lowercase ASCII, no trailing dot or slash (`drew/` == `drew`),
labels `[a-z0-9-]`, 1-63 chars, total <= 253. Unicode names must be given in punycode.

## Record syntax

```
elastos-id1 did=<did> [seq=<u64>] [cap=<cid>] [exp=<unix-seconds>] [sig=<base64url>]
```

- Space separated `key=value` tokens, first token is the literal `elastos-id1`.
- Duplicate or malformed keys make the record invalid. Unknown keys are ignored
  (and are NOT covered by the signature).
- `did`: target identity. Signature verification is defined for `did:key` with an
  Ed25519 key (`did:key:z6Mk...`). Other DID methods resolve as **unsigned**.
- `seq`: monotonically increasing number chosen by the DID holder. Required when
  `sig` is present.
- `cap`: optional content id (e.g. a Digital Capsule CID), alphanumeric, <= 128 chars.
- `exp`: optional expiry (unix seconds). Expired records are rejected.
- `sig`: Ed25519 signature, base64url without padding (64 bytes).

## What is signed

The DID holder signs this exact UTF-8 string:

```
elastos-name/v1\n
name=<normalized name>\n
did=<did>\n
seq=<seq>\n
cap=<cap or empty>\n
exp=<exp or 0>\n
```

(each line ends with `\n`, shown wrapped here for readability). The **name is part of the
message**, so a valid signature cannot be copied to a different name. The DID is
self-certifying (the public key is inside `did:key`), so the signature proves that the
holder of the DID key agreed to this exact name-to-DID binding. The zone operator or
TLD owner only publishes it.

## Resolution result

Each result carries explicit labels instead of a bare target:

- `signature`: `valid` | `absent` | `unsupported-did-method` (invalid signatures are errors)
- `pin`: `new` | `match` | `updated`
- `assurance`: `signed-pinned` | `signed-new` | `unsigned`
- `backend`: where the answer came from (e.g. `doh:https://...`); a DoH backend is trusted
  for availability, privacy and the initial name binding.
- `handles`: suggested typed handles, `elastos://did/<did>` and `elastos://<cid>`.

## Trust-on-first-use pins

The resolver keeps a local pin per name: `did`, last `seq`, last `cap` and whether the signature was verified.
A first verified binding after an unsigned hint returns `signed-new`. An unsigned
hint cannot set the trusted sequence. Legacy pins with a sequence number require
a signature and retain their rollback check. Their first verified response is
reported as `signed-new` because legacy data cannot prove a prior signature.

| Situation | Outcome |
|---|---|
| no pin | accept, create pin (`new`) |
| same DID, higher `seq` | accept, update pin (`updated`) |
| same DID, same `seq`, same `cap` | accept (`match`) |
| same DID, same `seq`, different `cap` | **reject** (equivocation) |
| same DID, lower `seq` | **reject** (rollback) |
| different DID | **reject** (pin changed); needs explicit user `--repin` |
| pinned signed, now unsigned | **reject** (downgrade) |
| expired, validly signed, same DID, newer than a signed pin | **reject**, but advance the pin |
| any other expired record | **reject**, pin unchanged |

Because an expired record can advance the pin, renew it with a higher `seq`. An expired
record never creates a pin, so a client seeing a name for the first time can still
accept an older record that has not expired.

A DID change is rejected even if the new record is validly signed: a signature by a new
key proves only that the new key agrees, not that the previous owner does. Key rotation
with continuity (a `prev_sig` by the old key) is future work.

## Zone policy

- Any name: unsigned records are accepted only as `unsigned` (discovery hint).
- `--require-signed <zone>`: names equal to or under that zone must carry a valid
  signature. Intended for zones where one operator sells subdomains (the "elastos" zone):
  the operator publishes buyer-signed records and cannot forge them.
- `--require-signed-all`: strict mode.

If a name has more than one `elastos-id1` record the result is **ambiguous** and rejected.

## Known limitations

- DoH answers are not DNSSEC-validated here; a gateway can substitute another
  self-signed identity on first contact, withhold records or serve stale data.
  Verify the initial DID independently. A local SPV backend
  (hnsd) is the intended higher-trust option.
- First use of a name is only as trustworthy as the first answer (TOFU).
- Revocation and expiry rely on `exp` and the zone operator removing the record.
- `did` binding for agents depends on ElastOS agent identity documents, which are not
  shipped yet.
