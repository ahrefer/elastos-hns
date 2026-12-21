# Agent names (experimental)

One independently verified owner DID controls a single level of names under an
SLD. This is discovery only. An assignment grants no Runtime capabilities.
The existing resolver and zone registration script still handle v1 names.
Use only resolve-agent for an agent. Never fall back to ordinary resolve.
The owner may be a standalone test key. This does not prove association with
a Home profile. Never export a Home secret to this CLI.

## Offline demo

From the repository root with Rust, jq and Python 3 installed, run in a shell.
Use a separate key on each participant's machine in real deployments.
Only the public request goes from agent to owner. Verify the requested DID
and name out of band before approving.

```sh
(cd hns-resolver && cargo build --release --locked)
r="$PWD/hns-resolver/target/release/hns-resolver"
work=$(mktemp -d)
owner=$("$r" keygen --out "$work/owner.key")
agent=$("$r" keygen --out "$work/agent.key")
parent=$("$r" sign --key "$work/owner.key" --name demo.elastos --seq 1)
name=alice.demo.elastos
request=$("$r" agent-request --key "$work/agent.key" --owner "$owner" \
  --name "$name" --seq 1 --exp "$(( $(date +%s) + 3600 ))")
grant=$("$r" delegate --key "$work/owner.key" --name "$name" --request "$request")
jq -n --arg p "$parent" --arg a "$grant" \
  '{"_elastos.demo.elastos":[$p],"_agent.alice.demo.elastos":[$a]}' > "$work/zone.json"
jq -n --arg d "$owner" '{"demo.elastos":$d}' > "$work/owners.json"
"$r" resolve-agent "$name" --owner "$owner" --static "$work/zone.json" --pins "$work/pins.json"
python3 gateway.py --owners "$work/owners.json" --pins "$work/pins.json" --static "$work/zone.json"
```

GET http://127.0.0.1:8088/api/resolve/alice.demo.elastos returns JSON.
The parent route ends in /demo.elastos. Unknown names return 404, trust
failures 409, verified revocations 410 and backend failures 502. The gateway
requires an operator-maintained allowlist of independently verified owner
DIDs. Keep the pins persistent. Use --dns 127.0.0.1:5350 instead of --static
for a local HNS resolver. The built-in server is for loopback testing only.
Use TLS, rate limits and a production WSGI server before public deployment.
The gateway answers are trusted unless a client independently verifies them.

## Wire format

Require a verified signed elastos-id1 parent matching the expected owner DID.
At _agent.NAME publish exactly one agent TXT, splitting into strings of at most
255 bytes within the same record. Publication requires DNS operator access.
Never publish the private key files. Use one ASCII space between tokens.

```text
elastos-agent1 SEQ AGENT_DID EXP AGENT_SIG OWNER_SIG
elastos-agent1 SEQ revoked OWNER_SIG
```

SEQ and EXP are positive canonical decimal u64 values. EXP is Unix seconds.
Both distinct DIDs use Ed25519 did:key. Signatures use unpadded base64url.
NAME is the normalized agent.sld.tld. Each message below uses literal LF
line endings, including the final LF.

```text
elastos-agent-consent/v1
NAME
OWNER_DID
SEQ AGENT_DID EXP
```

```text
elastos-agent-assignment/v1
NAME
OWNER_DID
BODY
```

BODY is the entire request (SEQ AGENT_DID EXP AGENT_SIG) or SEQ revoked.
To revoke, replace the grant with the output of the following command.

```sh
"$r" revoke --key "$work/owner.key" --name "$name" --seq 2
```

Keep the signed revocation published. A verified revocation is saved before
CLI exit 2 and has a null DID. Reassign using fresh signatures at a higher
sequence. An observed sequence cannot be reused with different content.
The owner pin and the reserved _agent.NAME pin share one locked store.
A verified parent is pinned even when the agent lookup or check then fails.
A correctly signed but expired grant is rejected, yet its sequence is pinned,
so an older unexpired grant cannot return. Renew with a higher sequence.
A fresh client or one that missed a revocation can still accept an older
unexpired grant from stale DNS. Use short lifetimes and a validating resolver.
The CLI does not itself validate DNSSEC. SLD transfers require explicit
operator review of both the owner allowlist and existing pins.
