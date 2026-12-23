//! Single-level agent delegation, separate from ordinary elastos-id1 discovery.
use super::{now, CmdResult, Flags};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey};
use hns_resolver::{
    backend::{Backend, BackendError},
    didkey, name,
    pins::Pin,
    resolver::{Resolver, SigStatus},
};
use serde_json::{json, Value};

const PREFIX: &str = "elastos-agent1";
type Error = (u8, String);
fn reject(reason: &str) -> Error {
    (2, reason.into())
}

fn parent(name: &str) -> Result<&str, Error> {
    let (_, p) = name
        .split_once('.')
        .ok_or_else(|| reject("expected agent.sld.tld"))?;
    if p.split('.').count() != 2 || name.len() + 7 > 253 {
        return Err(reject("expected agent.sld.tld within DNS limits"));
    }
    Ok(p)
}

fn sign(sk: &SigningKey, msg: &str) -> String {
    B64.encode(sk.sign(msg.as_bytes()).to_bytes())
}
fn check(did: &str, msg: &str, sig: &str) -> Result<(), Error> {
    let vk = didkey::decode(did).map_err(|_| reject("invalid Ed25519 DID"))?;
    let bytes = B64
        .decode(sig)
        .map_err(|_| reject("invalid signature encoding"))?;
    let s = Signature::from_slice(&bytes).map_err(|_| reject("invalid signature length"))?;
    vk.verify_strict(msg.as_bytes(), &s)
        .map_err(|_| reject("invalid signature"))
}

fn consent(name: &str, owner: &str, body: &str) -> String {
    format!("elastos-agent-consent/v1\n{name}\n{owner}\n{body}\n")
}
fn assignment(name: &str, owner: &str, body: &str) -> String {
    format!("elastos-agent-assignment/v1\n{name}\n{owner}\n{body}\n")
}

fn number(s: &str) -> Result<u64, Error> {
    s.parse::<u64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == s)
        .ok_or_else(|| reject("expected canonical positive integer"))
}
fn current(expiry: u64, time: u64) -> Result<(), Error> {
    if expiry <= time || time == 0 {
        return Err(reject("expired grant or invalid clock"));
    }
    Ok(())
}
/// Verify everything except expiry, so an expired grant can still be pinned.
fn grant(name: &str, owner: &str, request: &str) -> Result<(u64, String, u64), Error> {
    let [seq, did, exp, proof] = fields(request)?;
    let expiry = number(exp)?;
    if did == owner {
        return Err(reject("agent and owner must be distinct"));
    }
    let body = format!("{seq} {did} {exp}");
    check(did, &consent(name, owner, &body), proof)?;
    Ok((number(seq)?, did.into(), expiry))
}
fn fields<const N: usize>(s: &str) -> Result<[&str; N], Error> {
    s.split(' ')
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| reject("invalid agent fields"))
}

pub(super) fn issue(command: &str, args: &[String]) -> CmdResult {
    let allowed: &[&str] = match command {
        "agent-request" => &["name", "key", "owner", "seq", "exp"],
        "delegate" => &["name", "key", "request"],
        _ => &["name", "key", "seq"],
    };
    let f = Flags::parse(args, &[], allowed, 0)?;
    let need = |k: &str| f.one(k).ok_or_else(|| (64, format!("missing --{k}")));
    let name = name::normalize(need("name")?).map_err(|e| (64, e.to_string()))?;
    parent(&name)?;
    let key = super::load_key(need("key")?)?;
    let signer = didkey::encode(&key.verifying_key());
    let body = match command {
        "agent-request" => {
            let owner = need("owner")?;
            didkey::decode(owner).map_err(|_| reject("invalid owner DID"))?;
            let body = format!(
                "{} {signer} {}",
                number(need("seq")?)?,
                number(need("exp")?)?
            );
            let proof = sign(&key, &consent(&name, owner, &body));
            let request = format!("{body} {proof}");
            current(grant(&name, owner, &request)?.2, now())?;
            println!("{request}");
            return Ok(());
        }
        "delegate" => {
            let request = need("request")?;
            current(grant(&name, &signer, request)?.2, now())?;
            request.to_owned()
        }
        _ => format!("{} revoked", number(need("seq")?)?),
    };
    let sig = sign(&key, &assignment(&name, &signer, &body));
    println!("{PREFIX} {body} {sig}");
    Ok(())
}

/// Sets `verified` once the parent matches the expected owner, or when it has
/// expired and may have advanced its existing pin. The in-memory pins then hold
/// only signed state, so the caller must save them even when this returns an
/// error. Otherwise they must be discarded.
pub(super) fn resolve<B: Backend>(
    r: &mut Resolver<B>,
    input: &str,
    expected: &str,
    time: u64,
    verified: &mut bool,
) -> Result<Value, Error> {
    let name = name::normalize(input).map_err(|e| (64, e.to_string()))?;
    let p = parent(&name)?;
    r.policy.require_signed_all = true;
    let owner = r.resolve(p, time).map_err(|e| {
        // An expired parent can only advance an existing pin of the same DID.
        *verified = matches!(e, super::ResolveError::Expired);
        super::resolve_error(e)
    })?;
    if owner.signature != SigStatus::Valid || owner.did != expected {
        return Err(reject("unexpected owner DID"));
    }
    *verified = true;
    let at = format!("_agent.{name}");
    let txt = r.backend.txt(&at).map_err(|e| match e {
        BackendError::NotFound => (3, "agent not found".into()),
        _ => (1, e.to_string()),
    })?;
    let mut records = txt
        .iter()
        .filter(|t| t.split_ascii_whitespace().next() == Some(PREFIX));
    let record = records
        .next()
        .ok_or_else(|| (3, "agent not found".to_string()))?;
    if records.next().is_some() {
        return Err(reject("ambiguous agent records"));
    }
    let (body, sig) = record
        .strip_prefix("elastos-agent1 ")
        .and_then(|s| s.rsplit_once(' '))
        .ok_or_else(|| reject("invalid delegation"))?;
    check(expected, &assignment(&name, expected, body), sig)?;
    let (seq, did, exp) = if let Some(n) = body.strip_suffix(" revoked") {
        (number(n)?, None, None)
    } else {
        let (n, d, e) = grant(&name, expected, body)?;
        (n, Some(d), Some(e))
    };
    // This reserved key cannot collide with a normalized v1 name. Persist
    // the complete signed payload, including tombstones, across CLI calls.
    let prev = r.pins.pins.get(&at);
    if let Some(pin) = prev {
        let last = pin.seq.ok_or_else(|| reject("missing pinned sequence"))?;
        if pin.did != expected || seq < last || (seq == last && pin.cap.as_deref() != Some(body)) {
            return Err(reject(
                "agent rollback, owner change or conflicting sequence",
            ));
        }
    }
    let first_seen = prev.map_or(time, |pin| pin.first_seen);
    r.pins.pins.insert(
        at,
        Pin {
            did: expected.into(),
            signed: Some(true),
            seq: Some(seq),
            cap: Some(body.into()),
            first_seen,
            last_seen: time,
        },
    );
    // Checked after pinning: an expired grant must still block older ones.
    if let Some(expiry) = exp {
        current(expiry, time)?;
    }
    Ok(
        json!({"name":name,"owner":expected,"seq":seq,"did":did,"exp":exp,"owner_exp":owner.exp,
 "status":if did.is_some(){"active"}else{"revoked"},"record":record}),
    )
}
