//! Resolution pipeline: lookup -> parse -> expiry -> signature -> zone policy -> pin check.

use serde::Serialize;

use crate::backend::{Backend, BackendError};
use crate::didkey;
use crate::name::{self, in_zone};
use crate::pins::{Pin, PinStore};
use crate::record::{self, Record, RecordError};

#[derive(Debug, Default, Clone)]
pub struct Policy {
    /// Names equal to or under these zones must carry a valid signature.
    pub require_signed_zones: Vec<String>,
    /// Require a valid signature for every name.
    pub require_signed_all: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("invalid name: {0}")]
    InvalidName(#[from] name::NameError),
    #[error("no elastos-id1 record found for '{0}'")]
    NotFound(String),
    #[error("backend error: {0}")]
    Backend(String),
    #[error("invalid record: {0}")]
    Record(#[from] RecordError),
    #[error("ambiguous: {0} elastos-id1 records published")]
    Ambiguous(usize),
    #[error("record expired")]
    Expired,
    #[error("signature does not verify for this name")]
    BadSignature,
    #[error("a valid signature is required for '{name}' (policy: {why})")]
    SignatureRequired { name: String, why: String },
    #[error("pinned DID changed for '{name}': pinned {pinned}, now {found}; re-pin explicitly if intended")]
    PinChanged { name: String, pinned: String, found: String },
    #[error("rollback: record seq {found} is older than pinned seq {pinned}")]
    Rollback { pinned: u64, found: u64 },
    #[error("equivocation: same seq {seq} but different content than pinned")]
    Equivocation { seq: u64 },
    #[error("downgrade: name was pinned with a signed record but is now unsigned")]
    Downgrade,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SigStatus {
    Valid,
    Absent,
    UnsupportedDidMethod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PinStatus {
    New,
    Match,
    Updated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Assurance {
    SignedPinned,
    SignedNew,
    /// Discovery hint only. Always authenticate the DID's keys before trusting it.
    Unsigned,
}

#[derive(Debug, Clone, Serialize)]
pub struct Resolution {
    pub name: String,
    pub did: String,
    pub seq: Option<u64>,
    pub cap: Option<String>,
    pub exp: Option<u64>,
    pub handles: Vec<String>,
    pub backend: String,
    pub found_at: String,
    pub signature: SigStatus,
    pub pin: PinStatus,
    pub assurance: Assurance,
}

pub struct Resolver<B: Backend> {
    pub backend: B,
    pub policy: Policy,
    pub pins: PinStore,
}

impl<B: Backend> Resolver<B> {
    pub fn new(backend: B, policy: Policy, pins: PinStore) -> Self {
        Self { backend, policy, pins }
    }

    /// Forget the pin for a name (explicit user decision, e.g. `--repin`).
    pub fn unpin(&mut self, input: &str) -> bool {
        name::normalize(input)
            .ok()
            .and_then(|n| self.pins.pins.remove(&n))
            .is_some()
    }

    /// Resolve a name. On success the in-memory pin store is updated; the caller decides
    /// whether to persist it. On error the pin store is left unchanged, except that
    /// `Expired` may advance an existing signed pin. Persist that too, otherwise an
    /// older unexpired record can come back.
    pub fn resolve(&mut self, input: &str, now: u64) -> Result<Resolution, ResolveError> {
        let name = name::normalize(input)?;

        let (found_at, rec) = self.lookup(&name)?;

        if let Some(exp) = rec.exp {
            if exp <= now {
                self.note_expired(&name, &rec, now);
                return Err(ResolveError::Expired);
            }
        }

        let signature = match (&rec.sig, didkey::decode(&rec.did)) {
            (None, _) => SigStatus::Absent,
            (Some(_), Ok(vk)) => {
                if record::verify(&name, &rec, &vk) {
                    SigStatus::Valid
                } else {
                    return Err(ResolveError::BadSignature);
                }
            }
            (Some(_), Err(_)) => SigStatus::UnsupportedDidMethod,
        };

        if signature != SigStatus::Valid {
            if self.policy.require_signed_all {
                return Err(ResolveError::SignatureRequired {
                    name,
                    why: "require-signed-all".into(),
                });
            }
            if let Some(zone) = self
                .policy
                .require_signed_zones
                .iter()
                .find(|z| in_zone(&name, z))
            {
                return Err(ResolveError::SignatureRequired {
                    name,
                    why: format!("zone '{zone}' requires signed records"),
                });
            }
        }

        let signed = signature == SigStatus::Valid;
        let pin_status = self.check_pin(&name, &rec, signed)?;
        let previously_signed = self.pins.pins.get(&name).is_some_and(|p| p.signed == Some(true));

        // All checks passed: commit the pin.
        let first_seen = self.pins.pins.get(&name).map(|p| p.first_seen).unwrap_or(now);
        self.pins.pins.insert(
            name.clone(),
            Pin {
                did: rec.did.clone(),
                signed: Some(signed),
                seq: rec.seq,
                cap: rec.cap.clone(),
                first_seen,
                last_seen: now,
            },
        );

        let assurance = match (signature, previously_signed) {
            (SigStatus::Valid, false) => Assurance::SignedNew,
            (SigStatus::Valid, _) => Assurance::SignedPinned,
            _ => Assurance::Unsigned,
        };

        let mut handles = vec![format!("elastos://did/{}", rec.did)];
        if let Some(cap) = &rec.cap {
            handles.push(format!("elastos://{cap}"));
        }

        Ok(Resolution {
            name,
            did: rec.did,
            seq: rec.seq,
            cap: rec.cap,
            exp: rec.exp,
            handles,
            backend: self.backend.label(),
            found_at,
            signature,
            pin: pin_status,
            assurance,
        })
    }

    /// A signed record that is newer than the pin supersedes it even after expiring.
    /// It never creates a pin: an expired record must not establish trust.
    fn note_expired(&mut self, name: &str, rec: &Record, now: u64) {
        let verified = rec.sig.is_some()
            && didkey::decode(&rec.did).is_ok_and(|vk| record::verify(name, rec, &vk));
        if !verified || self.check_pin(name, rec, true).is_err() {
            return;
        }
        if let Some(pin) = self.pins.pins.get_mut(name).filter(|p| p.was_signed()) {
            pin.signed = Some(true);
            pin.seq = rec.seq;
            pin.cap = rec.cap.clone();
            pin.last_seen = now;
        }
    }

    /// Try `_elastos.<name>` first, then the apex. The first DNS name that has at least one
    /// elastos-id1 record wins; records are never merged across the two.
    fn lookup(&self, name: &str) -> Result<(String, Record), ResolveError> {
        for candidate in [format!("_elastos.{name}"), name.to_string()] {
            let txts = match self.backend.txt(&candidate) {
                Ok(t) => t,
                Err(BackendError::NotFound) => continue,
                Err(e) => return Err(ResolveError::Backend(e.to_string())),
            };
            let mut records = Vec::new();
            for txt in &txts {
                if let Some(parsed) = record::parse(txt) {
                    records.push(parsed?);
                }
            }
            match records.len() {
                0 => continue,
                1 => return Ok((candidate, records.remove(0))),
                n => return Err(ResolveError::Ambiguous(n)),
            }
        }
        Err(ResolveError::NotFound(name.to_string()))
    }

    fn check_pin(&self, name: &str, rec: &Record, signed: bool) -> Result<PinStatus, ResolveError> {
        let Some(pin) = self.pins.pins.get(name) else {
            return Ok(PinStatus::New);
        };
        if pin.did != rec.did {
            return Err(ResolveError::PinChanged {
                name: name.to_string(),
                pinned: pin.did.clone(),
                found: rec.did.clone(),
            });
        }
        if pin.was_signed() && !signed {
            return Err(ResolveError::Downgrade);
        }
        // A discovery hint cannot establish a trusted sequence or capsule.
        if signed && pin.signed == Some(false) {
            return Ok(PinStatus::Updated);
        }
        match (pin.seq, rec.seq) {
            (Some(_), None) => Err(ResolveError::Downgrade),
            (None, _) => Ok(if rec.cap == pin.cap && rec.seq.is_none() {
                PinStatus::Match
            } else {
                PinStatus::Updated
            }),
            (Some(p), Some(r)) if r < p => Err(ResolveError::Rollback { pinned: p, found: r }),
            (Some(p), Some(r)) if r == p => {
                if rec.cap == pin.cap {
                    Ok(PinStatus::Match)
                } else {
                    Err(ResolveError::Equivocation { seq: r })
                }
            }
            (Some(_), Some(_)) => Ok(PinStatus::Updated),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::StaticBackend;
    use ed25519_dalek::SigningKey;
    use std::collections::HashMap;

    const NOW: u64 = 1_800_000_000;

    fn sk(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn resolver(records: &[(&str, Vec<String>)], policy: Policy) -> Resolver<StaticBackend> {
        let map: HashMap<String, Vec<String>> =
            records.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        Resolver::new(StaticBackend { records: map }, policy, PinStore::default())
    }

    fn set(r: &mut Resolver<StaticBackend>, dns_name: &str, txts: Vec<String>) {
        r.backend.records.insert(dns_name.to_string(), txts);
    }

    fn strict_elastos() -> Policy {
        Policy { require_signed_zones: vec!["elastos".into()], require_signed_all: false }
    }

    #[test]
    fn signed_record_resolves_then_is_pinned() {
        let txt = record::format_signed("drew.elastos", &sk(1), 1, Some("bafycap"), None);
        let mut r = resolver(&[("_elastos.drew.elastos", vec![txt])], strict_elastos());

        let first = r.resolve("Drew.Elastos", NOW).unwrap();
        assert_eq!(first.signature, SigStatus::Valid);
        assert_eq!(first.pin, PinStatus::New);
        assert_eq!(first.assurance, Assurance::SignedNew);
        assert_eq!(first.handles, vec![format!("elastos://did/{}", first.did), "elastos://bafycap".to_string()]);
        assert_eq!(first.found_at, "_elastos.drew.elastos");

        let second = r.resolve("drew.elastos", NOW + 10).unwrap();
        assert_eq!(second.pin, PinStatus::Match);
        assert_eq!(second.assurance, Assurance::SignedPinned);
    }

    #[test]
    fn apex_fallback_works() {
        let txt = record::format_signed("drew", &sk(1), 1, None, None);
        let mut r = resolver(&[("drew", vec!["v=spf1 -all".into(), txt])], Policy::default());
        let res = r.resolve("drew/", NOW).unwrap();
        assert_eq!(res.found_at, "drew");
    }

    #[test]
    fn not_found_and_nodata() {
        let mut r = resolver(&[("drew", vec!["v=spf1 -all".into()])], Policy::default());
        assert!(matches!(r.resolve("drew", NOW), Err(ResolveError::NotFound(_))));
        assert!(matches!(r.resolve("nobody", NOW), Err(ResolveError::NotFound(_))));
    }

    #[test]
    fn signature_copied_to_another_name_is_rejected() {
        // Zone operator tries to reuse drew's signed record under another name.
        let txt = record::format_signed("drew.elastos", &sk(1), 1, None, None);
        let mut r = resolver(&[("_elastos.mallory.elastos", vec![txt])], strict_elastos());
        assert!(matches!(r.resolve("mallory.elastos", NOW), Err(ResolveError::BadSignature)));
    }

    #[test]
    fn operator_cannot_forge_a_record_without_the_key() {
        // Operator publishes an unsigned record pointing to their own DID inside a signed zone.
        let evil_did = didkey::encode(&sk(9).verifying_key());
        let mut r = resolver(
            &[("_elastos.drew.elastos", vec![format!("elastos-id1 did={evil_did}")])],
            strict_elastos(),
        );
        assert!(matches!(r.resolve("drew.elastos", NOW), Err(ResolveError::SignatureRequired { .. })));
    }

    #[test]
    fn unsigned_allowed_outside_signed_zones_but_labelled() {
        let did = didkey::encode(&sk(2).verifying_key());
        let mut r = resolver(&[("_elastos.bob", vec![format!("elastos-id1 did={did}")])], strict_elastos());
        let res = r.resolve("bob", NOW).unwrap();
        assert_eq!(res.signature, SigStatus::Absent);
        assert_eq!(res.assurance, Assurance::Unsigned);

        r.policy.require_signed_all = true;
        r.pins = PinStore::default();
        assert!(matches!(r.resolve("bob", NOW), Err(ResolveError::SignatureRequired { .. })));
    }

    #[test]
    fn unsupported_did_method_is_unsigned_not_trusted() {
        let mut r = resolver(
            &[("_elastos.bob", vec!["elastos-id1 did=did:web:example.com seq=1 sig=".to_string() + &base64_zero_sig()])],
            Policy::default(),
        );
        let res = r.resolve("bob", NOW).unwrap();
        assert_eq!(res.signature, SigStatus::UnsupportedDidMethod);
        assert_eq!(res.assurance, Assurance::Unsigned);
    }

    fn base64_zero_sig() -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 64])
    }

    #[test]
    fn rollback_is_rejected_and_pins_unchanged() {
        let name = "drew.elastos";
        let mut r = resolver(&[], strict_elastos());
        set(&mut r, "_elastos.drew.elastos", vec![record::format_signed(name, &sk(1), 5, None, None)]);
        r.resolve(name, NOW).unwrap();

        set(&mut r, "_elastos.drew.elastos", vec![record::format_signed(name, &sk(1), 3, None, None)]);
        assert!(matches!(r.resolve(name, NOW), Err(ResolveError::Rollback { pinned: 5, found: 3 })));
        assert_eq!(r.pins.pins[name].seq, Some(5));

        set(&mut r, "_elastos.drew.elastos", vec![record::format_signed(name, &sk(1), 6, Some("bafynew"), None)]);
        let up = r.resolve(name, NOW).unwrap();
        assert_eq!(up.pin, PinStatus::Updated);
        assert_eq!(r.pins.pins[name].seq, Some(6));
    }

    #[test]
    fn same_seq_different_cap_is_equivocation() {
        let name = "drew.elastos";
        let mut r = resolver(&[], strict_elastos());
        set(&mut r, "_elastos.drew.elastos", vec![record::format_signed(name, &sk(1), 2, Some("bafya"), None)]);
        r.resolve(name, NOW).unwrap();
        set(&mut r, "_elastos.drew.elastos", vec![record::format_signed(name, &sk(1), 2, Some("bafyb"), None)]);
        assert!(matches!(r.resolve(name, NOW), Err(ResolveError::Equivocation { seq: 2 })));
    }

    #[test]
    fn did_change_is_rejected_even_if_validly_signed_until_repin() {
        let name = "drew.elastos";
        let mut r = resolver(&[], strict_elastos());
        set(&mut r, "_elastos.drew.elastos", vec![record::format_signed(name, &sk(1), 1, None, None)]);
        let original = r.resolve(name, NOW).unwrap().did;

        // Name is hijacked/re-sold: new holder signs with their own key and a higher seq.
        set(&mut r, "_elastos.drew.elastos", vec![record::format_signed(name, &sk(2), 99, None, None)]);
        match r.resolve(name, NOW) {
            Err(ResolveError::PinChanged { pinned, .. }) => assert_eq!(pinned, original),
            other => panic!("expected PinChanged, got {other:?}"),
        }

        assert!(r.unpin(name));
        let res = r.resolve(name, NOW).unwrap();
        assert_eq!(res.pin, PinStatus::New);
        assert_ne!(res.did, original);
    }

    #[test]
    fn downgrade_to_unsigned_is_rejected() {
        let name = "bob";
        let mut r = resolver(&[], Policy::default());
        set(&mut r, "_elastos.bob", vec![record::format_signed(name, &sk(1), 1, None, None)]);
        let did = r.resolve(name, NOW).unwrap().did;
        set(&mut r, "_elastos.bob", vec![format!("elastos-id1 did={did}")]);
        assert!(matches!(r.resolve(name, NOW), Err(ResolveError::Downgrade)));
    }

    #[test]
    fn expiry_and_ambiguity() {
        let name = "bob";
        let mut r = resolver(&[], Policy::default());
        set(&mut r, "_elastos.bob", vec![record::format_signed(name, &sk(1), 1, None, Some(NOW - 1))]);
        assert!(matches!(r.resolve(name, NOW), Err(ResolveError::Expired)));

        let a = record::format_signed(name, &sk(1), 1, None, None);
        let b = record::format_signed(name, &sk(2), 1, None, None);
        set(&mut r, "_elastos.bob", vec![a, b]);
        assert!(matches!(r.resolve(name, NOW), Err(ResolveError::Ambiguous(2))));
    }

    #[test]
    fn expired_newer_record_blocks_older_sequence() {
        let signed = |k, seq, exp| record::format_signed("bob", &sk(k), seq, None, exp);
        let old = signed(1, 1, None);
        let mut r = resolver(&[], Policy::default());
        set(&mut r, "_elastos.bob", vec![old.clone()]);
        r.resolve("bob", NOW).unwrap();

        // A wrong key or a broken signature must not advance the pin.
        let forged = signed(1, 9, Some(NOW - 1)).replace("seq=9", "seq=8");
        let hint = format!("elastos-id1 did={} seq=9 exp=1", didkey::encode(&sk(1).verifying_key()));
        for bad in [signed(2, 9, Some(NOW - 1)), forged, hint] {
            set(&mut r, "_elastos.bob", vec![bad]);
            assert!(matches!(r.resolve("bob", NOW), Err(ResolveError::Expired)));
            assert_eq!(r.pins.pins["bob"].seq, Some(1));
        }

        set(&mut r, "_elastos.bob", vec![signed(1, 2, Some(NOW - 1))]);
        assert!(matches!(r.resolve("bob", NOW), Err(ResolveError::Expired)));
        set(&mut r, "_elastos.bob", vec![old]);
        assert!(matches!(r.resolve("bob", NOW), Err(ResolveError::Rollback { pinned: 2, found: 1 })));
        set(&mut r, "_elastos.bob", vec![signed(1, 3, None)]);
        assert_eq!(r.resolve("bob", NOW).unwrap().seq, Some(3));
    }

    #[test]
    fn expired_record_never_creates_a_pin() {
        let txt = record::format_signed("bob", &sk(1), 1, None, Some(NOW - 1));
        let mut r = resolver(&[("_elastos.bob", vec![txt])], Policy::default());
        assert!(matches!(r.resolve("bob", NOW), Err(ResolveError::Expired)));
        assert!(r.pins.pins.is_empty());
    }

    #[test]
    fn malformed_record_is_an_error_not_a_skip() {
        let mut r = resolver(&[("_elastos.bob", vec!["elastos-id1 seq=1".into()])], Policy::default());
        assert!(matches!(r.resolve("bob", NOW), Err(ResolveError::Record(_))));
    }

    #[test]
    fn unsigned_sequence_cannot_change_signed_state() {
        let mut r = resolver(&[], Policy::default());
        let signed = record::format_signed("bob", &sk(1), 1, None, None);
        set(&mut r, "bob", vec![signed]);
        let did = r.resolve("bob", NOW).unwrap().did;
        for legacy in [false, true] {
            if legacy {
                r.pins.pins.get_mut("bob").unwrap().signed = None;
            }
            let before = r.pins.pins.clone();
            for seq in [1, 2] {
                set(&mut r, "bob", vec![format!("elastos-id1 did={did} seq={seq}")]);
                assert!(matches!(r.resolve("bob", NOW + 1), Err(ResolveError::Downgrade)));
                assert_eq!(r.pins.pins, before);
            }
        }
    }

    #[test]
    fn first_verified_binding_is_new_even_after_unsigned_hint() {
        let mut r = resolver(&[], Policy::default());
        let did = didkey::encode(&sk(1).verifying_key());
        set(&mut r, "bob", vec![format!("elastos-id1 did={did} seq=9")]);
        r.resolve("bob", NOW).unwrap();
        set(&mut r, "bob", vec![record::format_signed("bob", &sk(1), 1, None, None)]);
        assert_eq!(r.resolve("bob", NOW).unwrap().assurance, Assurance::SignedNew);
    }
}
