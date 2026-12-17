//! `elastos-id1` TXT record: parsing, canonical signing message, signing, verifying.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub const PREFIX: &str = "elastos-id1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub did: String,
    pub seq: Option<u64>,
    pub cap: Option<String>,
    pub exp: Option<u64>,
    pub sig: Option<Vec<u8>>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecordError {
    #[error("duplicate key '{0}'")]
    Duplicate(String),
    #[error("malformed token '{0}'")]
    BadToken(String),
    #[error("missing 'did'")]
    MissingDid,
    #[error("invalid value for '{0}'")]
    BadValue(&'static str),
    #[error("'sig' requires 'seq'")]
    SigWithoutSeq,
}

/// Returns `None` if the text is not an `elastos-id1` record at all.
pub fn parse(txt: &str) -> Option<Result<Record, RecordError>> {
    let mut tokens = txt.split_ascii_whitespace();
    if tokens.next()? != PREFIX {
        return None;
    }
    Some(parse_fields(tokens))
}

fn parse_fields<'a>(tokens: impl Iterator<Item = &'a str>) -> Result<Record, RecordError> {
    let (mut did, mut seq, mut cap, mut exp, mut sig) = (None, None, None, None, None);
    for tok in tokens {
        let (k, v) = tok
            .split_once('=')
            .ok_or_else(|| RecordError::BadToken(tok.to_string()))?;
        macro_rules! once {
            ($slot:ident, $val:expr) => {{
                if $slot.is_some() {
                    return Err(RecordError::Duplicate(k.to_string()));
                }
                $slot = Some($val);
            }};
        }
        match k {
            "did" => {
                if v.is_empty() || v.len() > 256 {
                    return Err(RecordError::BadValue("did"));
                }
                once!(did, v.to_string())
            }
            "seq" => once!(seq, v.parse::<u64>().map_err(|_| RecordError::BadValue("seq"))?),
            "exp" => once!(exp, v.parse::<u64>().map_err(|_| RecordError::BadValue("exp"))?),
            "cap" => {
                if v.is_empty() || v.len() > 128 || !v.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    return Err(RecordError::BadValue("cap"));
                }
                once!(cap, v.to_string())
            }
            "sig" => {
                let raw = URL_SAFE_NO_PAD
                    .decode(v)
                    .map_err(|_| RecordError::BadValue("sig"))?;
                if raw.len() != 64 {
                    return Err(RecordError::BadValue("sig"));
                }
                once!(sig, raw)
            }
            _ => {} // unknown keys are ignored (and are not signed)
        }
    }
    let did = did.ok_or(RecordError::MissingDid)?;
    if sig.is_some() && seq.is_none() {
        return Err(RecordError::SigWithoutSeq);
    }
    Ok(Record { did, seq, cap, exp, sig })
}

/// Canonical message the DID holder signs. The name is bound into the message.
pub fn signing_message(name: &str, did: &str, seq: u64, cap: Option<&str>, exp: Option<u64>) -> Vec<u8> {
    format!(
        "elastos-name/v1\nname={name}\ndid={did}\nseq={seq}\ncap={}\nexp={}\n",
        cap.unwrap_or(""),
        exp.unwrap_or(0)
    )
    .into_bytes()
}

/// Verify the record's signature for `name` under `vk`.
pub fn verify(name: &str, rec: &Record, vk: &VerifyingKey) -> bool {
    let (Some(seq), Some(sig)) = (rec.seq, rec.sig.as_ref()) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(sig) else {
        return false;
    };
    let msg = signing_message(name, &rec.did, seq, rec.cap.as_deref(), rec.exp);
    vk.verify_strict(&msg, &sig).is_ok()
}

/// Build a signed TXT value (used by the `sign` CLI command and tests).
pub fn format_signed(
    name: &str,
    sk: &SigningKey,
    seq: u64,
    cap: Option<&str>,
    exp: Option<u64>,
) -> String {
    let did = crate::didkey::encode(&sk.verifying_key());
    let sig = sk.sign(&signing_message(name, &did, seq, cap, exp));
    let mut out = format!("{PREFIX} did={did} seq={seq}");
    if let Some(c) = cap {
        out.push_str(&format!(" cap={c}"));
    }
    if let Some(e) = exp {
        out.push_str(&format!(" exp={e}"));
    }
    out.push_str(&format!(" sig={}", URL_SAFE_NO_PAD.encode(sig.to_bytes())));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    #[test]
    fn signatures_match_dalek_v2_fixture() {
        // Produced by the previous CLI using ed25519-dalek 2.2.0 and key().
        let txt = concat!(
            "elastos-id1 did=did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn ",
            "seq=12 cap=exampleCID exp=2000000000 ",
            "sig=F0GNFHgkji5SqCgbJxWWxZ266R79X4DPQWgFt9YBGvbZgCPZescDKrfe4nO_meIZqJAen-uX9KtoP7j8gH3rAg"
        );
        let name = "alice.elastos";
        let rec = parse(txt).unwrap().unwrap();
        let vk = crate::didkey::decode(&rec.did).unwrap();
        assert!(verify(name, &rec, &vk));
        assert_eq!(format_signed(name, &key(), 12, Some("exampleCID"), Some(2_000_000_000)), txt);
    }

    #[test]
    fn ignores_foreign_txt() {
        assert!(parse("v=spf1 -all").is_none());
        assert!(parse("").is_none());
    }

    #[test]
    fn signed_roundtrip_verifies() {
        let sk = key();
        let txt = format_signed("drew.elastos", &sk, 3, Some("bafyabc"), Some(2_000_000_000));
        let rec = parse(&txt).unwrap().unwrap();
        assert_eq!(rec.seq, Some(3));
        assert!(verify("drew.elastos", &rec, &sk.verifying_key()));
    }

    #[test]
    fn signature_does_not_transfer_to_other_name() {
        let sk = key();
        let rec = parse(&format_signed("drew.elastos", &sk, 1, None, None)).unwrap().unwrap();
        assert!(!verify("mallory.elastos", &rec, &sk.verifying_key()));
    }

    #[test]
    fn tampering_breaks_signature() {
        let sk = key();
        let txt = format_signed("a", &sk, 1, None, None);
        let mut rec = parse(&txt).unwrap().unwrap();
        rec.seq = Some(2);
        assert!(!verify("a", &rec, &sk.verifying_key()));
        let mut rec = parse(&txt).unwrap().unwrap();
        rec.cap = Some("bafyevil".into());
        assert!(!verify("a", &rec, &sk.verifying_key()));
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(parse("elastos-id1 seq=1").unwrap(), Err(RecordError::MissingDid));
        assert_eq!(
            parse("elastos-id1 did=x did=y").unwrap(),
            Err(RecordError::Duplicate("did".into()))
        );
        assert!(parse("elastos-id1 did=x seq=abc").unwrap().is_err());
        assert!(parse("elastos-id1 did=x sig=AAAA seq=1").unwrap().is_err());
        assert_eq!(
            parse(&format!("elastos-id1 did=x sig={}", URL_SAFE_NO_PAD.encode([0u8; 64]))).unwrap(),
            Err(RecordError::SigWithoutSeq)
        );
        assert!(parse("elastos-id1 did=x notkv").unwrap().is_err());
    }
}
