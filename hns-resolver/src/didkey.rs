//! Minimal `did:key` support for Ed25519 (multicodec 0xed01, base58btc).

use ed25519_dalek::VerifyingKey;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DidError {
    #[error("not a did:key identifier")]
    NotDidKey,
    #[error("unsupported key type (only Ed25519 did:key is supported)")]
    Unsupported,
    #[error("malformed did:key")]
    Malformed,
}

pub fn encode(vk: &VerifyingKey) -> String {
    let mut bytes = vec![0xed, 0x01];
    bytes.extend_from_slice(vk.as_bytes());
    format!("did:key:z{}", bs58::encode(bytes).into_string())
}

pub fn decode(did: &str) -> Result<VerifyingKey, DidError> {
    let rest = did.strip_prefix("did:key:z").ok_or(DidError::NotDidKey)?;
    if rest.contains('#') || rest.contains('/') || rest.contains('?') {
        return Err(DidError::Malformed);
    }
    let bytes = bs58::decode(rest).into_vec().map_err(|_| DidError::Malformed)?;
    if bytes.len() != 34 || bytes[0] != 0xed || bytes[1] != 0x01 {
        return Err(DidError::Unsupported);
    }
    let arr: [u8; 32] = bytes[2..].try_into().map_err(|_| DidError::Malformed)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| DidError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn roundtrip() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let did = encode(&sk.verifying_key());
        assert!(did.starts_with("did:key:z6Mk"));
        assert_eq!(decode(&did).unwrap(), sk.verifying_key());
    }

    #[test]
    fn rejects_other_methods_and_garbage() {
        assert_eq!(decode("did:web:example.com"), Err(DidError::NotDidKey));
        assert_eq!(decode("did:key:z0OIl"), Err(DidError::Malformed));
        assert_eq!(decode("did:key:z6Mk#frag"), Err(DidError::Malformed));
        // valid base58 but wrong multicodec/length
        assert_eq!(
            decode(&format!("did:key:z{}", bs58::encode([1u8; 34]).into_string())),
            Err(DidError::Unsupported)
        );
    }
}
