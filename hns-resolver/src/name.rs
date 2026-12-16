//! Name normalization and zone matching.

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NameError {
    #[error("empty name")]
    Empty,
    #[error("name too long")]
    TooLong,
    #[error("invalid label '{0}' (use lowercase a-z, 0-9, '-'; punycode for unicode)")]
    BadLabel(String),
}

/// Lowercase, strip a trailing `/` or `.`, validate labels.
pub fn normalize(input: &str) -> Result<String, NameError> {
    let s = input
        .trim()
        .trim_end_matches('/')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if s.is_empty() {
        return Err(NameError::Empty);
    }
    if s.len() > 253 {
        return Err(NameError::TooLong);
    }
    for label in s.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(NameError::BadLabel(label.to_string()));
        }
    }
    Ok(s)
}

/// True if `name` is `zone` itself or a subdomain of it.
pub fn in_zone(name: &str, zone: &str) -> bool {
    name == zone
        || (name.len() > zone.len() + 1
            && name.ends_with(zone)
            && name.as_bytes()[name.len() - zone.len() - 1] == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_trailing_slash_and_case() {
        assert_eq!(normalize("Drew/").unwrap(), "drew");
        assert_eq!(normalize("Drew.Elastos.").unwrap(), "drew.elastos");
    }

    #[test]
    fn rejects_bad_names() {
        assert!(normalize("").is_err());
        assert!(normalize("a..b").is_err());
        assert!(normalize("-a").is_err());
        assert!(normalize("a b").is_err());
        assert!(normalize("дрю").is_err());
        assert!(normalize("_elastos.drew").is_err());
    }

    #[test]
    fn zone_matching_is_label_aware() {
        assert!(in_zone("drew.elastos", "elastos"));
        assert!(in_zone("elastos", "elastos"));
        assert!(!in_zone("drewelastos", "elastos"));
        assert!(!in_zone("drew.elastos2", "elastos"));
        assert!(in_zone("a.b.elastos", "elastos"));
    }
}
