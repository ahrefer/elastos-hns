//! Tiny DNS wire-format helpers for TXT lookups (RFC 1035 / RFC 8484 payloads).

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DnsError {
    #[error("bad name for DNS query")]
    BadName,
    #[error("response truncated or too short")]
    Truncated,
    #[error("response has the TC (truncated) bit set; retry over TCP")]
    TcBitSet,
    #[error("malformed DNS response")]
    Malformed,
    #[error("not a DNS response")]
    NotResponse,
    #[error("name does not exist (NXDOMAIN)")]
    NxDomain,
    #[error("DNS server returned rcode {0}")]
    Rcode(u8),
}

const TYPE_TXT: u16 = 16;

/// Query with id 0 (RFC 8484 recommends 0 for DoH).
pub fn build_query(name: &str) -> Result<Vec<u8>, DnsError> {
    build_query_id(name, 0)
}

/// Header id of a DNS message, if long enough.
pub fn message_id(buf: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.first()?, *buf.get(1)?]))
}

pub fn build_query_id(name: &str, id: u16) -> Result<Vec<u8>, DnsError> {
    // RD set, one question.
    let [hi, lo] = id.to_be_bytes();
    let mut q = vec![hi, lo, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err(DnsError::BadName);
        }
        q.push(b.len() as u8);
        q.extend_from_slice(b);
    }
    q.push(0);
    q.extend_from_slice(&[0, TYPE_TXT as u8, 0, 1]);
    Ok(q)
}

fn be16(buf: &[u8], pos: usize) -> Result<u16, DnsError> {
    let b = buf.get(pos..pos + 2).ok_or(DnsError::Truncated)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize, DnsError> {
    loop {
        let len = *buf.get(pos).ok_or(DnsError::Truncated)? as usize;
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return Err(DnsError::Truncated);
            }
            return Ok(pos + 2);
        }
        if len & 0xC0 != 0 {
            return Err(DnsError::Malformed);
        }
        pos += 1 + len;
    }
}

/// Parse a DNS response and return the text of every TXT record in the answer
/// section (character strings of one record are concatenated).
pub fn parse_txt_response(buf: &[u8]) -> Result<Vec<String>, DnsError> {
    if buf.len() < 12 {
        return Err(DnsError::Truncated);
    }
    let flags = be16(buf, 2)?;
    if flags & 0x8000 == 0 {
        return Err(DnsError::NotResponse);
    }
    if flags & 0x0200 != 0 {
        return Err(DnsError::TcBitSet);
    }
    match (flags & 0x000F) as u8 {
        0 => {}
        3 => return Err(DnsError::NxDomain),
        other => return Err(DnsError::Rcode(other)),
    }
    let qd = be16(buf, 4)? as usize;
    let an = be16(buf, 6)? as usize;
    if qd > 4 || an > 64 {
        return Err(DnsError::Malformed);
    }
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)? + 4;
        if pos > buf.len() {
            return Err(DnsError::Truncated);
        }
    }
    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        let ty = be16(buf, pos)?;
        let rdlen = be16(buf, pos + 8)? as usize;
        pos += 10;
        let end = pos.checked_add(rdlen).ok_or(DnsError::Malformed)?;
        if end > buf.len() {
            return Err(DnsError::Truncated);
        }
        if ty == TYPE_TXT {
            let mut p = pos;
            let mut joined = Vec::new();
            while p < end {
                let l = buf[p] as usize;
                p += 1;
                if p + l > end {
                    return Err(DnsError::Malformed);
                }
                joined.extend_from_slice(&buf[p..p + l]);
                p += l;
            }
            if let Ok(s) = String::from_utf8(joined) {
                out.push(s);
            }
        }
        pos = end;
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build a response with the given TXT strings (each Vec<&str> is one RR with
    /// several character strings). Uses a compression pointer for the answer name.
    pub fn response(rcode: u8, rrs: &[Vec<&str>]) -> Vec<u8> {
        let mut r = vec![0, 0, 0x81, 0x80 | rcode, 0, 1, 0, rrs.len() as u8, 0, 0, 0, 0];
        r.extend_from_slice(&build_query("x.test").unwrap()[12..]); // question
        for rr in rrs {
            r.extend_from_slice(&[0xC0, 12]); // pointer to question name
            r.extend_from_slice(&[0, 16, 0, 1, 0, 0, 0, 60]);
            let mut rdata = Vec::new();
            for s in rr {
                rdata.push(s.len() as u8);
                rdata.extend_from_slice(s.as_bytes());
            }
            r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            r.extend_from_slice(&rdata);
        }
        r
    }

    #[test]
    fn query_has_expected_shape() {
        let q = build_query("_elastos.drew").unwrap();
        assert_eq!(&q[..4], &[0, 0, 1, 0]);
        assert_eq!(q[12], 8); // "_elastos"
        assert_eq!(&q[q.len() - 4..], &[0, 16, 0, 1]);
        assert!(build_query("a..b").is_err());
    }

    #[test]
    fn parses_multi_string_txt_with_compression() {
        let resp = response(0, &[vec!["elastos-id1 ", "did=abc"], vec!["other"]]);
        assert_eq!(
            parse_txt_response(&resp).unwrap(),
            vec!["elastos-id1 did=abc".to_string(), "other".to_string()]
        );
    }

    #[test]
    fn maps_error_codes() {
        assert_eq!(parse_txt_response(&response(3, &[])), Err(DnsError::NxDomain));
        assert_eq!(parse_txt_response(&response(2, &[])), Err(DnsError::Rcode(2)));
        assert_eq!(parse_txt_response(&response(0, &[])).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        assert!(parse_txt_response(&[]).is_err());
        assert!(parse_txt_response(&[0u8; 11]).is_err());
        let mut resp = response(0, &[vec!["hello"]]);
        for cut in 0..resp.len() {
            let _ = parse_txt_response(&resp[..cut]); // must not panic
        }
        resp[8] = 0xFF; // absurd counts
        let _ = parse_txt_response(&resp);
        let mut query_not_response = response(0, &[]);
        query_not_response[2] = 0x01;
        assert_eq!(parse_txt_response(&query_not_response), Err(DnsError::NotResponse));
    }
}
