//! Lookup backends. A backend only answers "what TXT records does this DNS name have";
//! it is never trusted to say who owns a name (that is what signatures and pins are for).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand_core::{OsRng, RngCore};

use crate::dns::{build_query, build_query_id, message_id, parse_txt_response, DnsError};

fn map_parse(r: Result<Vec<String>, DnsError>) -> Result<Vec<String>, BackendError> {
    match r {
        Ok(v) => Ok(v),
        Err(DnsError::NxDomain) => Err(BackendError::NotFound),
        Err(e) => Err(BackendError::Protocol(e.to_string())),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("no such name")]
    NotFound,
    #[error("network error: {0}")]
    Network(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

pub trait Backend {
    /// Human-readable label, reported in results (e.g. `doh:https://hnsdoh.com/dns-query`).
    fn label(&self) -> String;
    /// TXT records (one string per record) for a DNS name. A name that exists but has no
    /// TXT records returns `Ok(vec![])`; a non-existent name returns `NotFound`.
    fn txt(&self, name: &str) -> Result<Vec<String>, BackendError>;
}

/// DNS-over-HTTPS (RFC 8484, GET). Lowest trust level: the gateway can lie by omission
/// and sees which names you look up.
pub struct Doh {
    url: String,
    agent: ureq::Agent,
}

impl Doh {
    pub fn new(url: &str) -> Result<Self, BackendError> {
        if !url.starts_with("https://") {
            return Err(BackendError::Protocol("DoH URL must start with https://".into()));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(10))
            .build();
        Ok(Self { url: url.to_string(), agent })
    }
}

impl Backend for Doh {
    fn label(&self) -> String {
        format!("doh:{}", self.url)
    }

    fn txt(&self, name: &str) -> Result<Vec<String>, BackendError> {
        let query = build_query(name).map_err(|e| BackendError::Protocol(e.to_string()))?;
        let sep = if self.url.contains('?') { '&' } else { '?' };
        let url = format!("{}{}dns={}", self.url, sep, URL_SAFE_NO_PAD.encode(&query));
        let resp = self
            .agent
            .get(&url)
            .set("Accept", "application/dns-message")
            .call()
            .map_err(|e| BackendError::Network(e.to_string()))?;
        let mut body = Vec::new();
        resp.into_reader()
            .take(65_536)
            .read_to_end(&mut body)
            .map_err(|e| BackendError::Network(e.to_string()))?;
        map_parse(parse_txt_response(&body, &query))
    }
}

/// Plain DNS (UDP, falling back to TCP when the TC bit is set) to one server, e.g. a local
/// Handshake resolver (Dit/hnsd) or your own authoritative server. Medium trust: you trust
/// that server (and the path to it), but not a third-party DoH gateway.
pub struct PlainDns {
    target: String,
    addr: SocketAddr,
    timeout: Duration,
}

impl PlainDns {
    pub fn new(target: &str) -> Result<Self, BackendError> {
        Self::with_timeout(target, Duration::from_secs(5))
    }

    pub fn with_timeout(target: &str, timeout: Duration) -> Result<Self, BackendError> {
        let addr = target
            .to_socket_addrs()
            .map_err(|e| BackendError::Protocol(format!("bad DNS server '{target}' (use host:port): {e}")))?
            .next()
            .ok_or_else(|| BackendError::Protocol(format!("no address for '{target}'")))?;
        Ok(Self { target: target.to_string(), addr, timeout })
    }

    fn udp(&self, query: &[u8], id: u16) -> Result<Vec<u8>, BackendError> {
        let net = |e: std::io::Error| BackendError::Network(e.to_string());
        let bind = if self.addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = UdpSocket::bind(bind).map_err(net)?;
        sock.connect(self.addr).map_err(net)?;
        sock.send(query).map_err(net)?;
        let deadline = Instant::now() + self.timeout;
        let mut buf = vec![0u8; 4096];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(BackendError::Network("timeout waiting for DNS reply".into()));
            }
            sock.set_read_timeout(Some(left)).map_err(net)?;
            let n = sock.recv(&mut buf).map_err(net)?;
            // Ignore anything that does not echo our random id (stray or spoofed packets).
            if message_id(&buf[..n]) == Some(id) {
                buf.truncate(n);
                return Ok(buf);
            }
        }
    }

    fn tcp(&self, query: &[u8], id: u16) -> Result<Vec<u8>, BackendError> {
        let net = |e: std::io::Error| BackendError::Network(e.to_string());
        let mut s = TcpStream::connect_timeout(&self.addr, self.timeout).map_err(net)?;
        s.set_read_timeout(Some(self.timeout)).map_err(net)?;
        s.set_write_timeout(Some(self.timeout)).map_err(net)?;
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(query);
        s.write_all(&framed).map_err(net)?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).map_err(net)?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut buf).map_err(net)?;
        if message_id(&buf) != Some(id) {
            return Err(BackendError::Protocol("TCP reply id mismatch".into()));
        }
        Ok(buf)
    }
}

impl Backend for PlainDns {
    fn label(&self) -> String {
        format!("dns:{}", self.target)
    }

    fn txt(&self, name: &str) -> Result<Vec<String>, BackendError> {
        let id = (OsRng.next_u32() & 0xFFFF) as u16;
        let query = build_query_id(name, id).map_err(|e| BackendError::Protocol(e.to_string()))?;
        match parse_txt_response(&self.udp(&query, id)?, &query) {
            Err(DnsError::TcBitSet) => map_parse(parse_txt_response(&self.tcp(&query, id)?, &query)),
            other => map_parse(other),
        }
    }
}

/// In-memory zone data, for tests and offline demos (`--static file.json`).
#[derive(Default)]
pub struct StaticBackend {
    pub records: HashMap<String, Vec<String>>,
}

impl StaticBackend {
    pub fn from_json(text: &str) -> Result<Self, String> {
        let records: HashMap<String, Vec<String>> =
            serde_json::from_str(text).map_err(|e| e.to_string())?;
        Ok(Self { records })
    }
}

impl Backend for StaticBackend {
    fn label(&self) -> String {
        "static".to_string()
    }

    fn txt(&self, name: &str) -> Result<Vec<String>, BackendError> {
        self.records.get(name).cloned().ok_or(BackendError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::tests::response;
    use std::net::TcpListener;
    use std::thread;

    fn with_id(mut resp: Vec<u8>, req: &[u8]) -> Vec<u8> {
        resp[0] = req[0];
        resp[1] = req[1];
        resp
    }

    fn udp_server(reply: impl FnOnce(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> (u16, thread::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = sock.recv_from(&mut buf).unwrap();
            for r in reply(&buf[..n]) {
                sock.send_to(&r, from).unwrap();
            }
        });
        (port, h)
    }

    #[test]
    fn udp_roundtrip() {
        let (port, h) = udp_server(|q| vec![with_id(response(0, &[vec!["elastos-id1 did=x"]]), q)]);
        let b = PlainDns::new(&format!("127.0.0.1:{port}")).unwrap();
        assert_eq!(b.txt("x.test").unwrap(), vec!["elastos-id1 did=x".to_string()]);
        assert_eq!(b.label(), format!("dns:127.0.0.1:{port}"));
        h.join().unwrap();
    }

    #[test]
    fn nxdomain_is_not_found() {
        let (port, h) = udp_server(|q| vec![with_id(response(3, &[]), q)]);
        let b = PlainDns::new(&format!("127.0.0.1:{port}")).unwrap();
        assert!(matches!(b.txt("x.test"), Err(BackendError::NotFound)));
        h.join().unwrap();
    }

    #[test]
    fn packets_with_wrong_id_are_ignored() {
        // Spoofed/stray reply first, then the real one: the real one must win.
        let (port, h) = udp_server(|q| {
            let mut bad = with_id(response(0, &[vec!["elastos-id1 did=evil"]]), q);
            bad[0] ^= 0xFF;
            vec![bad, with_id(response(0, &[vec!["elastos-id1 did=good"]]), q)]
        });
        let b = PlainDns::new(&format!("127.0.0.1:{port}")).unwrap();
        assert_eq!(b.txt("x.test").unwrap(), vec!["elastos-id1 did=good".to_string()]);
        h.join().unwrap();
    }

    #[test]
    fn only_wrong_id_times_out() {
        let (port, h) = udp_server(|q| {
            let mut bad = with_id(response(0, &[vec!["elastos-id1 did=evil"]]), q);
            bad[1] ^= 0xFF;
            vec![bad]
        });
        let b = PlainDns::with_timeout(&format!("127.0.0.1:{port}"), Duration::from_millis(300)).unwrap();
        assert!(matches!(b.txt("x.test"), Err(BackendError::Network(_))));
        h.join().unwrap();
    }

    #[test]
    fn tc_bit_falls_back_to_tcp() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let udp = thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = sock.recv_from(&mut buf).unwrap();
            let mut r = with_id(response(0, &[]), &buf[..n]);
            r[2] |= 0x02; // TC
            sock.send_to(&r, from).unwrap();
        });
        let tcp = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut len = [0u8; 2];
            s.read_exact(&mut len).unwrap();
            let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut q).unwrap();
            let r = with_id(response(0, &[vec!["elastos-id1 did=viatcp"]]), &q);
            s.write_all(&(r.len() as u16).to_be_bytes()).unwrap();
            s.write_all(&r).unwrap();
        });
        let b = PlainDns::new(&format!("127.0.0.1:{port}")).unwrap();
        assert_eq!(b.txt("x.test").unwrap(), vec!["elastos-id1 did=viatcp".to_string()]);
        udp.join().unwrap();
        tcp.join().unwrap();
    }

    #[test]
    fn rejects_unparsable_server() {
        assert!(PlainDns::new("not a server").is_err());
    }
}
