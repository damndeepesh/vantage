//! Endpoint probing: what a live TLS or SSH server offers.
//!
//! Only explicit targets are probed: no ranges, no port scans. Probes are
//! sequential with a timeout and a pause between connections, and never send
//! application data. Probe only hosts you are authorized to test.

pub mod tls;
pub mod wire;

use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Why a probe could not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// The connection could not be made.
    Unreachable(String),
    /// The target string is not `host` or `host:port`.
    BadTarget(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProbeError::Unreachable(why) => write!(f, "unreachable: {why}"),
            ProbeError::BadTarget(why) => write!(f, "bad target: {why}"),
        }
    }
}

impl std::error::Error for ProbeError {}

/// One question to a server: send bytes, get back its first reply (possibly empty
/// when it stays silent or hangs up). Only a failed connection is an error.
pub trait Transport {
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, ProbeError>;
}

/// A host and port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// `host`, `host:port` or `[v6]:port`; `default_port` when none is given.
    pub fn parse(text: &str, default_port: u16) -> Result<Target, ProbeError> {
        let bad = |why: &str| ProbeError::BadTarget(format!("`{text}`: {why}"));
        if text.is_empty() || text.contains(['/', ' ']) {
            return Err(bad("expected host or host:port"));
        }
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (h, tail) = rest.split_once(']').ok_or_else(|| bad("missing `]`"))?;
            (h, tail.strip_prefix(':'))
        } else if text.matches(':').count() > 1 {
            return Err(bad("wrap an IPv6 address in brackets"));
        } else {
            match text.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (text, None),
            }
        };
        if host.is_empty() {
            return Err(bad("empty host"));
        }
        let port = match port {
            None => default_port,
            Some(p) => p.parse().map_err(|_| bad("invalid port"))?,
        };
        if port == 0 {
            return Err(bad("invalid port"));
        }
        Ok(Target {
            host: host.to_string(),
            port,
        })
    }

    /// `host:port`, bracketed for IPv6.
    pub fn display(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// SNI value: a DNS name, never an IP literal.
    pub fn server_name(&self) -> Option<&str> {
        (self.host.parse::<std::net::IpAddr>().is_err()).then_some(self.host.as_str())
    }
}

/// Real sockets, one connection per question.
pub struct TcpTransport {
    pub target: Target,
    pub timeout: Duration,
    /// Pause before each connection after the first, so a target is not hammered.
    pub delay: Duration,
    pub first: std::cell::Cell<bool>,
}

impl TcpTransport {
    pub fn new(target: Target, timeout: Duration, delay: Duration) -> Self {
        TcpTransport {
            target,
            timeout,
            delay,
            first: std::cell::Cell::new(true),
        }
    }
}

/// Read one TLS record (header plus body), or whatever arrives before EOF or timeout.
fn read_record(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = vec![0u8; 5];
    if stream.read_exact(&mut out).is_err() {
        return Vec::new();
    }
    let len = usize::from(u16::from_be_bytes([out[3], out[4]]));
    let mut body = vec![0u8; len.min(16_640)];
    let got = stream.read(&mut body).unwrap_or(0);
    let mut filled = got;
    while filled < body.len() {
        match stream.read(&mut body[filled..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    body.truncate(filled);
    out.extend_from_slice(&body);
    out
}

impl Transport for TcpTransport {
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, ProbeError> {
        if !self.first.replace(false) {
            std::thread::sleep(self.delay);
        }
        let addr = (self.target.host.as_str(), self.target.port)
            .to_socket_addrs()
            .map_err(|e| {
                ProbeError::Unreachable(format!("cannot resolve {}: {e}", self.target.host))
            })?
            .next()
            .ok_or_else(|| ProbeError::Unreachable("no address".into()))?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)
            .map_err(|e| ProbeError::Unreachable(e.to_string()))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        if stream.write_all(request).is_err() {
            return Ok(Vec::new());
        }
        Ok(read_record(&mut stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn targets_parse_with_default_ports_and_reject_junk() {
        let t = Target::parse("example.com", 443).unwrap();
        assert_eq!((t.host.as_str(), t.port), ("example.com", 443));
        assert_eq!(Target::parse("example.com:8443", 443).unwrap().port, 8443);
        let v6 = Target::parse("[::1]:4433", 443).unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", 4433));
        assert_eq!(v6.display(), "[::1]:4433");
        assert!(v6.server_name().is_none());
        assert_eq!(
            Target::parse("example.com", 1).unwrap().server_name(),
            Some("example.com")
        );
        for bad in [
            "", "a b", "http://x", "x:0", "x:99999", "x:abc", "::1", "[::1", ":443",
        ] {
            assert!(Target::parse(bad, 443).is_err(), "{bad}");
        }
    }

    #[test]
    fn tcp_transport_round_trips_with_a_loopback_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"hello");
            s.write_all(&[0x15, 3, 3, 0, 2, 2, 40]).unwrap();
        });
        let t = TcpTransport::new(
            Target {
                host: "127.0.0.1".into(),
                port,
            },
            Duration::from_secs(2),
            Duration::ZERO,
        );
        let reply = t.exchange(b"hello").unwrap();
        server.join().unwrap();
        assert_eq!(
            wire::parse_reply(&reply),
            wire::Reply::Alert { description: 40 }
        );
    }

    #[test]
    fn a_closed_port_is_unreachable_and_a_silent_server_is_an_empty_reply() {
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let t = TcpTransport::new(
            Target {
                host: "127.0.0.1".into(),
                port: closed,
            },
            Duration::from_millis(500),
            Duration::ZERO,
        );
        assert!(matches!(t.exchange(b"x"), Err(ProbeError::Unreachable(_))));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (_s, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(2));
        });
        let t = TcpTransport::new(
            Target {
                host: "127.0.0.1".into(),
                port,
            },
            Duration::from_millis(300),
            Duration::ZERO,
        );
        assert!(t.exchange(b"x").unwrap().is_empty());
    }
}
