//! Endpoint probing: what a live TLS or SSH server offers.
//!
//! Only explicit targets are probed: no ranges, no port scans. Probes are
//! sequential with a timeout and a pause between connections, and never send
//! application data. Probe only hosts you are authorized to test.

pub mod allow;
pub mod cert;
pub mod ssh;
pub mod starttls;
pub mod tls;
pub mod wire;

use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use starttls::Starttls;

/// Probe settings.
#[derive(Debug, Clone)]
pub struct Options {
    pub timeout: Duration,
    pub delay: Duration,
    /// When set, every target must be on it or the run stops before connecting.
    pub allow: Option<allow::AllowList>,
}

/// Most targets in one run: a probe is a check of listed hosts, not a sweep.
pub const MAX_TARGETS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    Tls(Option<Starttls>),
    Ssh,
}

fn parse_endpoint(text: &str) -> Result<(Proto, Target), ProbeError> {
    let schemes: [(&str, Proto, u16); 4] = [
        ("ssh://", Proto::Ssh, 22),
        ("smtp://", Proto::Tls(Some(Starttls::Smtp)), 587),
        ("imap://", Proto::Tls(Some(Starttls::Imap)), 143),
        ("tls://", Proto::Tls(None), 443),
    ];
    for (prefix, proto, port) in schemes {
        if let Some(rest) = text.strip_prefix(prefix) {
            return Ok((proto, Target::parse(rest, port)?));
        }
    }
    Ok((Proto::Tls(None), Target::parse(text, 443)?))
}

/// Probe each target and build a report the normal writers can render. An
/// unreachable target is an issue (the run is partial), never silently skipped.
pub fn probe_all(
    targets: &[String],
    opts: &Options,
    registry: &crate::registry::Registry,
) -> Result<crate::detector::ScanReport, ProbeError> {
    use crate::detector::{ScanIssue, ScanReport};
    if targets.len() > MAX_TARGETS {
        return Err(ProbeError::BadTarget(format!(
            "{} targets given, the limit is {MAX_TARGETS}",
            targets.len()
        )));
    }
    let endpoints: Vec<(Proto, Target)> = targets
        .iter()
        .map(|t| parse_endpoint(t))
        .collect::<Result<_, _>>()?;
    // Check everything before the first connection: a forbidden host stops the run.
    if let Some(allow) = &opts.allow
        && let Some((_, t)) = endpoints.iter().find(|(_, t)| !allow.allows(t))
    {
        return Err(ProbeError::BadTarget(format!(
            "{} is not on the allow list",
            t.display()
        )));
    }
    let mut report = ScanReport::default();
    for (i, (proto, target)) in endpoints.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(opts.delay);
        }
        let symbol = target.display();
        match proto {
            Proto::Tls(starttls) => {
                let path = format!("tls://{symbol}");
                let mut transport = TcpTransport::new(target.clone(), opts.timeout, opts.delay);
                transport.starttls = *starttls;
                match tls::probe(&transport, target.server_name()) {
                    Ok(r) => {
                        report.files_scanned += 1;
                        report.findings.extend(tls::findings(&path, &symbol, &r));
                        match r.suite_preference {
                            Some(tls::SuitePreference::Server(top)) => report.notes.push(format!(
                                "{path}: the server chooses its own TLS 1.2 cipher order; its first choice is {}",
                                top.name
                            )),
                            Some(tls::SuitePreference::Client) => report.notes.push(format!(
                                "{path}: the server follows the client's TLS 1.2 cipher order, so a weak suite it still accepts can be negotiated"
                            )),
                            None => {}
                        }
                        if r.failed_exchanges > 0 {
                            report.notes.push(format!(
                                "{path}: {} probe connection(s) failed after the first answered \
                                 (rate limit or reset?); results may be incomplete",
                                r.failed_exchanges
                            ));
                        }
                        report.notes.push(format!(
                            "{path} offers {}",
                            if r.versions.is_empty() {
                                "no TLS version this probe recognises".to_string()
                            } else {
                                r.versions.join(", ")
                            }
                        ));
                        if r.versions
                            .iter()
                            .any(|v| matches!(*v, "TLS 1.3" | "TLS 1.2"))
                        {
                            std::thread::sleep(opts.delay);
                            match cert::fetch(target, opts.timeout, *starttls) {
                                Ok(chain) => {
                                    let (f, warnings) = cert::findings(&path, &symbol, &chain);
                                    report.findings.extend(f);
                                    report.notes.extend(warnings);
                                }
                                // The endpoint answered, so this is a gap in the inventory, said out loud.
                                Err(e) => report
                                    .notes
                                    .push(format!("{path}: certificate not collected: {e}")),
                            }
                        } else {
                            report.notes.push(format!(
                                "{path}: certificate not collected: needs TLS 1.2 or 1.3"
                            ));
                        }
                    }
                    Err(e) => report.issues.push(ScanIssue {
                        path,
                        message: e.to_string(),
                    }),
                }
            }
            Proto::Ssh => {
                let path = format!("ssh://{symbol}");
                match ssh::fetch(target, opts.timeout) {
                    Ok(r) => {
                        report.files_scanned += 1;
                        report.findings.extend(ssh::findings(&path, &symbol, &r));
                    }
                    Err(e) => report.issues.push(ScanIssue {
                        path,
                        message: e.to_string(),
                    }),
                }
            }
        }
    }
    for finding in &mut report.findings {
        crate::policy::apply(registry, finding);
    }
    crate::finding::sort_findings(&mut report.findings);
    report.issues.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(report)
}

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
            match tail {
                "" => (h, None),
                _ => (
                    h,
                    Some(
                        tail.strip_prefix(':')
                            .ok_or_else(|| bad("expected `:port` after `]`"))?,
                    ),
                ),
            }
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
    pub starttls: Option<Starttls>,
}

impl TcpTransport {
    pub fn new(target: Target, timeout: Duration, delay: Duration) -> Self {
        TcpTransport {
            target,
            timeout,
            delay,
            first: std::cell::Cell::new(true),
            starttls: None,
        }
    }
}

/// Resolve and connect, then run the STARTTLS exchange when the target needs one.
///
/// Each resolved address (at most 4, so a blackholed IPv6 address does not hide a working
/// IPv4 one) gets an equal share of `timeout` to connect. The returned deadline starts
/// after the connection is made and covers STARTTLS and everything that follows, so a slow
/// connect cannot make a healthy server look silent.
pub(crate) fn connect(
    target: &Target,
    timeout: Duration,
    starttls: Option<Starttls>,
) -> Result<(TcpStream, Instant), ProbeError> {
    let addrs: Vec<_> = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| ProbeError::Unreachable(format!("cannot resolve {}: {e}", target.host)))?
        .take(4)
        .collect();
    if addrs.is_empty() {
        return Err(ProbeError::Unreachable("no address".into()));
    }
    let share = (timeout / u32::try_from(addrs.len()).unwrap_or(1)).max(Duration::from_millis(250));
    let mut last = String::new();
    let mut connected = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, share.min(timeout)) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(e) => last = e.to_string(),
        }
    }
    let mut stream = connected.ok_or(ProbeError::Unreachable(last))?;
    let deadline = Instant::now() + timeout;
    if let Some(kind) = starttls {
        starttls::negotiate(kind, &mut stream, deadline)
            .map_err(|e| ProbeError::Unreachable(format!("STARTTLS: {e}")))?;
    }
    Ok((stream, deadline))
}

/// One write that cannot outlast `deadline` (the write-side twin of [`read_by`]).
pub(crate) fn write_by(
    stream: &mut TcpStream,
    deadline: Instant,
    buf: &[u8],
) -> std::io::Result<usize> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    let _ = stream.set_write_timeout(Some(left)); // see `read_by`
    stream.write(buf)
}

/// Write all of `data` before `deadline`.
pub(crate) fn write_all_by(
    stream: &mut TcpStream,
    deadline: Instant,
    mut data: &[u8],
) -> std::io::Result<()> {
    while !data.is_empty() {
        match write_by(stream, deadline, data)? {
            0 => return Err(std::io::ErrorKind::WriteZero.into()),
            n => data = &data[n..],
        }
    }
    Ok(())
}

/// One read that cannot outlast `deadline`: the socket timeout is reset to the time
/// left before every read, so a server dripping bytes cannot stretch an exchange.
pub(crate) fn read_by(
    stream: &mut TcpStream,
    deadline: Instant,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    // macOS refuses to set a timeout (EINVAL) on a socket whose peer has already closed, even
    // with bytes still buffered. The read then returns that data or EOF at once, so the failure
    // is safe to ignore: the deadline check above still bounds every call that can block.
    let _ = stream.set_read_timeout(Some(left));
    stream.read(buf)
}

/// Read exactly `buf.len()` bytes before `deadline`, or fewer on EOF or timeout.
fn read_full(stream: &mut TcpStream, deadline: Instant, buf: &mut [u8]) -> usize {
    let mut filled = 0;
    while filled < buf.len() {
        match read_by(stream, deadline, &mut buf[filled..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    filled
}

/// Read one TLS record (header plus body) before `deadline`; whatever arrived if it ends early.
fn read_record(stream: &mut TcpStream, deadline: Instant) -> Vec<u8> {
    let mut out = vec![0u8; 5];
    if read_full(stream, deadline, &mut out) < 5 {
        out.clear();
        return out;
    }
    let len = usize::from(u16::from_be_bytes([out[3], out[4]]));
    let mut body = vec![0u8; len.min(16_640)];
    let got = read_full(stream, deadline, &mut body);
    body.truncate(got);
    out.extend_from_slice(&body);
    out
}

impl Transport for TcpTransport {
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, ProbeError> {
        if !self.first.replace(false) {
            std::thread::sleep(self.delay);
        }
        let (mut stream, deadline) = connect(&self.target, self.timeout, self.starttls)?;
        if write_all_by(&mut stream, deadline, request).is_err() {
            return Ok(Vec::new());
        }
        Ok(read_record(&mut stream, deadline))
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
    fn a_server_dripping_bytes_cannot_outlast_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut b = [0u8; 8];
            let _ = s.read(&mut b);
            // A record header promising a long body, then one byte at a time.
            for byte in [0x16, 3, 3, 0x10, 0x00]
                .into_iter()
                .chain(std::iter::repeat_n(0u8, 40))
            {
                if s.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
        });
        let t = TcpTransport::new(
            Target {
                host: "127.0.0.1".into(),
                port,
            },
            Duration::from_millis(400),
            Duration::ZERO,
        );
        let start = Instant::now();
        let _ = t.exchange(b"x");
        assert!(
            start.elapsed() < Duration::from_millis(1500),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn a_dual_stack_name_connects_over_whichever_address_works() {
        // `localhost` may resolve to ::1 first; the server listens on IPv4 only.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut b = [0u8; 8];
            let _ = s.read(&mut b);
            let _ = s.write_all(&[0x15, 3, 3, 0, 2, 2, 40]);
        });
        let t = TcpTransport::new(
            Target {
                host: "localhost".into(),
                port,
            },
            Duration::from_secs(2),
            Duration::ZERO,
        );
        let reply = t.exchange(b"x").unwrap();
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
