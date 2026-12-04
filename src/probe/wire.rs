//! TLS wire format: build a ClientHello, parse the reply. Pure functions, no I/O.
//!
//! A probe offers one named group (or one cipher suite) per connection and reads
//! only the first server record: a ServerHello, a HelloRetryRequest or an alert.
//! Nothing here completes a handshake or sends application data.

/// Random of a HelloRetryRequest (RFC 8446 section 4.1.3): SHA-256("HelloRetryRequest").
pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub const TLS_1_0: u16 = 0x0301;
pub const TLS_1_1: u16 = 0x0302;
pub const TLS_1_2: u16 = 0x0303;
pub const TLS_1_3: u16 = 0x0304;

/// TLS 1.3 suites, offered so a 1.3 server can answer.
pub const TLS13_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

/// Signature algorithms offered; broad so a server is not forced to refuse on this.
const SIGNATURE_ALGORITHMS: [u16; 10] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601,
];

/// What to put in a ClientHello.
#[derive(Debug, Clone)]
pub struct Hello<'a> {
    pub server_name: Option<&'a str>,
    /// Version in the legacy `client_version` field.
    pub client_version: u16,
    pub suites: &'a [u16],
    pub groups: &'a [u16],
    /// `supported_versions` extension; present only for TLS 1.3 hellos.
    pub versions: Option<&'a [u16]>,
}

fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    put16(out, kind);
    put16(out, u16::try_from(data.len()).expect("extension fits"));
    out.extend_from_slice(data);
}

fn list16(items: &[u16]) -> Vec<u8> {
    let mut v = Vec::new();
    put16(&mut v, u16::try_from(items.len() * 2).expect("list fits"));
    for i in items {
        put16(&mut v, *i);
    }
    v
}

/// A TLS record carrying one ClientHello.
pub fn client_hello(h: &Hello<'_>) -> Vec<u8> {
    let mut ext = Vec::new();
    if let Some(name) = h.server_name {
        let mut sni = Vec::new();
        put16(&mut sni, u16::try_from(name.len() + 3).expect("name fits"));
        sni.push(0);
        put16(&mut sni, u16::try_from(name.len()).expect("name fits"));
        sni.extend_from_slice(name.as_bytes());
        extension(&mut ext, 0x0000, &sni);
    }
    extension(&mut ext, 0x000a, &list16(h.groups));
    extension(&mut ext, 0x000b, &[1, 0]);
    extension(&mut ext, 0x000d, &list16(&SIGNATURE_ALGORITHMS));
    if let Some(versions) = h.versions {
        let mut v = vec![u8::try_from(versions.len() * 2).expect("list fits")];
        for x in versions {
            put16(&mut v, *x);
        }
        extension(&mut ext, 0x002b, &v);
        // No key share: a server that supports the group must answer with a
        // HelloRetryRequest naming it, so no valid public key is needed.
        extension(&mut ext, 0x0033, &[0, 0]);
    }

    let mut body = Vec::new();
    put16(&mut body, h.client_version);
    body.extend((0u8..32).map(|i| i.wrapping_mul(7).wrapping_add(1)));
    body.push(0); // empty legacy session id
    let mut suites = Vec::new();
    for s in h.suites {
        put16(&mut suites, *s);
    }
    put16(&mut body, u16::try_from(suites.len()).expect("suites fit"));
    body.extend_from_slice(&suites);
    body.extend_from_slice(&[1, 0]); // null compression only
    put16(&mut body, u16::try_from(ext.len()).expect("extensions fit"));
    body.extend_from_slice(&ext);

    let mut handshake = vec![1];
    handshake.extend_from_slice(&u32::try_from(body.len()).expect("hello fits").to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16];
    put16(&mut record, TLS_1_0);
    put16(
        &mut record,
        u16::try_from(handshake.len()).expect("record fits"),
    );
    record.extend_from_slice(&handshake);
    record
}

/// What the server said first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Hello(ServerHello),
    Alert {
        description: u8,
    },
    /// Not TLS, or too short to read.
    Unrecognised,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    /// Negotiated version: `supported_versions` when present, else the legacy field.
    pub version: u16,
    pub cipher_suite: u16,
    /// Group named in `key_share` (selected group in a HelloRetryRequest).
    pub group: Option<u16>,
    pub retry: bool,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

/// Parse the first record of a server's reply.
pub fn parse_reply(bytes: &[u8]) -> Reply {
    parse_reply_inner(bytes).unwrap_or(Reply::Unrecognised)
}

fn parse_reply_inner(bytes: &[u8]) -> Option<Reply> {
    let mut r = Reader(bytes);
    let kind = r.u8()?;
    let _record_version = r.u16()?;
    let len = usize::from(r.u16()?);
    let mut body = Reader(r.take(len.min(r.0.len()))?);
    match kind {
        21 => {
            let _level = body.u8()?;
            Some(Reply::Alert {
                description: body.u8()?,
            })
        }
        22 => {
            if body.u8()? != 2 {
                return Some(Reply::Unrecognised);
            }
            let hello_len = {
                let b = body.take(3)?;
                usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2])
            };
            let mut h = Reader(body.take(hello_len.min(body.0.len()))?);
            let legacy = h.u16()?;
            let random = h.take(32)?;
            let sid = usize::from(h.u8()?);
            h.take(sid)?;
            let cipher_suite = h.u16()?;
            let _compression = h.u8()?;
            let mut version = legacy;
            let mut group = None;
            if let Some(ext_len) = h.u16() {
                let mut ext = Reader(h.take(usize::from(ext_len).min(h.0.len()))?);
                while let (Some(kind), Some(len)) = (ext.u16(), ext.u16()) {
                    let mut data = Reader(ext.take(usize::from(len))?);
                    match kind {
                        0x002b => version = data.u16()?,
                        0x0033 => group = data.u16(),
                        _ => {}
                    }
                }
            }
            Some(Reply::Hello(ServerHello {
                version,
                cipher_suite,
                group,
                retry: random == HRR_RANDOM,
            }))
        }
        _ => Some(Reply::Unrecognised),
    }
}

#[cfg(test)]
pub mod testing {
    //! A minimal ClientHello reader and server-reply builders for tests.

    use super::*;

    #[derive(Debug, Default)]
    pub struct Offer {
        pub client_version: u16,
        pub suites: Vec<u16>,
        pub groups: Vec<u16>,
        pub versions: Vec<u16>,
        pub server_name: Option<String>,
    }

    pub fn read_client_hello(bytes: &[u8]) -> Offer {
        let mut r = Reader(&bytes[5..]);
        r.take(4).unwrap();
        let mut offer = Offer {
            client_version: r.u16().unwrap(),
            ..Offer::default()
        };
        r.take(32).unwrap();
        let sid = usize::from(r.u8().unwrap());
        r.take(sid).unwrap();
        let n = usize::from(r.u16().unwrap());
        let mut s = Reader(r.take(n).unwrap());
        while let Some(x) = s.u16() {
            offer.suites.push(x);
        }
        let c = usize::from(r.u8().unwrap());
        r.take(c).unwrap();
        let n = usize::from(r.u16().unwrap());
        let mut ext = Reader(r.take(n).unwrap());
        while let (Some(kind), Some(len)) = (ext.u16(), ext.u16()) {
            let mut d = Reader(ext.take(usize::from(len)).unwrap());
            match kind {
                0x0000 => {
                    d.take(5).unwrap();
                    offer.server_name = Some(String::from_utf8(d.0.to_vec()).unwrap());
                }
                0x000a => {
                    d.u16().unwrap();
                    while let Some(x) = d.u16() {
                        offer.groups.push(x);
                    }
                }
                0x002b => {
                    d.u8().unwrap();
                    while let Some(x) = d.u16() {
                        offer.versions.push(x);
                    }
                }
                _ => {}
            }
        }
        offer
    }

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![kind, 3, 3];
        v.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    pub fn alert(description: u8) -> Vec<u8> {
        record(21, &[2, description])
    }

    /// A ServerHello (or HelloRetryRequest when `retry`).
    pub fn server_hello(version: u16, suite: u16, group: Option<u16>, retry: bool) -> Vec<u8> {
        let mut ext = Vec::new();
        if version == TLS_1_3 {
            extension(&mut ext, 0x002b, &TLS_1_3.to_be_bytes());
        }
        if let Some(g) = group {
            extension(&mut ext, 0x0033, &g.to_be_bytes());
        }
        let mut body = Vec::new();
        put16(
            &mut body,
            if version == TLS_1_3 { TLS_1_2 } else { version },
        );
        body.extend_from_slice(&if retry { HRR_RANDOM } else { [9; 32] });
        body.push(0);
        put16(&mut body, suite);
        body.push(0);
        put16(&mut body, u16::try_from(ext.len()).unwrap());
        body.extend_from_slice(&ext);
        let mut hs = vec![2, 0];
        hs.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        hs.extend_from_slice(&body);
        record(22, &hs)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn a_client_hello_round_trips_through_the_test_reader() {
        let hello = client_hello(&Hello {
            server_name: Some("example.com"),
            client_version: TLS_1_2,
            suites: &[0x1301, 0xC02F],
            groups: &[0x11EC, 0x001D],
            versions: Some(&[TLS_1_3]),
        });
        assert_eq!(hello[0], 0x16);
        let o = read_client_hello(&hello);
        assert_eq!(o.client_version, TLS_1_2);
        assert_eq!(o.suites, [0x1301, 0xC02F]);
        assert_eq!(o.groups, [0x11EC, 0x001D]);
        assert_eq!(o.versions, [TLS_1_3]);
        assert_eq!(o.server_name.as_deref(), Some("example.com"));
    }

    #[test]
    fn a_legacy_hello_has_no_supported_versions_extension() {
        let hello = client_hello(&Hello {
            server_name: None,
            client_version: TLS_1_0,
            suites: &[0x002F],
            groups: &[0x0017],
            versions: None,
        });
        let o = read_client_hello(&hello);
        assert!(o.versions.is_empty() && o.server_name.is_none());
    }

    #[test]
    fn a_hello_retry_request_names_the_selected_group() {
        let reply = parse_reply(&server_hello(TLS_1_3, 0x1301, Some(0x11EC), true));
        assert_eq!(
            reply,
            Reply::Hello(ServerHello {
                version: TLS_1_3,
                cipher_suite: 0x1301,
                group: Some(0x11EC),
                retry: true
            })
        );
    }

    #[test]
    fn a_tls12_server_hello_carries_the_suite_and_version() {
        match parse_reply(&server_hello(TLS_1_2, 0xC02F, None, false)) {
            Reply::Hello(h) => {
                assert_eq!(
                    (h.version, h.cipher_suite, h.retry),
                    (TLS_1_2, 0xC02F, false)
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn alerts_and_junk_are_recognised_without_panicking() {
        assert_eq!(parse_reply(&alert(40)), Reply::Alert { description: 40 });
        assert_eq!(parse_reply(b""), Reply::Unrecognised);
        assert_eq!(
            parse_reply(b"HTTP/1.1 400 Bad Request\r\n"),
            Reply::Unrecognised
        );
        let good = server_hello(TLS_1_3, 0x1301, Some(0x11EC), true);
        for cut in 0..good.len() {
            let _ = parse_reply(&good[..cut]);
        }
    }
}
