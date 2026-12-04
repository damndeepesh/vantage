//! STARTTLS upgrade for SMTP and IMAP: speak just enough of the protocol to move
//! the connection to TLS, then hand it to the TLS probe. Reads are bounded by the
//! caller's deadline and one line never exceeds 2 KiB.

use std::io::Write;
use std::net::TcpStream;
use std::time::Instant;

use super::read_by;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Starttls {
    Smtp,
    Imap,
}

const MAX_LINE: usize = 2048;
const MAX_LINES: usize = 64;

/// One CRLF-terminated line, read a byte at a time so nothing past it is consumed.
fn read_line(stream: &mut TcpStream, deadline: Instant) -> Result<String, String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match read_by(stream, deadline, &mut byte) {
            Ok(0) => return Err("connection closed".into()),
            Ok(_) => {
                if byte[0] == b'\n' {
                    return Ok(String::from_utf8_lossy(&line).trim_end().to_string());
                }
                if line.len() >= MAX_LINE {
                    return Err("line too long".into());
                }
                line.push(byte[0]);
            }
            Err(e) => return Err(format!("no reply: {e}")),
        }
    }
}

/// An SMTP reply (possibly multi-line): its code and all its lines.
fn smtp_reply(stream: &mut TcpStream, deadline: Instant) -> Result<(String, Vec<String>), String> {
    let mut lines = Vec::new();
    for _ in 0..MAX_LINES {
        let line = read_line(stream, deadline)?;
        let code = line.get(..3).unwrap_or("").to_string();
        let last = line.as_bytes().get(3).is_none_or(|b| *b == b' ');
        lines.push(line);
        if last {
            return Ok((code, lines));
        }
    }
    Err("reply too long".into())
}

fn send(stream: &mut TcpStream, text: &str) -> Result<(), String> {
    stream
        .write_all(text.as_bytes())
        .map_err(|e| format!("write failed: {e}"))
}

/// Run the protocol up to and including the server's go-ahead for TLS.
pub fn negotiate(kind: Starttls, stream: &mut TcpStream, deadline: Instant) -> Result<(), String> {
    match kind {
        Starttls::Smtp => {
            let (code, _) = smtp_reply(stream, deadline)?;
            if code != "220" {
                return Err(format!("unexpected SMTP greeting {code}"));
            }
            send(stream, "EHLO vantage-probe\r\n")?;
            let (code, lines) = smtp_reply(stream, deadline)?;
            if code != "250" {
                return Err(format!("EHLO refused ({code})"));
            }
            if !lines
                .iter()
                .any(|l| l.to_ascii_uppercase().contains("STARTTLS"))
            {
                return Err("the server does not offer STARTTLS".into());
            }
            send(stream, "STARTTLS\r\n")?;
            let (code, _) = smtp_reply(stream, deadline)?;
            if code == "220" {
                Ok(())
            } else {
                Err(format!("STARTTLS refused ({code})"))
            }
        }
        Starttls::Imap => {
            let greeting = read_line(stream, deadline)?;
            if !greeting.starts_with("* OK") {
                return Err("unexpected IMAP greeting".into());
            }
            send(stream, "a1 STARTTLS\r\n")?;
            for _ in 0..MAX_LINES {
                let line = read_line(stream, deadline)?;
                if let Some(rest) = line.strip_prefix("a1 ") {
                    return if rest.starts_with("OK") {
                        Ok(())
                    } else {
                        Err("STARTTLS refused".into())
                    };
                }
            }
            Err("no tagged reply".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    use super::*;

    /// Serve `script`: for each (expect-prefix, reply) read a line, check it, reply.
    fn serve(greeting: &'static str, script: Vec<(&'static str, &'static str)>) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(greeting.as_bytes()).unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            for (expect, reply) in script {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                assert!(line.starts_with(expect), "{line}");
                s.write_all(reply.as_bytes()).unwrap();
            }
        });
        port
    }

    fn run(kind: Starttls, port: u16) -> Result<(), String> {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        negotiate(kind, &mut s, Instant::now() + Duration::from_secs(2))
    }

    #[test]
    fn smtp_negotiates_after_a_multiline_ehlo() {
        let port = serve(
            "220 mail ready\r\n",
            vec![
                ("EHLO", "250-mail\r\n250-SIZE 100\r\n250 STARTTLS\r\n"),
                ("STARTTLS", "220 go ahead\r\n"),
            ],
        );
        assert_eq!(run(Starttls::Smtp, port), Ok(()));
    }

    #[test]
    fn smtp_without_starttls_or_with_a_refusal_is_an_error() {
        let port = serve("220 hi\r\n", vec![("EHLO", "250 mail\r\n")]);
        assert!(
            run(Starttls::Smtp, port)
                .unwrap_err()
                .contains("does not offer")
        );
        let port = serve(
            "220 hi\r\n",
            vec![
                ("EHLO", "250 STARTTLS\r\n"),
                ("STARTTLS", "454 not now\r\n"),
            ],
        );
        assert!(run(Starttls::Smtp, port).unwrap_err().contains("454"));
        let port = serve("554 go away\r\n", vec![]);
        assert!(run(Starttls::Smtp, port).is_err());
    }

    #[test]
    fn imap_negotiates_and_skips_untagged_lines() {
        let port = serve(
            "* OK imap ready\r\n",
            vec![("a1 STARTTLS", "* something\r\na1 OK begin TLS\r\n")],
        );
        assert_eq!(run(Starttls::Imap, port), Ok(()));
        let port = serve("* OK ready\r\n", vec![("a1 STARTTLS", "a1 NO no\r\n")]);
        assert!(run(Starttls::Imap, port).is_err());
    }

    #[test]
    fn an_endless_line_or_a_silent_server_does_not_hang() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.write_all(&vec![b'x'; 10_000]);
        });
        assert!(run(Starttls::Smtp, port).unwrap_err().contains("too long"));
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (_s, _) = l.accept().unwrap();
            std::thread::sleep(Duration::from_secs(3));
        });
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let start = Instant::now();
        assert!(
            negotiate(
                Starttls::Imap,
                &mut s,
                Instant::now() + Duration::from_millis(300)
            )
            .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
