//! Outbound SMTP relay for Sieve-generated mail (RFC 5230 vacation
//! auto-replies and RFC 5228 `redirect` forwarding) and for JMAP
//! `EmailSubmission/set` (webmail send).
//!
//! dovecrate is a mail *store*: it has no queue and no DKIM keys, so
//! actions that generate mail hand the message to the MTA
//! (mxwire) over plain SMTP on the internal network. mxwire treats
//! peers in its `trusted_relay_networks` as relay-authorized (the
//! Postfix `mynetworks` model), queues the message, DKIM-signs
//! local senders and delivers. Without a configured relay these
//! actions cannot send — LMTP logs that loudly and JMAP submission
//! fails with `cannotSend`, instead of silently dropping the mail.

use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

use crate::jmap::{SubmissionRequest, SubmissionTransport};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Transport for Sieve-generated outbound mail.
#[async_trait]
pub trait OutboundTransport: Send + Sync + std::fmt::Debug {
    /// Submit one message. `envelope_from` may be empty (null reverse
    /// path `<>`) for auto-replies that must never bounce-loop.
    async fn send(&self, envelope_from: &str, recipient: &str, raw: &[u8]) -> Result<(), String>;
}

/// Plain-SMTP submission to a trusted internal relay (mxwire).
#[derive(Debug, Clone)]
pub struct SmtpRelayTransport {
    /// `host:port` of the relay, e.g. `mxwire:25`.
    pub addr: String,
    /// EHLO domain presented to the relay.
    pub helo_domain: String,
    pub io_timeout: Duration,
}

impl SmtpRelayTransport {
    pub fn new(addr: impl Into<String>, helo_domain: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            helo_domain: helo_domain.into(),
            io_timeout: Duration::from_secs(30),
        }
    }
}

fn valid_envelope_addr(addr: &str) -> bool {
    !addr.is_empty()
        && addr.contains('@')
        && !addr
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ','))
}

async fn read_reply(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    io_timeout: Duration,
) -> Result<u16, String> {
    loop {
        let mut line = String::new();
        let n = timeout(io_timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| "SMTP relay reply timeout".to_string())?
            .map_err(|e| format!("SMTP relay read failed: {e}"))?;
        if n == 0 {
            return Err("SMTP relay closed the connection".into());
        }
        let code: u16 = line
            .get(..3)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| format!("malformed SMTP relay reply: {}", line.trim()))?;
        // `250-...` continues, `250 ...` is the final line.
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(code);
        }
    }
}

async fn command(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    cmd: &str,
    expect: u16,
    io_timeout: Duration,
) -> Result<(), String> {
    timeout(io_timeout, async {
        writer.write_all(cmd.as_bytes()).await?;
        writer.write_all(b"\r\n").await?;
        writer.flush().await
    })
    .await
    .map_err(|_| "SMTP relay write timeout".to_string())?
    .map_err(|e| format!("SMTP relay write failed: {e}"))?;
    let code = read_reply(reader, io_timeout).await?;
    if code != expect {
        return Err(format!(
            "SMTP relay rejected {cmd:?} with {code} (expected {expect})"
        ));
    }
    Ok(())
}

#[async_trait]
impl OutboundTransport for SmtpRelayTransport {
    async fn send(&self, envelope_from: &str, recipient: &str, raw: &[u8]) -> Result<(), String> {
        if !envelope_from.is_empty() && !valid_envelope_addr(envelope_from) {
            return Err(format!("invalid envelope sender {envelope_from:?}"));
        }
        if !valid_envelope_addr(recipient) {
            return Err(format!("invalid envelope recipient {recipient:?}"));
        }
        let stream = timeout(self.io_timeout, TcpStream::connect(&self.addr))
            .await
            .map_err(|_| format!("SMTP relay {} connect timeout", self.addr))?
            .map_err(|e| format!("SMTP relay {} connect failed: {e}", self.addr))?;
        let (read_half, mut writer) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let greeting = read_reply(&mut reader, self.io_timeout).await?;
        if greeting != 220 {
            return Err(format!("SMTP relay greeting was {greeting}, expected 220"));
        }
        command(
            &mut writer,
            &mut reader,
            &format!("EHLO {}", self.helo_domain),
            250,
            self.io_timeout,
        )
        .await?;
        command(
            &mut writer,
            &mut reader,
            &format!("MAIL FROM:<{envelope_from}>"),
            250,
            self.io_timeout,
        )
        .await?;
        command(
            &mut writer,
            &mut reader,
            &format!("RCPT TO:<{recipient}>"),
            250,
            self.io_timeout,
        )
        .await?;
        command(&mut writer, &mut reader, "DATA", 354, self.io_timeout).await?;
        // Dot-stuff and normalize to CRLF line endings.
        let text = String::from_utf8_lossy(raw);
        let mut payload = String::with_capacity(text.len() + 64);
        for line in text.replace("\r\n", "\n").split('\n') {
            if line.starts_with('.') {
                payload.push('.');
            }
            payload.push_str(line);
            payload.push_str("\r\n");
        }
        if !payload.ends_with("\r\n") {
            payload.push_str("\r\n");
        }
        payload.push_str(".\r\n");
        timeout(self.io_timeout, async {
            writer.write_all(payload.as_bytes()).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| "SMTP relay DATA write timeout".to_string())?
        .map_err(|e| format!("SMTP relay DATA write failed: {e}"))?;
        let code = read_reply(&mut reader, self.io_timeout).await?;
        if code != 250 {
            return Err(format!("SMTP relay rejected message DATA with {code}"));
        }
        let _ = command(&mut writer, &mut reader, "QUIT", 221, self.io_timeout).await;
        Ok(())
    }
}

/// JMAP `EmailSubmission/set` over the same SMTP relay: one SMTP
/// transaction per envelope recipient, so a single bad recipient
/// cannot block (or silently swallow) delivery to the others.
/// All envelope addresses are validated before anything is sent.
#[async_trait]
impl SubmissionTransport for SmtpRelayTransport {
    async fn send(&self, req: SubmissionRequest) -> Result<String, String> {
        if !valid_envelope_addr(&req.from) {
            return Err(format!("invalid envelope sender {:?}", req.from));
        }
        if req.rcpt_to.is_empty() {
            return Err("no envelope recipients".to_string());
        }
        for rcpt in &req.rcpt_to {
            if !valid_envelope_addr(rcpt) {
                return Err(format!("invalid envelope recipient {rcpt:?}"));
            }
        }
        for rcpt in &req.rcpt_to {
            OutboundTransport::send(self, &req.from, rcpt, &req.raw_message)
                .await
                .map_err(|e| format!("delivery to {rcpt} failed: {e}"))?;
        }
        // The relay owns the real queue; this id only identifies the
        // submission to the JMAP client.
        Ok(Uuid::new_v4().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn smtp_relay_submits_dot_stuffed_message() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut transcript = String::new();
            w.write_all(b"220 relay ready\r\n").await.unwrap();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                transcript.push_str(&line);
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        w.write_all(b"250 queued\r\n").await.unwrap();
                    }
                    continue;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") {
                    w.write_all(b"250-relay\r\n250 OK\r\n").await.unwrap();
                } else if upper.starts_with("DATA") {
                    in_data = true;
                    w.write_all(b"354 go\r\n").await.unwrap();
                } else if upper.starts_with("QUIT") {
                    w.write_all(b"221 bye\r\n").await.unwrap();
                    break;
                } else {
                    w.write_all(b"250 ok\r\n").await.unwrap();
                }
            }
            transcript
        });
        let transport = SmtpRelayTransport::new(addr.to_string(), "mail.example.com");
        OutboundTransport::send(
            &transport,
            "alice@example.com",
            "bob@remote.test",
            b"Subject: hi\r\n\r\n.line\r\n",
        )
        .await
        .unwrap();
        let transcript = server.await.unwrap();
        assert!(transcript.contains("MAIL FROM:<alice@example.com>"));
        assert!(transcript.contains("RCPT TO:<bob@remote.test>"));
        assert!(transcript.contains("\r\n..line\r\n"), "{transcript:?}");
    }

    /// Fake relay accepting `conns` sequential SMTP transactions,
    /// returning one transcript per connection.
    async fn fake_relay(conns: usize) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = tokio::spawn(async move {
            let mut transcripts = Vec::new();
            for _ in 0..conns {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut transcript = String::new();
                w.write_all(b"220 relay ready\r\n").await.unwrap();
                let mut in_data = false;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap() == 0 {
                        break;
                    }
                    transcript.push_str(&line);
                    if in_data {
                        if line == ".\r\n" {
                            in_data = false;
                            w.write_all(b"250 queued\r\n").await.unwrap();
                        }
                        continue;
                    }
                    let upper = line.to_ascii_uppercase();
                    if upper.starts_with("DATA") {
                        in_data = true;
                        w.write_all(b"354 go\r\n").await.unwrap();
                    } else if upper.starts_with("QUIT") {
                        w.write_all(b"221 bye\r\n").await.unwrap();
                        break;
                    } else {
                        w.write_all(b"250 ok\r\n").await.unwrap();
                    }
                }
                transcripts.push(transcript);
            }
            transcripts
        });
        (addr, server)
    }

    #[tokio::test]
    async fn submission_transport_sends_one_transaction_per_recipient() {
        let (addr, server) = fake_relay(2).await;
        let transport = SmtpRelayTransport::new(addr, "mail.example.com");
        let queue_id = SubmissionTransport::send(
            &transport,
            SubmissionRequest {
                account: "alice@example.com".into(),
                email_id: Uuid::new_v4(),
                from: "alice@example.com".into(),
                rcpt_to: vec!["bob@remote.test".into(), "carol@remote.test".into()],
                raw_message: bytes::Bytes::from_static(
                    b"From: alice@example.com\r\nSubject: hi\r\n\r\nbody\r\n",
                ),
            },
        )
        .await
        .unwrap();
        assert!(Uuid::parse_str(&queue_id).is_ok(), "{queue_id}");
        let transcripts = server.await.unwrap();
        assert_eq!(transcripts.len(), 2);
        assert!(transcripts[0].contains("MAIL FROM:<alice@example.com>"));
        assert!(transcripts[0].contains("RCPT TO:<bob@remote.test>"));
        assert!(transcripts[1].contains("RCPT TO:<carol@remote.test>"));
        for t in &transcripts {
            assert!(t.contains("Subject: hi"), "{t:?}");
        }
    }

    #[tokio::test]
    async fn submission_transport_validates_envelope_before_connecting() {
        // Port 1 is unreachable: any connection attempt would fail
        // with a connect error, so these errors prove validation
        // happens first (and for every recipient, not just the first).
        let transport = SmtpRelayTransport::new("127.0.0.1:1", "mail.example.com");
        let req = |from: &str, rcpt_to: Vec<&str>| SubmissionRequest {
            account: "alice@example.com".into(),
            email_id: Uuid::new_v4(),
            from: from.into(),
            rcpt_to: rcpt_to.into_iter().map(ToString::to_string).collect(),
            raw_message: bytes::Bytes::from_static(b"Subject: hi\r\n\r\nbody"),
        };
        let err = SubmissionTransport::send(&transport, req("", vec!["bob@remote.test"]))
            .await
            .unwrap_err();
        assert!(err.contains("invalid envelope sender"), "{err}");
        let err = SubmissionTransport::send(&transport, req("alice@example.com", vec![]))
            .await
            .unwrap_err();
        assert!(err.contains("no envelope recipients"), "{err}");
        let err = SubmissionTransport::send(
            &transport,
            req("alice@example.com", vec!["bob@remote.test", "bad\r\nRCPT"]),
        )
        .await
        .unwrap_err();
        assert!(err.contains("invalid envelope recipient"), "{err}");
    }

    #[tokio::test]
    async fn smtp_relay_rejects_bad_addresses_without_connecting() {
        let transport = SmtpRelayTransport::new("127.0.0.1:1", "mail.example.com");
        assert!(OutboundTransport::send(
            &transport,
            "a@b\r\nRCPT TO:<x@y>",
            "bob@remote.test",
            b"x"
        )
        .await
        .is_err());
        assert!(
            OutboundTransport::send(&transport, "", "not-an-address", b"x")
                .await
                .is_err()
        );
    }
}
