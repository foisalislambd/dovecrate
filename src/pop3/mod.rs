//! Async RFC 1939 / RFC 2449 / RFC 2595 POP3 and POP3S server engine for dovecrate.
//!
//! Supports plaintext POP3 with STLS (STARTTLS, port 110) and implicit TLS POP3S (port 995),
//! USER/PASS and AUTH PLAIN authentication, STAT, LIST, UIDL, RETR, TOP, DELE, NOOP, RSET,
//! and transactional deletion commit on QUIT.

use std::collections::{BTreeSet, HashSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::store::{
    split_headers_and_body, Flag, FlagOperation, FlagUpdate, MailStore, MailboxId, MessageMeta,
    MetricProtocol, MetricsRegistry, Protocol,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rustls::ServerConfig;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, info_span, warn, Instrument};

/// Configuration for `Pop3Server`.
#[derive(Debug, Clone)]
pub struct Pop3Config {
    pub bind_addr: SocketAddr,
    pub hostname: String,
    pub tls_config: Option<Arc<ServerConfig>>,
    pub implicit_tls: bool,
    pub io_timeout: Duration,
    pub max_line_bytes: usize,
    pub metrics: Option<Arc<MetricsRegistry>>,
}

impl Default for Pop3Config {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 1100)),
            hostname: "localhost".into(),
            tls_config: None,
            implicit_tls: false,
            io_timeout: Duration::from_secs(300),
            max_line_bytes: 8 * 1024,
            metrics: None,
        }
    }
}

/// Async POP3 / POP3S server backed by `MailStore`.
#[derive(Debug)]
pub struct Pop3Server<S: MailStore> {
    store: Arc<S>,
    config: Pop3Config,
}

impl<S: MailStore + 'static> Pop3Server<S> {
    /// Creates a new POP3 server.
    pub fn new(store: Arc<S>, config: Pop3Config) -> Self {
        Self { store, config }
    }

    /// Runs the POP3 accept loop indefinitely.
    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        self.serve_with_shutdown(listener, CancellationToken::new())
            .await
    }

    /// Runs the POP3 accept loop until shutdown is cancelled, draining active connections.
    pub async fn serve_with_shutdown(
        self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        info!(
            addr = %listener.local_addr()?,
            implicit_tls = self.config.implicit_tls,
            "POP3 server listening"
        );
        let mut tasks = tokio::task::JoinSet::new();

        loop {
            tokio::select! {
                () = shutdown.cancelled() => {
                    info!("POP3 server shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    let (stream, peer) = accept_res?;
                    let store = Arc::clone(&self.store);
                    let config = self.config.clone();
                    let span = info_span!("pop3_session", %peer, implicit_tls = config.implicit_tls);
                    tasks.spawn(async move {
                        let _session_guard = config
                            .metrics
                            .as_ref()
                            .map(|m| m.track_session(MetricProtocol::Pop3));
                        if let Err(err) = handle_pop3_session(stream, store, config).await {
                            warn!(error = %err, "POP3 session ended with error");
                        }
                    }.instrument(span));
                }
            }
        }

        let _ = timeout(Duration::from_secs(5), async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }
}

enum Pop3Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for Pop3Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Pop3Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

async fn write_bytes<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    io_timeout: Duration,
) -> std::io::Result<()> {
    timeout(io_timeout, async {
        w.write_all(data).await?;
        w.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "POP3 write timeout"))?
}

struct TransactionState {
    account: String,
    inbox_id: MailboxId,
    uid_validity: u32,
    messages: Vec<MessageMeta>,
    deleted: HashSet<usize>,
}

async fn handle_pop3_session<S: MailStore>(
    stream: TcpStream,
    store: Arc<S>,
    config: Pop3Config,
) -> std::io::Result<()> {
    let (pop_stream, mut is_tls) = if config.implicit_tls {
        let Some(tls_cfg) = config.tls_config.clone() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "implicit_tls enabled without tls_config",
            ));
        };
        let acceptor = TlsAcceptor::from(tls_cfg);
        let tls = timeout(config.io_timeout, acceptor.accept(stream))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timeout")
            })??;
        (Pop3Stream::Tls(Box::new(tls)), true)
    } else {
        (Pop3Stream::Plain(stream), false)
    };

    let mut reader = BufReader::new(pop_stream);
    let greeting = format!("+OK {} dovecrate POP3 ready\r\n", config.hostname);
    write_bytes(reader.get_mut(), greeting.as_bytes(), config.io_timeout).await?;

    let mut pending_user: Option<String> = None;
    let mut tx_state: Option<TransactionState> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let n = match timeout(config.io_timeout, reader.read_line(&mut line)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = write_bytes(
                    reader.get_mut(),
                    b"-ERR Session timed out\r\n",
                    config.io_timeout,
                )
                .await;
                return Ok(());
            }
        };
        if n == 0 {
            return Ok(());
        }
        if line.len() > config.max_line_bytes {
            write_bytes(
                reader.get_mut(),
                b"-ERR Line too long\r\n",
                config.io_timeout,
            )
            .await?;
            continue;
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }
        let (cmd, rest) = match trimmed.split_once(' ') {
            Some((c, r)) => (c.to_ascii_uppercase(), r.trim()),
            None => (trimmed.to_ascii_uppercase(), ""),
        };
        debug!(%cmd, "POP3 command");

        match cmd.as_str() {
            "CAPA" => {
                let mut caps = String::from("+OK Capability list follows\r\nUSER\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nSASL PLAIN\r\nIMPLEMENTATION dovecrate-pop3\r\n");
                if !is_tls && config.tls_config.is_some() && tx_state.is_none() {
                    caps.push_str("STLS\r\n");
                }
                caps.push_str(".\r\n");
                write_bytes(reader.get_mut(), caps.as_bytes(), config.io_timeout).await?;
            }
            "STLS" => {
                if is_tls || tx_state.is_some() {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Command not valid in this state\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                }
                let Some(tls_cfg) = config.tls_config.clone() else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR STLS not available\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                write_bytes(
                    reader.get_mut(),
                    b"+OK Begin TLS negotiation\r\n",
                    config.io_timeout,
                )
                .await?;
                let inner = reader.into_inner();
                let Pop3Stream::Plain(tcp) = inner else {
                    return Ok(());
                };
                let acceptor = TlsAcceptor::from(tls_cfg);
                let tls = timeout(config.io_timeout, acceptor.accept(tcp))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timeout")
                    })??;
                reader = BufReader::new(Pop3Stream::Tls(Box::new(tls)));
                is_tls = true;
                pending_user = None;
            }
            "USER" => {
                if tx_state.is_some() || rest.is_empty() {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Invalid USER command\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                }
                pending_user = Some(rest.to_string());
                write_bytes(
                    reader.get_mut(),
                    b"+OK User accepted\r\n",
                    config.io_timeout,
                )
                .await?;
            }
            "PASS" => {
                if tx_state.is_some() {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Already authenticated\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                }
                let Some(user) = pending_user.take() else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Send USER first\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let auth_ok = store
                    .authenticate_for(&user, rest, Protocol::Pop3)
                    .await
                    .unwrap_or(false);
                if let Some(m) = &config.metrics {
                    m.record_auth(MetricProtocol::Pop3, auth_ok);
                }
                if auth_ok {
                    match open_inbox(&store, &user).await {
                        Ok(state) => {
                            let msg = format!(
                                "+OK Maildrop locked and ready ({} messages)\r\n",
                                state.messages.len()
                            );
                            tx_state = Some(state);
                            write_bytes(reader.get_mut(), msg.as_bytes(), config.io_timeout)
                                .await?;
                        }
                        Err(e) => {
                            let msg = format!("-ERR {e}\r\n");
                            write_bytes(reader.get_mut(), msg.as_bytes(), config.io_timeout)
                                .await?;
                        }
                    }
                } else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR [AUTH] Authentication failed\r\n",
                        config.io_timeout,
                    )
                    .await?;
                }
            }
            "AUTH" => {
                if tx_state.is_some() {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Already authenticated\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                }
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.is_empty() || !parts[0].eq_ignore_ascii_case("PLAIN") {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Unsupported AUTH mechanism\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                }
                let b64_payload = if parts.len() >= 2 {
                    parts[1].to_string()
                } else {
                    write_bytes(reader.get_mut(), b"+ \r\n", config.io_timeout).await?;
                    let mut auth_line = String::new();
                    let an = timeout(config.io_timeout, reader.read_line(&mut auth_line))
                        .await
                        .map_err(|_| {
                            std::io::Error::new(std::io::ErrorKind::TimedOut, "AUTH read timeout")
                        })??;
                    if an == 0 {
                        return Ok(());
                    }
                    auth_line.trim().to_string()
                };

                let authed = if let Ok(decoded) = BASE64.decode(b64_payload.trim()) {
                    let fields: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
                    if fields.len() == 3 {
                        let user = String::from_utf8_lossy(fields[1]).into_owned();
                        let pass = String::from_utf8_lossy(fields[2]).into_owned();
                        if store
                            .authenticate_for(&user, &pass, Protocol::Pop3)
                            .await
                            .unwrap_or(false)
                        {
                            open_inbox(&store, &user).await.ok()
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(state) = authed {
                    let msg = format!("+OK Authenticated ({} messages)\r\n", state.messages.len());
                    tx_state = Some(state);
                    write_bytes(reader.get_mut(), msg.as_bytes(), config.io_timeout).await?;
                } else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR [AUTH] Authentication failed\r\n",
                        config.io_timeout,
                    )
                    .await?;
                }
            }
            "STAT" => {
                let Some(state) = &tx_state else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Not authenticated\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let (count, octets) = state.messages.iter().enumerate().fold(
                    (0usize, 0u64),
                    |(cnt, bytes), (idx, m)| {
                        if state.deleted.contains(&(idx + 1)) {
                            (cnt, bytes)
                        } else {
                            (cnt + 1, bytes + m.size)
                        }
                    },
                );
                let resp = format!("+OK {count} {octets}\r\n");
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "LIST" => {
                let Some(state) = &tx_state else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Not authenticated\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                if rest.is_empty() {
                    let mut out = String::from("+OK scan listing follows\r\n");
                    for (idx, m) in state.messages.iter().enumerate() {
                        let num = idx + 1;
                        if !state.deleted.contains(&num) {
                            out.push_str(&format!("{num} {}\r\n", m.size));
                        }
                    }
                    out.push_str(".\r\n");
                    write_bytes(reader.get_mut(), out.as_bytes(), config.io_timeout).await?;
                } else if let Ok(num) = rest.parse::<usize>() {
                    if let Some(m) = get_live_msg(state, num) {
                        let resp = format!("+OK {num} {}\r\n", m.size);
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    } else {
                        write_bytes(
                            reader.get_mut(),
                            b"-ERR No such message\r\n",
                            config.io_timeout,
                        )
                        .await?;
                    }
                } else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Invalid message number\r\n",
                        config.io_timeout,
                    )
                    .await?;
                }
            }
            "UIDL" => {
                let Some(state) = &tx_state else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Not authenticated\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                if rest.is_empty() {
                    let mut out = String::from("+OK unique-id listing follows\r\n");
                    for (idx, m) in state.messages.iter().enumerate() {
                        let num = idx + 1;
                        if !state.deleted.contains(&num) {
                            out.push_str(&format!("{num} {}.{}\r\n", state.uid_validity, m.uid));
                        }
                    }
                    out.push_str(".\r\n");
                    write_bytes(reader.get_mut(), out.as_bytes(), config.io_timeout).await?;
                } else if let Ok(num) = rest.parse::<usize>() {
                    if let Some(m) = get_live_msg(state, num) {
                        let resp = format!("+OK {num} {}.{}\r\n", state.uid_validity, m.uid);
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    } else {
                        write_bytes(
                            reader.get_mut(),
                            b"-ERR No such message\r\n",
                            config.io_timeout,
                        )
                        .await?;
                    }
                } else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Invalid message number\r\n",
                        config.io_timeout,
                    )
                    .await?;
                }
            }
            "RETR" => {
                let Some(state) = &tx_state else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Not authenticated\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let Ok(num) = rest.parse::<usize>() else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Invalid message number\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let Some(meta) = get_live_msg(state, num) else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR No such message\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                match store
                    .get_message_body(&state.account, state.inbox_id, meta.uid)
                    .await
                {
                    Ok(raw) => {
                        let mut out = format!("+OK {} octets\r\n", raw.len()).into_bytes();
                        out.extend_from_slice(&dot_stuff(&raw));
                        out.extend_from_slice(b".\r\n");
                        write_bytes(reader.get_mut(), &out, config.io_timeout).await?;
                    }
                    Err(_) => {
                        write_bytes(
                            reader.get_mut(),
                            b"-ERR Failed to retrieve message\r\n",
                            config.io_timeout,
                        )
                        .await?;
                    }
                }
            }
            "TOP" => {
                let Some(state) = &tx_state else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Not authenticated\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() != 2 {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Syntax: TOP msg lines\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                }
                let (Ok(num), Ok(lines_n)) = (parts[0].parse::<usize>(), parts[1].parse::<usize>())
                else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Invalid TOP arguments\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let Some(meta) = get_live_msg(state, num) else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR No such message\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                match store
                    .get_message_body(&state.account, state.inbox_id, meta.uid)
                    .await
                {
                    Ok(raw) => {
                        let (hdrs, body) = split_headers_and_body(&raw);
                        let mut payload = hdrs.to_vec();
                        if !payload.ends_with(b"\r\n\r\n") {
                            payload.extend_from_slice(b"\r\n");
                        }
                        let body_str = String::from_utf8_lossy(body);
                        for bline in body_str.lines().take(lines_n) {
                            payload.extend_from_slice(bline.trim_end_matches('\r').as_bytes());
                            payload.extend_from_slice(b"\r\n");
                        }
                        let mut out = b"+OK top of message follows\r\n".to_vec();
                        out.extend_from_slice(&dot_stuff(&payload));
                        out.extend_from_slice(b".\r\n");
                        write_bytes(reader.get_mut(), &out, config.io_timeout).await?;
                    }
                    Err(_) => {
                        write_bytes(
                            reader.get_mut(),
                            b"-ERR Failed to retrieve message\r\n",
                            config.io_timeout,
                        )
                        .await?;
                    }
                }
            }
            "DELE" => {
                let Some(state) = &mut tx_state else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Not authenticated\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let Ok(num) = rest.parse::<usize>() else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Invalid message number\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                if num >= 1 && num <= state.messages.len() && !state.deleted.contains(&num) {
                    state.deleted.insert(num);
                    let resp = format!("+OK message {num} deleted\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                } else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR No such message\r\n",
                        config.io_timeout,
                    )
                    .await?;
                }
            }
            "RSET" => {
                let Some(state) = &mut tx_state else {
                    write_bytes(
                        reader.get_mut(),
                        b"-ERR Not authenticated\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                state.deleted.clear();
                let resp = format!("+OK maildrop has {} messages\r\n", state.messages.len());
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "NOOP" => {
                write_bytes(reader.get_mut(), b"+OK\r\n", config.io_timeout).await?;
            }
            "QUIT" => {
                if let Some(state) = tx_state.take() {
                    let uids: Vec<u32> = state
                        .deleted
                        .iter()
                        .filter_map(|&num| state.messages.get(num - 1).map(|m| m.uid))
                        .collect();
                    if !uids.is_empty() {
                        let _ = store
                            .update_flags(
                                &state.account,
                                state.inbox_id,
                                &uids,
                                FlagUpdate {
                                    operation: FlagOperation::Add,
                                    flags: BTreeSet::from([Flag::Deleted]),
                                },
                            )
                            .await;
                        let _ = store
                            .expunge_uids(&state.account, state.inbox_id, &uids)
                            .await;
                    }
                }
                write_bytes(
                    reader.get_mut(),
                    b"+OK dovecrate POP3 signing off\r\n",
                    config.io_timeout,
                )
                .await?;
                return Ok(());
            }
            _ => {
                write_bytes(
                    reader.get_mut(),
                    b"-ERR Unknown command\r\n",
                    config.io_timeout,
                )
                .await?;
            }
        }
    }
}

async fn open_inbox<S: MailStore>(
    store: &Arc<S>,
    account: &str,
) -> Result<TransactionState, String> {
    let inbox = store
        .get_mailbox(account, "INBOX")
        .await
        .map_err(|e| e.to_string())?;
    let messages = store
        .list_messages(account, inbox.id)
        .await
        .map_err(|e| e.to_string())?;
    Ok(TransactionState {
        account: account.to_string(),
        inbox_id: inbox.id,
        uid_validity: inbox.uid_validity,
        messages,
        deleted: HashSet::new(),
    })
}

fn get_live_msg(state: &TransactionState, num: usize) -> Option<&MessageMeta> {
    if num == 0 || state.deleted.contains(&num) {
        return None;
    }
    state.messages.get(num - 1)
}

fn dot_stuff(raw: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw);
    let mut out = Vec::with_capacity(raw.len() + 16);
    for line in text.lines() {
        let clean = line.trim_end_matches('\r');
        if clean.starts_with('.') {
            out.push(b'.');
        }
        out.extend_from_slice(clean.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use crate::store::{
        load_tls_server_config_from_pem, AppendRequest, InMemoryMailStore, MailStore,
        DEFAULT_QUOTA_BYTES,
    };
    use bytes::Bytes;
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    use super::*;

    #[tokio::test]
    async fn pop3_full_session_user_pass_stat_uidl_retr_top_dele_quit() {
        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();
        store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: Bytes::from_static(
                    b"From: bob@example.com\r\nSubject: First POP3\r\n\r\nLine 1\r\nLine 2\r\nLine 3\r\n",
                ),
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await
            .unwrap();
        store
            .append_message(AppendRequest {
                account: "alice@example.com".into(),
                mailbox: "INBOX".into(),
                raw: Bytes::from_static(
                    b"From: carol@example.com\r\nSubject: Second POP3\r\n\r\nKeep me.\r\n",
                ),
                flags: BTreeSet::new(),
                internal_date: None,
            })
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Pop3Server::new(Arc::clone(&store), Pop3Config::default());
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();

        // Greeting
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        // USER / PASS
        w.write_all(b"USER alice@example.com\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        w.write_all(b"PASS secret\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        // STAT
        w.write_all(b"STAT\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK 2 "));

        // UIDL
        w.write_all(b"UIDL\r\n").await.unwrap();
        let mut uidl = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            uidl.push_str(&line);
            if line == ".\r\n" {
                break;
            }
        }
        assert!(uidl.contains("1 1000.1"));
        assert!(uidl.contains("2 1000.2"));

        // TOP 1 1
        w.write_all(b"TOP 1 1\r\n").await.unwrap();
        let mut top = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            top.push_str(&line);
            if line == ".\r\n" {
                break;
            }
        }
        assert!(top.contains("Subject: First POP3"));
        assert!(top.contains("Line 1"));
        assert!(!top.contains("Line 2"));

        // RETR 1
        w.write_all(b"RETR 1\r\n").await.unwrap();
        let mut retr = String::new();
        loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            retr.push_str(&line);
            if line == ".\r\n" {
                break;
            }
        }
        assert!(retr.contains("Line 3"));

        // DELE 1 -> RSET -> DELE 1 -> QUIT
        w.write_all(b"DELE 1\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        w.write_all(b"RSET\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        w.write_all(b"DELE 1\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        w.write_all(b"QUIT\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        // Wait briefly for server QUIT commit to finish
        tokio::time::sleep(Duration::from_millis(20)).await;
        let inbox = store
            .get_mailbox("alice@example.com", "INBOX")
            .await
            .unwrap();
        let remaining = store
            .list_messages("alice@example.com", inbox.id)
            .await
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].uid, 2);

        handle.abort();
    }

    #[tokio::test]
    async fn pop3_stls_and_implicit_pop3s() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let server_cfg =
            load_tls_server_config_from_pem(cert_pem.as_bytes(), key_pem.as_bytes()).unwrap();

        let mut root_store = RootCertStore::empty();
        root_store
            .add(CertificateDer::from(cert.cert.der().to_vec()))
            .unwrap();
        #[allow(deprecated)]
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        // Test implicit POP3S
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Pop3Server::new(
            Arc::clone(&store),
            Pop3Config {
                tls_config: Some(server_cfg),
                implicit_tls: true,
                ..Pop3Config::default()
            },
        );
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = TlsConnector::from(client_cfg);
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(tls);
        let mut reader = BufReader::new(r);
        let mut line = String::new();

        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        let b64 = BASE64.encode(b"\0alice@example.com\0secret");
        w.write_all(format!("AUTH PLAIN {b64}\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"), "AUTH PLAIN failed: {line}");

        w.write_all(b"QUIT\r\n").await.unwrap();
        handle.abort();
    }

    #[tokio::test]
    async fn pop3_stls_upgrade_over_plaintext() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_cfg = load_tls_server_config_from_pem(
            cert.cert.pem().as_bytes(),
            cert.key_pair.serialize_pem().as_bytes(),
        )
        .unwrap();
        let mut root_store = RootCertStore::empty();
        root_store
            .add(CertificateDer::from(cert.cert.der().to_vec()))
            .unwrap();
        #[allow(deprecated)]
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        let store = Arc::new(InMemoryMailStore::new());
        store
            .ensure_account("alice@example.com", "secret", DEFAULT_QUOTA_BYTES)
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Pop3Server::new(
            Arc::clone(&store),
            Pop3Config {
                tls_config: Some(server_cfg),
                implicit_tls: false,
                ..Pop3Config::default()
            },
        );
        let handle = tokio::spawn(async move {
            let _ = server.serve(listener).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut br = BufReader::new(tcp);
        let mut line = String::new();
        br.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        br.get_mut().write_all(b"CAPA\r\n").await.unwrap();
        let mut capa = String::new();
        loop {
            line.clear();
            br.read_line(&mut line).await.unwrap();
            capa.push_str(&line);
            if line == ".\r\n" {
                break;
            }
        }
        assert!(capa.contains("STLS"));

        br.get_mut().write_all(b"STLS\r\n").await.unwrap();
        line.clear();
        br.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        let connector = TlsConnector::from(client_cfg);
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), br.into_inner())
            .await
            .unwrap();
        let (r, mut w) = tokio::io::split(tls);
        let mut reader = BufReader::new(r);

        w.write_all(b"USER alice@example.com\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        w.write_all(b"PASS secret\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("+OK"));

        w.write_all(b"QUIT\r\n").await.unwrap();
        handle.abort();
    }
}
