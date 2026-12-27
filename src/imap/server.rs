use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::fts::FtsIndex;
use crate::sieve::{ImapSieveCause, ImapSieveEngine, ImapSieveEvent};
use crate::store::{
    extract_header_fields, extract_mime_part, split_headers_and_body, AclRight, AppendRequest,
    Flag, FlagOperation, FlagUpdate, MailStore, MailboxId, MessageMeta, MetricProtocol,
    MetricsRegistry, ParsedMime, Protocol, StoreEvent, ALL_STANDARD_RIGHTS,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bytes::Bytes;
use rustls::ServerConfig;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, info_span, warn, Instrument};

use crate::imap::ext::{
    eval_imap_search, eval_imap_sort, eval_imap_thread, format_uid_set, parse_shared_mailbox_path,
    parse_xoauth2_payload, split_esearch_return, OAuth2Verifier,
};
use crate::imap::parser::{
    mailbox_matches_pattern, parse_literal_marker, parse_paren_list, resolve_sequence_set,
    split_imap_args,
};

const BASE_CAPABILITIES: &str = "IMAP4rev1 IMAP4rev2 AUTH=PLAIN AUTH=XOAUTH2 IDLE UIDPLUS MOVE NAMESPACE CONDSTORE QRESYNC ACL QUOTA ESEARCH SORT THREAD=REFERENCES THREAD=ORDEREDSUBJECT ENABLE ID UNSELECT LITERAL+ SPECIAL-USE CREATE-SPECIAL-USE LIST-EXTENDED LIST-STATUS";

/// Configuration for `ImapServer`.
#[derive(Debug, Clone)]
pub struct ImapConfig {
    pub bind_addr: SocketAddr,
    pub hostname: String,
    pub tls_config: Option<Arc<ServerConfig>>,
    pub implicit_tls: bool,
    pub io_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_line_bytes: usize,
    pub max_literal_bytes: usize,
    pub oauth2_verifier: Option<Arc<dyn OAuth2Verifier>>,
    pub imapsieve: Option<Arc<ImapSieveEngine>>,
    pub metrics: Option<Arc<MetricsRegistry>>,
}

impl Default for ImapConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 1143)),
            hostname: "localhost".into(),
            tls_config: None,
            implicit_tls: false,
            io_timeout: Duration::from_secs(300),
            idle_timeout: Duration::from_secs(1800),
            max_line_bytes: 32 * 1024,
            max_literal_bytes: 50 * 1024 * 1024,
            oauth2_verifier: None,
            imapsieve: None,
            metrics: None,
        }
    }
}

/// Async `IMAP4rev1` / `IMAP4rev2` + IMAPS + STARTTLS + IDLE server.
#[derive(Debug)]
pub struct ImapServer<S: MailStore> {
    store: Arc<S>,
    fts: Option<Arc<FtsIndex>>,
    config: ImapConfig,
}

impl<S: MailStore + 'static> ImapServer<S> {
    /// Creates a new IMAP server.
    pub fn new(store: Arc<S>, fts: Option<Arc<FtsIndex>>, config: ImapConfig) -> Self {
        Self { store, fts, config }
    }

    /// Runs the IMAP accept loop indefinitely.
    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        self.serve_with_shutdown(listener, CancellationToken::new())
            .await
    }

    /// Runs the IMAP accept loop until shutdown is cancelled, draining active connections.
    pub async fn serve_with_shutdown(
        self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        info!(
            addr = %listener.local_addr()?,
            implicit_tls = self.config.implicit_tls,
            "IMAP server listening"
        );
        let mut tasks = tokio::task::JoinSet::new();

        loop {
            tokio::select! {
                () = shutdown.cancelled() => {
                    info!("IMAP server shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    let (stream, peer) = accept_res?;
                    let store = Arc::clone(&self.store);
                    let fts = self.fts.clone();
                    let config = self.config.clone();
                    let span = info_span!("imap_session", %peer, implicit_tls = config.implicit_tls);
                    tasks.spawn(async move {
                        let _session_guard = config
                            .metrics
                            .as_ref()
                            .map(|m| m.track_session(MetricProtocol::Imap));
                        if let Err(err) = handle_imap_session(stream, store, fts, config).await {
                            warn!(error = %err, "IMAP session ended with error");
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

enum ImapStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for ImapStream {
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

impl AsyncWrite for ImapStream {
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

#[derive(Debug, Default)]
struct SessionState {
    account: Option<String>,
    selected_owner: Option<String>,
    selected_mailbox: Option<MailboxId>,
    selected_mailbox_name: Option<String>,
    read_only: bool,
    is_tls: bool,
    condstore_enabled: bool,
    qresync_enabled: bool,
}

/// Parses the RFC 6154 `USE` parameter of CREATE, e.g.
/// `CREATE "Sent Items" (USE (\Sent))`. Returns the first known
/// special-use attribute, if any.
fn parse_create_use(args_raw: &str) -> Option<crate::store::SpecialUse> {
    let upper = args_raw.to_ascii_uppercase();
    let use_pos = upper.find("(USE")? + 1;
    let rest = &args_raw[use_pos + 3..];
    for token in rest.split(|c: char| c.is_whitespace() || c == '(' || c == ')') {
        if let Some(su) = crate::store::SpecialUse::from_imap_attribute(token) {
            return Some(su);
        }
    }
    None
}

fn capabilities_str(config: &ImapConfig, is_tls: bool) -> String {
    if !is_tls && config.tls_config.is_some() {
        format!("{BASE_CAPABILITIES} STARTTLS")
    } else {
        BASE_CAPABILITIES.to_string()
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
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "IMAP write timeout"))?
}

/// Handles a single IMAP connection lifecycle.
pub async fn handle_imap_session<S: MailStore>(
    stream: TcpStream,
    store: Arc<S>,
    fts: Option<Arc<FtsIndex>>,
    config: ImapConfig,
) -> std::io::Result<()> {
    let (imap_stream, is_tls) = if config.implicit_tls {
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
        (ImapStream::Tls(Box::new(tls)), true)
    } else {
        (ImapStream::Plain(stream), false)
    };

    let mut reader = BufReader::new(imap_stream);
    let mut state = SessionState {
        is_tls,
        ..SessionState::default()
    };

    let caps = capabilities_str(&config, state.is_tls);
    let greeting = format!(
        "* OK [CAPABILITY {caps}] {} dovecrate IMAP4rev2 ready\r\n",
        config.hostname
    );
    write_bytes(reader.get_mut(), greeting.as_bytes(), config.io_timeout).await?;

    let mut line = String::new();
    loop {
        line.clear();
        let n = match timeout(config.io_timeout, reader.read_line(&mut line)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = write_bytes(
                    reader.get_mut(),
                    b"* BYE Autologout; idle for too long\r\n",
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
                b"* BAD Command line too long\r\n",
                config.io_timeout,
            )
            .await?;
            continue;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }

        let Some((tag, rest)) = trimmed.split_once(' ') else {
            write_bytes(
                reader.get_mut(),
                b"* BAD Missing command\r\n",
                config.io_timeout,
            )
            .await?;
            continue;
        };
        let (cmd_raw, args_raw) = match rest.trim().split_once(' ') {
            Some((c, a)) => (c, a.trim()),
            None => (rest.trim(), ""),
        };
        let cmd = cmd_raw.to_ascii_uppercase();
        debug!(%tag, %cmd, "IMAP command");

        match cmd.as_str() {
            "CAPABILITY" => {
                let caps = capabilities_str(&config, state.is_tls);
                let resp = format!("* CAPABILITY {caps}\r\n{tag} OK CAPABILITY completed\r\n");
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "NOOP" => {
                if let (Some(acc), Some(mb_id)) = (&state.account, state.selected_mailbox) {
                    if let Ok(st) = store.mailbox_status(acc, mb_id).await {
                        let resp =
                            format!("* {} EXISTS\r\n* {} RECENT\r\n", st.messages, st.recent);
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
                let resp = format!("{tag} OK NOOP completed\r\n");
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "LOGOUT" => {
                let resp = format!(
                    "* BYE dovecrate IMAP4rev2 signing off\r\n{tag} OK LOGOUT completed\r\n"
                );
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                return Ok(());
            }
            "STARTTLS" => {
                if state.is_tls {
                    let resp = format!("{tag} BAD TLS already active\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let Some(tls_cfg) = config.tls_config.clone() else {
                    let resp = format!("{tag} NO STARTTLS not configured\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let resp = format!("{tag} OK Begin TLS negotiation now\r\n");
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;

                let inner = reader.into_inner();
                let ImapStream::Plain(tcp) = inner else {
                    return Ok(());
                };
                let acceptor = TlsAcceptor::from(tls_cfg);
                let tls = timeout(config.io_timeout, acceptor.accept(tcp))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timeout")
                    })??;
                reader = BufReader::new(ImapStream::Tls(Box::new(tls)));
                state.is_tls = true;
                state.account = None;
                state.selected_mailbox = None;
            }
            "LOGIN" => {
                let args = split_imap_args(args_raw);
                if args.len() != 2 {
                    let resp = format!("{tag} BAD LOGIN requires username and password\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                if store
                    .authenticate_for(&args[0], &args[1], Protocol::Imap)
                    .await
                    .unwrap_or(false)
                {
                    if let Some(m) = &config.metrics {
                        m.record_auth(MetricProtocol::Imap, true);
                    }
                    state.account = Some(args[0].to_ascii_lowercase());
                    let caps = capabilities_str(&config, state.is_tls);
                    let resp = format!("{tag} OK [CAPABILITY {caps}] LOGIN completed\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                } else {
                    if let Some(m) = &config.metrics {
                        m.record_auth(MetricProtocol::Imap, false);
                    }
                    let resp = format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                }
            }
            "AUTHENTICATE" => {
                let args = split_imap_args(args_raw);
                let mech = args
                    .first()
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_default();
                if mech != "PLAIN" && mech != "XOAUTH2" {
                    let resp = format!("{tag} NO Unsupported AUTHENTICATE mechanism\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let b64 = if args.len() >= 2 {
                    args[1].clone()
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

                let ok_user = if let Ok(decoded) = BASE64.decode(b64.trim()) {
                    if mech == "PLAIN" {
                        let fields: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
                        if fields.len() == 3 {
                            let user = String::from_utf8_lossy(fields[1]).into_owned();
                            let pass = String::from_utf8_lossy(fields[2]).into_owned();
                            if store
                                .authenticate_for(&user, &pass, Protocol::Imap)
                                .await
                                .unwrap_or(false)
                            {
                                Some(user.to_ascii_lowercase())
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else if let Some((user, token)) = parse_xoauth2_payload(&decoded) {
                        if let Some(verifier) = &config.oauth2_verifier {
                            if verifier.verify(&user, &token).await
                                && store
                                    .protocol_access(&user, Protocol::Imap)
                                    .await
                                    .unwrap_or(false)
                                && store.get_mailbox(&user, "INBOX").await.is_ok()
                            {
                                Some(user.to_ascii_lowercase())
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some(user) = ok_user {
                    state.account = Some(user);
                    let caps = capabilities_str(&config, state.is_tls);
                    let resp = format!("{tag} OK [CAPABILITY {caps}] AUTHENTICATE completed\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                } else {
                    let resp = format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                }
            }
            "ENABLE" => {
                if state.account.is_none() {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let mut enabled = Vec::new();
                for cap in split_imap_args(args_raw) {
                    match cap.to_ascii_uppercase().as_str() {
                        "CONDSTORE" => {
                            state.condstore_enabled = true;
                            enabled.push("CONDSTORE");
                        }
                        "QRESYNC" => {
                            state.condstore_enabled = true;
                            state.qresync_enabled = true;
                            enabled.push("QRESYNC");
                        }
                        _ => {}
                    }
                }
                let mut resp = String::new();
                if !enabled.is_empty() {
                    resp.push_str(&format!("* ENABLED {}\r\n", enabled.join(" ")));
                }
                resp.push_str(&format!("{tag} OK ENABLE completed\r\n"));
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "ID" => {
                let resp = format!(
                    "* ID (\"name\" \"dovecrate\" \"version\" \"0.2.0\" \"vendor\" \"Mailox\")\r\n\
                     {tag} OK ID completed\r\n"
                );
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "UNSELECT" => {
                state.selected_mailbox = None;
                state.selected_owner = None;
                state.selected_mailbox_name = None;
                state.read_only = false;
                let resp = format!("{tag} OK UNSELECT completed\r\n");
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "GETQUOTAROOT" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                let mb_name = args.first().map_or("INBOX", String::as_str);
                match store.get_quota(account).await {
                    Ok(q) => {
                        let used_kib = q.used_bytes.div_ceil(1024);
                        let limit_kib = q.limit_bytes.div_ceil(1024);
                        let resp = format!(
                            "* QUOTAROOT \"{mb_name}\" \"\"\r\n\
                             * QUOTA \"\" (STORAGE {used_kib} {limit_kib} MESSAGE {} 1000000)\r\n\
                             {tag} OK GETQUOTAROOT completed\r\n",
                            q.message_count
                        );
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "GETQUOTA" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                match store.get_quota(account).await {
                    Ok(q) => {
                        let used_kib = q.used_bytes.div_ceil(1024);
                        let limit_kib = q.limit_bytes.div_ceil(1024);
                        let resp = format!(
                            "* QUOTA \"\" (STORAGE {used_kib} {limit_kib} MESSAGE {} 1000000)\r\n\
                             {tag} OK GETQUOTA completed\r\n",
                            q.message_count
                        );
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "GETACL" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.is_empty() {
                    let resp = format!("{tag} BAD GETACL requires mailbox\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let (owner, mb_name) = resolve_mailbox_owner(account, &args[0]);
                match store.get_mailbox(&owner, &mb_name).await {
                    Ok(mb) => {
                        let rights = store.my_rights(account, mb.id).await.unwrap_or_default();
                        if !rights.contains(AclRight::Admin) {
                            let resp =
                                format!("{tag} NO Permission denied (requires 'a' right)\r\n");
                            write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout)
                                .await?;
                            continue;
                        }
                        let entries = store.get_acl(&owner, mb.id).await.unwrap_or_default();
                        let pairs = entries
                            .iter()
                            .map(|e| format!("\"{}\" \"{}\"", e.identifier, e.rights))
                            .collect::<Vec<_>>()
                            .join(" ");
                        let resp = format!(
                            "* ACL \"{}\" {pairs}\r\n{tag} OK GETACL completed\r\n",
                            args[0]
                        );
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "SETACL" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.len() < 3 {
                    let resp =
                        format!("{tag} BAD SETACL requires mailbox, identifier, and rights\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let (owner, mb_name) = resolve_mailbox_owner(account, &args[0]);
                match store.get_mailbox(&owner, &mb_name).await {
                    Ok(mb) => {
                        let rights = store.my_rights(account, mb.id).await.unwrap_or_default();
                        if !rights.contains(AclRight::Admin) {
                            let resp =
                                format!("{tag} NO Permission denied (requires 'a' right)\r\n");
                            write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout)
                                .await?;
                            continue;
                        }
                        match store.set_acl(&owner, mb.id, &args[1], &args[2]).await {
                            Ok(_) => {
                                let resp = format!("{tag} OK SETACL completed\r\n");
                                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout)
                                    .await?;
                            }
                            Err(e) => {
                                let resp = format!("{tag} NO {e}\r\n");
                                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout)
                                    .await?;
                            }
                        }
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "DELETEACL" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.len() < 2 {
                    let resp = format!("{tag} BAD DELETEACL requires mailbox and identifier\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let (owner, mb_name) = resolve_mailbox_owner(account, &args[0]);
                match store.get_mailbox(&owner, &mb_name).await {
                    Ok(mb) => {
                        let rights = store.my_rights(account, mb.id).await.unwrap_or_default();
                        if !rights.contains(AclRight::Admin) {
                            let resp =
                                format!("{tag} NO Permission denied (requires 'a' right)\r\n");
                            write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout)
                                .await?;
                            continue;
                        }
                        match store.delete_acl(&owner, mb.id, &args[1]).await {
                            Ok(()) => {
                                let resp = format!("{tag} OK DELETEACL completed\r\n");
                                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout)
                                    .await?;
                            }
                            Err(e) => {
                                let resp = format!("{tag} NO {e}\r\n");
                                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout)
                                    .await?;
                            }
                        }
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "MYRIGHTS" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.is_empty() {
                    let resp = format!("{tag} BAD MYRIGHTS requires mailbox\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let (owner, mb_name) = resolve_mailbox_owner(account, &args[0]);
                match store.get_mailbox(&owner, &mb_name).await {
                    Ok(mb) => {
                        let rights = store.my_rights(account, mb.id).await.unwrap_or_default();
                        let resp = format!(
                            "* MYRIGHTS \"{}\" \"{rights}\"\r\n{tag} OK MYRIGHTS completed\r\n",
                            args[0]
                        );
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "LISTRIGHTS" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.len() < 2 {
                    let resp = format!("{tag} BAD LISTRIGHTS requires mailbox and identifier\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let (owner, mb_name) = resolve_mailbox_owner(account, &args[0]);
                match store.get_mailbox(&owner, &mb_name).await {
                    Ok(_) => {
                        let optional = ALL_STANDARD_RIGHTS
                            .chars()
                            .map(|c| c.to_string())
                            .collect::<Vec<_>>()
                            .join(" ");
                        let resp = format!(
                            "* LISTRIGHTS \"{}\" \"{}\" \"\" {optional}\r\n{tag} OK LISTRIGHTS completed\r\n",
                            args[0], args[1]
                        );
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "IDLE" => {
                let (Some(account), Some(mb_id)) = (state.account.clone(), state.selected_mailbox)
                else {
                    let resp = format!("{tag} BAD Select a mailbox before IDLE\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                handle_idle(&mut reader, &store, &account, mb_id, tag, &config).await?;
            }
            "NAMESPACE" => {
                if state.account.is_none() {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let resp = format!(
                    "* NAMESPACE ((\"\" \"/\")) ((\"Shared/\" \"/\")) NIL\r\n{tag} OK NAMESPACE completed\r\n"
                );
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "LIST" | "LSUB" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.len() < 2 {
                    let resp = format!("{tag} BAD {cmd} requires reference and pattern\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let pattern = &args[1];
                let subscribed_only = cmd == "LSUB";
                let status_items = parse_list_return_status(&args[2..]);

                if pattern.is_empty() {
                    let resp =
                        format!("* {cmd} (\\Noselect) \"/\" \"\"\r\n{tag} OK {cmd} completed\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }

                match store.list_mailboxes(account).await {
                    Ok(mailboxes) => {
                        let mut out = String::new();
                        for mb in mailboxes {
                            if subscribed_only && !mb.subscribed {
                                continue;
                            }
                            if !mailbox_matches_pattern(&mb.name, pattern) {
                                continue;
                            }
                            let mut attrs = vec!["\\HasNoChildren"];
                            if mb.subscribed {
                                attrs.push("\\Subscribed");
                            }
                            if let Some(su) = mb
                                .special_use
                                .and_then(crate::store::SpecialUse::imap_attribute)
                            {
                                attrs.push(su);
                            }
                            out.push_str(&format!(
                                "* {cmd} ({}) \"/\" \"{}\"\r\n",
                                attrs.join(" "),
                                mb.name
                            ));
                            if let Some(ref items) = status_items {
                                if let Ok(st) = store.mailbox_status(account, mb.id).await {
                                    let formatted = format_status_items(&st, items);
                                    out.push_str(&format!(
                                        "* STATUS \"{}\" ({formatted})\r\n",
                                        mb.name
                                    ));
                                }
                            }
                        }
                        if cmd == "LIST" {
                            if let Ok(shared_boxes) = store.list_shared_mailboxes(account).await {
                                for smb in shared_boxes {
                                    let full_name = format!("Shared/{}/{}", smb.account, smb.name);
                                    if mailbox_matches_pattern(&full_name, pattern) {
                                        out.push_str(&format!(
                                            "* LIST () \"/\" \"{full_name}\"\r\n"
                                        ));
                                    }
                                }
                            }
                        }
                        out.push_str(&format!("{tag} OK {cmd} completed\r\n"));
                        write_bytes(reader.get_mut(), out.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "CREATE" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.is_empty() {
                    let resp = format!("{tag} BAD CREATE requires mailbox name\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                // RFC 6154 CREATE-SPECIAL-USE: CREATE name (USE (\Sent))
                let special_use = parse_create_use(args_raw);
                match store.create_mailbox(account, &args[0], special_use).await {
                    Ok(_) => {
                        let resp = format!("{tag} OK CREATE completed\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "DELETE" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.is_empty() {
                    let resp = format!("{tag} BAD DELETE requires mailbox name\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                match store.delete_mailbox(account, &args[0]).await {
                    Ok(()) => {
                        let resp = format!("{tag} OK DELETE completed\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "RENAME" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.len() != 2 {
                    let resp = format!("{tag} BAD RENAME requires old and new name\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                match store.rename_mailbox(account, &args[0], &args[1]).await {
                    Ok(()) => {
                        let resp = format!("{tag} OK RENAME completed\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "SUBSCRIBE" | "UNSUBSCRIBE" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.is_empty() {
                    let resp = format!("{tag} BAD {cmd} requires mailbox name\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let subscribed = cmd == "SUBSCRIBE";
                match store.set_subscribed(account, &args[0], subscribed).await {
                    Ok(()) => {
                        let resp = format!("{tag} OK {cmd} completed\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "SELECT" | "EXAMINE" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.is_empty() {
                    let resp = format!("{tag} BAD {cmd} requires mailbox name\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let (owner, mb_name) = resolve_mailbox_owner(account, &args[0]);
                match store.get_mailbox(&owner, &mb_name).await {
                    Ok(mb) => {
                        let rights = store.my_rights(account, mb.id).await.unwrap_or_default();
                        if !rights.contains(AclRight::Read) {
                            let resp =
                                format!("{tag} NO Permission denied (requires 'r' right)\r\n");
                            write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout)
                                .await?;
                            continue;
                        }
                        let st = store
                            .mailbox_status(&owner, mb.id)
                            .await
                            .unwrap_or_default();
                        state.selected_owner = Some(owner.clone());
                        state.selected_mailbox = Some(mb.id);
                        state.selected_mailbox_name = Some(mb.name.clone());
                        state.read_only = cmd == "EXAMINE"
                            || (!rights.contains(AclRight::Write)
                                && !rights.contains(AclRight::Seen)
                                && !rights.contains(AclRight::DeleteMessages));

                        let mut qresync_params: Option<(u32, u64)> = None;
                        if args.len() >= 2 {
                            let sel_params = parse_paren_list(&args[1]);
                            let mut idx = 0;
                            while idx < sel_params.len() {
                                let p = sel_params[idx].to_ascii_uppercase();
                                if p == "CONDSTORE" {
                                    state.condstore_enabled = true;
                                } else if p == "QRESYNC" && idx + 1 < sel_params.len() {
                                    state.condstore_enabled = true;
                                    state.qresync_enabled = true;
                                    let qargs = parse_paren_list(&sel_params[idx + 1]);
                                    if qargs.len() >= 2 {
                                        if let (Ok(uv), Ok(ms)) =
                                            (qargs[0].parse::<u32>(), qargs[1].parse::<u64>())
                                        {
                                            qresync_params = Some((uv, ms));
                                        }
                                    }
                                    idx += 1;
                                }
                                idx += 1;
                            }
                        }

                        let access = if state.read_only {
                            "READ-ONLY"
                        } else {
                            "READ-WRITE"
                        };
                        let mut resp = format!(
                            "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
                             * OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Flags permitted\r\n\
                             * {} EXISTS\r\n\
                             * {} RECENT\r\n\
                             * OK [UIDVALIDITY {}] UIDs valid\r\n\
                             * OK [UIDNEXT {}] Predicted next UID\r\n\
                             * OK [HIGHESTMODSEQ {}] Highest modseq\r\n",
                            st.messages, st.recent, st.uid_validity, st.uid_next, st.highest_modseq
                        );

                        if let Some((req_uv, since_ms)) = qresync_params {
                            if req_uv == st.uid_validity {
                                let vanished = store
                                    .list_vanished_since(&owner, mb.id, since_ms)
                                    .await
                                    .unwrap_or_default();
                                if !vanished.is_empty() {
                                    resp.push_str(&format!(
                                        "* VANISHED (EARLIER) {}\r\n",
                                        format_uid_set(&vanished)
                                    ));
                                }
                                let all_msgs =
                                    store.list_messages(&owner, mb.id).await.unwrap_or_default();
                                for (i, m) in all_msgs.iter().enumerate() {
                                    if m.modseq > since_ms {
                                        let fl = format_flags(&m.flags);
                                        resp.push_str(&format!(
                                            "* {} FETCH (UID {} FLAGS ({fl}) MODSEQ ({}))\r\n",
                                            i + 1,
                                            m.uid,
                                            m.modseq
                                        ));
                                    }
                                }
                            }
                        }

                        resp.push_str(&format!("{tag} OK [{access}] {cmd} completed\r\n"));
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "STATUS" => {
                let Some(account) = &state.account else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                let args = split_imap_args(args_raw);
                if args.len() < 2 {
                    let resp = format!("{tag} BAD STATUS requires mailbox and items\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                match store.get_mailbox(account, &args[0]).await {
                    Ok(mb) => {
                        let st = store
                            .mailbox_status(account, mb.id)
                            .await
                            .unwrap_or_default();
                        let items = parse_paren_list(&args[1]);
                        let formatted = format_status_items(&st, &items);
                        let resp = format!(
                            "* STATUS \"{}\" ({formatted})\r\n{tag} OK STATUS completed\r\n",
                            mb.name
                        );
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "APPEND" => {
                let Some(account) = state.account.clone() else {
                    let resp = format!("{tag} NO Not authenticated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                handle_append(
                    &mut reader,
                    &store,
                    fts.as_deref(),
                    &account,
                    tag,
                    args_raw,
                    &config,
                )
                .await?;
            }
            "CHECK" => {
                let resp = format!("{tag} OK CHECK completed\r\n");
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "CLOSE" => {
                if let (Some(acc), Some(mb_id)) = (&state.account, state.selected_mailbox) {
                    if !state.read_only {
                        let _ = store.expunge(acc, mb_id).await;
                    }
                }
                state.selected_mailbox = None;
                state.read_only = false;
                let resp = format!("{tag} OK CLOSE completed\r\n");
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
            "EXPUNGE" => {
                let (Some(acc), Some(mb_id)) = (&state.account, state.selected_mailbox) else {
                    let resp = format!("{tag} BAD No mailbox selected\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                };
                if state.read_only {
                    let resp = format!("{tag} NO Mailbox is read-only\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let before = store.list_messages(acc, mb_id).await.unwrap_or_default();
                match store.expunge(acc, mb_id).await {
                    Ok(expunged_uids) => {
                        let mut out = String::new();
                        let mut offset = 0usize;
                        for (idx, m) in before.iter().enumerate() {
                            if expunged_uids.contains(&m.uid) {
                                let seq = idx + 1 - offset;
                                out.push_str(&format!("* {seq} EXPUNGE\r\n"));
                                offset += 1;
                            }
                        }
                        out.push_str(&format!("{tag} OK EXPUNGE completed\r\n"));
                        write_bytes(reader.get_mut(), out.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let resp = format!("{tag} NO {e}\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "UID" => {
                if args_raw.is_empty() {
                    let resp = format!("{tag} BAD Missing UID subcommand\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    continue;
                }
                let (sub_raw, sub_args) = match args_raw.split_once(' ') {
                    Some((c, a)) => (c.to_ascii_uppercase(), a.trim()),
                    None => (args_raw.to_ascii_uppercase(), ""),
                };
                dispatch_mailbox_cmd(
                    reader.get_mut(),
                    &store,
                    fts.as_deref(),
                    &state,
                    tag,
                    &sub_raw,
                    sub_args,
                    true,
                    &config,
                )
                .await?;
            }
            "SEARCH" | "SORT" | "THREAD" | "FETCH" | "STORE" | "COPY" | "MOVE" => {
                dispatch_mailbox_cmd(
                    reader.get_mut(),
                    &store,
                    fts.as_deref(),
                    &state,
                    tag,
                    &cmd,
                    args_raw,
                    false,
                    &config,
                )
                .await?;
            }
            _ => {
                let resp = format!("{tag} BAD Unknown command {cmd}\r\n");
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
            }
        }
    }
}

async fn handle_idle<S: MailStore>(
    reader: &mut BufReader<ImapStream>,
    store: &Arc<S>,
    account: &str,
    mailbox_id: MailboxId,
    tag: &str,
    config: &ImapConfig,
) -> std::io::Result<()> {
    let mut rx = store.subscribe();
    write_bytes(reader.get_mut(), b"+ idling\r\n", config.io_timeout).await?;

    let mut line = String::new();
    let deadline = tokio::time::Instant::now() + config.idle_timeout;

    loop {
        line.clear();
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => {
                let resp = format!("{tag} OK IDLE timed out\r\n");
                write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                return Ok(());
            }
            read_res = reader.read_line(&mut line) => {
                let n = read_res?;
                if n == 0 {
                    return Ok(());
                }
                if line.trim().eq_ignore_ascii_case("DONE") {
                    let resp = format!("{tag} OK IDLE terminated\r\n");
                    write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    return Ok(());
                }
            }
            ev_res = rx.recv() => {
                match ev_res {
                    Ok(StoreEvent::MessageAppended { account: ev_acc, mailbox_id: ev_mb, exists, .. })
                        if ev_acc == account && ev_mb == mailbox_id =>
                    {
                        let resp = format!("* {exists} EXISTS\r\n* 1 RECENT\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                    }
                    Ok(StoreEvent::MessagesExpunged { account: ev_acc, mailbox_id: ev_mb, uids, .. })
                        if ev_acc == account && ev_mb == mailbox_id =>
                    {
                        let mut out = String::new();
                        for _ in uids {
                            out.push_str("* 1 EXPUNGE\r\n");
                        }
                        write_bytes(reader.get_mut(), out.as_bytes(), config.io_timeout).await?;
                    }
                    Ok(StoreEvent::FlagsChanged { account: ev_acc, mailbox_id: ev_mb, uids, highest_modseq })
                        if ev_acc == account && ev_mb == mailbox_id =>
                    {
                        if let Ok(msgs) = store.list_messages(account, mailbox_id).await {
                            let mut out = String::new();
                            for (idx, m) in msgs.iter().enumerate() {
                                if uids.contains(&m.uid) {
                                    let flags = format_flags(&m.flags);
                                    out.push_str(&format!(
                                        "* {} FETCH (UID {} FLAGS ({flags}) MODSEQ ({highest_modseq}))\r\n",
                                        idx + 1,
                                        m.uid
                                    ));
                                }
                            }
                            if !out.is_empty() {
                                write_bytes(reader.get_mut(), out.as_bytes(), config.io_timeout).await?;
                            }
                        }
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        let resp = format!("{tag} OK IDLE terminated\r\n");
                        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
                        return Ok(());
                    }
                }
            }
        }
    }
}

async fn handle_append<S: MailStore>(
    reader: &mut BufReader<ImapStream>,
    store: &Arc<S>,
    fts: Option<&FtsIndex>,
    account: &str,
    tag: &str,
    args_raw: &str,
    config: &ImapConfig,
) -> std::io::Result<()> {
    let args = split_imap_args(args_raw);
    if args.len() < 2 {
        let resp = format!("{tag} BAD APPEND requires mailbox and literal\r\n");
        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
        return Ok(());
    }
    let mailbox_name = &args[0];
    let Some(lit_token) = args.last() else {
        let resp = format!("{tag} BAD Missing literal\r\n");
        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
        return Ok(());
    };
    let Some((lit_len, non_sync)) = parse_literal_marker(lit_token) else {
        let resp = format!("{tag} BAD Expected literal size\r\n");
        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
        return Ok(());
    };
    if lit_len > config.max_literal_bytes {
        let resp = format!("{tag} NO [TOOBIG] Message exceeds maximum literal size\r\n");
        write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
        return Ok(());
    }

    let mut flags = BTreeSet::new();
    for tok in &args[1..args.len() - 1] {
        if tok.starts_with('(') && tok.ends_with(')') {
            for f in parse_paren_list(tok) {
                flags.insert(Flag::parse_imap(&f));
            }
        }
    }

    if !non_sync {
        write_bytes(
            reader.get_mut(),
            b"+ Ready for literal data\r\n",
            config.io_timeout,
        )
        .await?;
    }

    let mut buf = vec![0u8; lit_len];
    timeout(config.io_timeout, reader.read_exact(&mut buf))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "APPEND literal timeout")
        })??;
    let mut trail = String::new();
    let _ = timeout(config.io_timeout, reader.read_line(&mut trail)).await;

    let raw = Bytes::from(buf);
    match store
        .append_message(AppendRequest {
            account: account.to_string(),
            mailbox: mailbox_name.clone(),
            raw: raw.clone(),
            flags,
            internal_date: None,
        })
        .await
    {
        Ok(meta) => {
            if let Some(m) = &config.metrics {
                m.record_message_appended();
            }
            if let Some(index) = fts {
                let _ = index.index_raw_message(account, meta.mailbox_id, meta.uid, &raw);
            }
            if let Some(engine) = &config.imapsieve {
                if let Some(m) = &config.metrics {
                    m.record_sieve_execution();
                }
                let _ = engine
                    .handle_event(&ImapSieveEvent {
                        account: account.to_string(),
                        cause: ImapSieveCause::Append,
                        mailbox: mailbox_name.clone(),
                        source_mailbox: None,
                        changed_flags: Vec::new(),
                        raw_message: raw.to_vec(),
                    })
                    .await;
            }
            let uid_validity = store
                .get_mailbox_by_id(account, meta.mailbox_id)
                .await
                .map_or(1, |m| m.uid_validity);
            let resp = format!(
                "{tag} OK [APPENDUID {uid_validity} {}] APPEND completed\r\n",
                meta.uid
            );
            write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
        }
        Err(e) => {
            let resp = format!("{tag} NO [OVERQUOTA] {e}\r\n");
            write_bytes(reader.get_mut(), resp.as_bytes(), config.io_timeout).await?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_mailbox_cmd<S: MailStore, W: AsyncWrite + Unpin>(
    writer: &mut W,
    store: &Arc<S>,
    fts: Option<&FtsIndex>,
    state: &SessionState,
    tag: &str,
    cmd: &str,
    args_raw: &str,
    is_uid: bool,
    config: &ImapConfig,
) -> std::io::Result<()> {
    let io_timeout = config.io_timeout;
    let (Some(account), Some(mb_id)) = (&state.account, state.selected_mailbox) else {
        let resp = format!("{tag} BAD No mailbox selected\r\n");
        write_bytes(writer, resp.as_bytes(), io_timeout).await?;
        return Ok(());
    };
    let owner = state.selected_owner.as_deref().unwrap_or(account.as_str());
    let messages = store.list_messages(owner, mb_id).await.unwrap_or_default();

    match cmd {
        "EXPUNGE" if is_uid => {
            let rights = store.my_rights(account, mb_id).await.unwrap_or_default();
            if state.read_only || !rights.contains(AclRight::Expunge) {
                let resp = format!("{tag} NO Permission denied\r\n");
                write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                return Ok(());
            }
            let target_uids = resolve_target_uids(&messages, args_raw.trim(), true);
            match store.expunge_uids(owner, mb_id, &target_uids).await {
                Ok(expunged) => {
                    let mut out = String::new();
                    if state.qresync_enabled && !expunged.is_empty() {
                        out.push_str(&format!("* VANISHED {}\r\n", format_uid_set(&expunged)));
                    } else {
                        let mut offset = 0usize;
                        for (idx, m) in messages.iter().enumerate() {
                            if expunged.contains(&m.uid) {
                                out.push_str(&format!("* {} EXPUNGE\r\n", idx + 1 - offset));
                                offset += 1;
                            }
                        }
                    }
                    out.push_str(&format!("{tag} OK UID EXPUNGE completed\r\n"));
                    write_bytes(writer, out.as_bytes(), io_timeout).await?;
                }
                Err(e) => {
                    let resp = format!("{tag} NO {e}\r\n");
                    write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                }
            }
        }
        "SEARCH" => {
            let tokens = split_imap_args(args_raw);
            let (esearch, criteria) = split_esearch_return(&tokens);
            let bodies = load_bodies_if_needed(store, owner, mb_id, &messages, criteria).await;
            let matching_uids = eval_imap_search(owner, mb_id, &messages, &bodies, fts, criteria);
            let ids: Vec<u32> = if is_uid {
                matching_uids.clone()
            } else {
                messages
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| matching_uids.contains(&m.uid))
                    .map(|(idx, _)| (idx as u32) + 1)
                    .collect()
            };

            let line = if esearch.enabled {
                let mut parts = vec![format!("(TAG \"{tag}\")")];
                if is_uid {
                    parts.push("UID".to_string());
                }
                if esearch.min {
                    if let Some(&min_id) = ids.first() {
                        parts.push(format!("MIN {min_id}"));
                    }
                }
                if esearch.max {
                    if let Some(&max_id) = ids.last() {
                        parts.push(format!("MAX {max_id}"));
                    }
                }
                if esearch.count {
                    parts.push(format!("COUNT {}", ids.len()));
                }
                if esearch.all && !ids.is_empty() {
                    parts.push(format!("ALL {}", format_uid_set(&ids)));
                }
                format!("* ESEARCH {}\r\n", parts.join(" "))
            } else if ids.is_empty() {
                "* SEARCH\r\n".to_string()
            } else {
                let s = ids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("* SEARCH {s}\r\n")
            };
            let resp = format!("{line}{tag} OK SEARCH completed\r\n");
            write_bytes(writer, resp.as_bytes(), io_timeout).await?;
        }
        "SORT" => {
            let tokens = split_imap_args(args_raw);
            if tokens.len() < 3 {
                let resp =
                    format!("{tag} BAD SORT requires (criteria) charset search-criteria\r\n");
                write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                return Ok(());
            }
            let criteria = &tokens[2..];
            let bodies = load_bodies_if_needed(store, owner, mb_id, &messages, criteria).await;
            let matched = eval_imap_search(owner, mb_id, &messages, &bodies, fts, criteria);
            let sorted_uids = eval_imap_sort(&messages, &matched, &tokens[0]);
            let seq_by_uid: HashMap<u32, u32> = messages
                .iter()
                .enumerate()
                .map(|(i, m)| (m.uid, (i as u32) + 1))
                .collect();
            let ids: Vec<String> = sorted_uids
                .iter()
                .map(|u| {
                    if is_uid {
                        u.to_string()
                    } else {
                        seq_by_uid.get(u).copied().unwrap_or(*u).to_string()
                    }
                })
                .collect();
            let line = if ids.is_empty() {
                "* SORT\r\n".to_string()
            } else {
                format!("* SORT {}\r\n", ids.join(" "))
            };
            let resp = format!("{line}{tag} OK SORT completed\r\n");
            write_bytes(writer, resp.as_bytes(), io_timeout).await?;
        }
        "THREAD" => {
            let tokens = split_imap_args(args_raw);
            if tokens.len() < 3 {
                let resp =
                    format!("{tag} BAD THREAD requires algorithm charset search-criteria\r\n");
                write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                return Ok(());
            }
            let algorithm = &tokens[0];
            let criteria = &tokens[2..];
            let bodies = load_bodies_if_needed(store, owner, mb_id, &messages, criteria).await;
            let matched = eval_imap_search(owner, mb_id, &messages, &bodies, fts, criteria);
            let tree = eval_imap_thread(&messages, &matched, algorithm, is_uid);
            let line = if tree.is_empty() {
                "* THREAD\r\n".to_string()
            } else {
                format!("* THREAD {tree}\r\n")
            };
            let resp = format!("{line}{tag} OK THREAD completed\r\n");
            write_bytes(writer, resp.as_bytes(), io_timeout).await?;
        }
        "FETCH" => {
            let args = split_imap_args(args_raw);
            if args.len() < 2 {
                let resp = format!("{tag} BAD FETCH requires sequence set and items\r\n");
                write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                return Ok(());
            }
            let mut changed_since: Option<u64> = None;
            let mut report_vanished = false;
            let mut item_args = &args[1..];
            if args.len() >= 3 && args[args.len() - 1].starts_with('(') {
                let mods = parse_paren_list(&args[args.len() - 1]);
                if mods
                    .first()
                    .is_some_and(|m| m.eq_ignore_ascii_case("CHANGEDSINCE"))
                {
                    if let Some(ms_str) = mods.get(1) {
                        changed_since = ms_str.parse::<u64>().ok();
                    }
                    report_vanished = mods.iter().any(|m| m.eq_ignore_ascii_case("VANISHED"));
                    item_args = &args[1..args.len() - 1];
                }
            }

            if let Some(since_ms) = changed_since {
                if report_vanished && is_uid {
                    let vanished = store
                        .list_vanished_since(owner, mb_id, since_ms)
                        .await
                        .unwrap_or_default();
                    if !vanished.is_empty() {
                        let vline =
                            format!("* VANISHED (EARLIER) {}\r\n", format_uid_set(&vanished));
                        write_bytes(writer, vline.as_bytes(), io_timeout).await?;
                    }
                }
            }

            let targets = resolve_target_messages(&messages, &args[0], is_uid);
            let mut items = expand_fetch_items(item_args, is_uid);
            if changed_since.is_some() && !items.iter().any(|i| i.eq_ignore_ascii_case("MODSEQ")) {
                items.push("MODSEQ".to_string());
            }

            for (seq_num, msg) in targets {
                if let Some(since_ms) = changed_since {
                    if msg.modseq <= since_ms {
                        continue;
                    }
                }
                let resp = build_fetch_response(
                    store,
                    owner,
                    mb_id,
                    seq_num,
                    msg,
                    &items,
                    state.read_only,
                )
                .await;
                write_bytes(writer, &resp, io_timeout).await?;
            }
            let done = format!("{tag} OK FETCH completed\r\n");
            write_bytes(writer, done.as_bytes(), io_timeout).await?;
        }
        "STORE" => {
            if state.read_only {
                let resp = format!("{tag} NO Mailbox is read-only\r\n");
                write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                return Ok(());
            }
            let args = split_imap_args(args_raw);
            if args.len() < 3 {
                let resp = format!("{tag} BAD STORE requires sequence set, action, and flags\r\n");
                write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                return Ok(());
            }
            let (unchanged_since, mode_arg, flags_arg) = if args.len() >= 4
                && args[1].starts_with('(')
                && args[1].to_ascii_uppercase().contains("UNCHANGEDSINCE")
            {
                let mods = parse_paren_list(&args[1]);
                let ms = mods.get(1).and_then(|s| s.parse::<u64>().ok());
                (ms, &args[2], &args[3])
            } else {
                (None, &args[1], &args[2])
            };

            let target_uids = resolve_target_uids(&messages, &args[0], is_uid);
            let mode_upper = mode_arg.to_ascii_uppercase();
            let silent = mode_upper.ends_with(".SILENT");
            let operation = if mode_upper.starts_with("+FLAGS") {
                FlagOperation::Add
            } else if mode_upper.starts_with("-FLAGS") {
                FlagOperation::Remove
            } else {
                FlagOperation::Set
            };
            let flags: BTreeSet<Flag> = parse_paren_list(flags_arg)
                .into_iter()
                .map(|f| Flag::parse_imap(&f))
                .collect();

            let rights = store.my_rights(account, mb_id).await.unwrap_or_default();
            let needs_seen = flags.contains(&Flag::Seen);
            let needs_del = flags.contains(&Flag::Deleted);
            let needs_other = flags
                .iter()
                .any(|f| !matches!(f, Flag::Seen | Flag::Deleted));
            if (needs_seen && !rights.contains(AclRight::Seen))
                || (needs_del && !rights.contains(AclRight::DeleteMessages))
                || (needs_other && !rights.contains(AclRight::Write))
            {
                let resp = format!("{tag} NO Permission denied for requested flag update\r\n");
                write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                return Ok(());
            }

            let changed_flag_names: Vec<String> =
                flags.iter().map(|f| f.as_imap_str().to_string()).collect();

            let store_res = if let Some(since_ms) = unchanged_since {
                store
                    .update_flags_unchangedsince(
                        owner,
                        mb_id,
                        &target_uids,
                        FlagUpdate { operation, flags },
                        since_ms,
                    )
                    .await
            } else {
                store
                    .update_flags(owner, mb_id, &target_uids, FlagUpdate { operation, flags })
                    .await
                    .map(|updated| crate::store::ConditionalStoreResult {
                        updated,
                        modified_uids: Vec::new(),
                    })
            };

            match store_res {
                Ok(res) => {
                    if let Some(engine) = &config.imapsieve {
                        let mb_name = state
                            .selected_mailbox_name
                            .clone()
                            .unwrap_or_else(|| "INBOX".to_string());
                        for u in &res.updated {
                            if let Ok(raw) = store.get_message_body(owner, mb_id, u.uid).await {
                                let _ = engine
                                    .handle_event(&ImapSieveEvent {
                                        account: owner.to_string(),
                                        cause: ImapSieveCause::Flag,
                                        mailbox: mb_name.clone(),
                                        source_mailbox: None,
                                        changed_flags: changed_flag_names.clone(),
                                        raw_message: raw.to_vec(),
                                    })
                                    .await;
                            }
                        }
                    }
                    let mut out = String::new();
                    if !silent {
                        for u in res.updated {
                            if let Some(pos) = messages.iter().position(|m| m.uid == u.uid) {
                                let flag_str = format_flags(&u.flags);
                                out.push_str(&format!(
                                    "* {} FETCH (UID {} FLAGS ({flag_str}) MODSEQ ({}))\r\n",
                                    pos + 1,
                                    u.uid,
                                    u.modseq
                                ));
                            }
                        }
                    }
                    if res.modified_uids.is_empty() {
                        out.push_str(&format!("{tag} OK STORE completed\r\n"));
                    } else {
                        out.push_str(&format!(
                            "{tag} OK [MODIFIED {}] Conditional STORE failed for modified messages\r\n",
                            format_uid_set(&res.modified_uids)
                        ));
                    }
                    write_bytes(writer, out.as_bytes(), io_timeout).await?;
                }
                Err(e) => {
                    let resp = format!("{tag} NO {e}\r\n");
                    write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                }
            }
        }
        "COPY" | "MOVE" => {
            let args = split_imap_args(args_raw);
            if args.len() != 2 {
                let resp = format!("{tag} BAD {cmd} requires sequence set and destination\r\n");
                write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                return Ok(());
            }
            let target_uids = resolve_target_uids(&messages, &args[0], is_uid);
            let dest = &args[1];

            let mut raw_snapshots: Vec<Vec<u8>> = Vec::new();
            if config.imapsieve.is_some() {
                for &uid in &target_uids {
                    if let Ok(raw) = store.get_message_body(owner, mb_id, uid).await {
                        raw_snapshots.push(raw.to_vec());
                    }
                }
            }

            let res = if cmd == "MOVE" {
                store.move_messages(owner, mb_id, &target_uids, dest).await
            } else {
                store.copy_messages(owner, mb_id, &target_uids, dest).await
            };
            match res {
                Ok(new_uids) => {
                    if let Some(engine) = &config.imapsieve {
                        let src_name = state.selected_mailbox_name.clone();
                        for raw_msg in raw_snapshots {
                            let _ = engine
                                .handle_event(&ImapSieveEvent {
                                    account: owner.to_string(),
                                    cause: ImapSieveCause::Copy,
                                    mailbox: dest.clone(),
                                    source_mailbox: src_name.clone(),
                                    changed_flags: Vec::new(),
                                    raw_message: raw_msg,
                                })
                                .await;
                        }
                    }

                    let mut out = String::new();
                    if cmd == "MOVE" {
                        if state.qresync_enabled && !target_uids.is_empty() {
                            out.push_str(&format!(
                                "* VANISHED {}\r\n",
                                format_uid_set(&target_uids)
                            ));
                        } else {
                            let mut offset = 0usize;
                            for (idx, m) in messages.iter().enumerate() {
                                if target_uids.contains(&m.uid) {
                                    out.push_str(&format!("* {} EXPUNGE\r\n", idx + 1 - offset));
                                    offset += 1;
                                }
                            }
                        }
                    }
                    let dest_uv = store
                        .get_mailbox(owner, dest)
                        .await
                        .map_or(1, |m| m.uid_validity);
                    let src_set = format_uid_set(&target_uids);
                    let dst_set = format_uid_set(&new_uids);
                    if new_uids.is_empty() {
                        out.push_str(&format!("{tag} OK {cmd} completed\r\n"));
                    } else {
                        out.push_str(&format!(
                            "{tag} OK [COPYUID {dest_uv} {src_set} {dst_set}] {cmd} completed\r\n"
                        ));
                    }
                    write_bytes(writer, out.as_bytes(), io_timeout).await?;
                }
                Err(e) => {
                    let resp = format!("{tag} NO {e}\r\n");
                    write_bytes(writer, resp.as_bytes(), io_timeout).await?;
                }
            }
        }
        _ => {
            let resp = format!("{tag} BAD Unsupported command {cmd}\r\n");
            write_bytes(writer, resp.as_bytes(), io_timeout).await?;
        }
    }

    Ok(())
}

fn resolve_mailbox_owner(account: &str, raw_name: &str) -> (String, String) {
    if let Some((owner, mb)) = parse_shared_mailbox_path(raw_name) {
        (owner, mb)
    } else {
        (account.to_string(), raw_name.to_string())
    }
}

async fn load_bodies_if_needed<S: MailStore>(
    store: &Arc<S>,
    owner: &str,
    mb_id: MailboxId,
    messages: &[MessageMeta],
    criteria: &[String],
) -> HashMap<u32, String> {
    let needs_body = criteria
        .iter()
        .any(|t| t.eq_ignore_ascii_case("BODY") || t.eq_ignore_ascii_case("TEXT"));
    let mut map = HashMap::new();
    if !needs_body {
        return map;
    }
    for m in messages {
        if let Ok(raw) = store.get_message_body(owner, mb_id, m.uid).await {
            map.insert(m.uid, String::from_utf8_lossy(&raw).into_owned());
        }
    }
    map
}

fn expand_fetch_items(raw_args: &[String], is_uid: bool) -> Vec<String> {
    let mut items = Vec::new();
    for arg in raw_args {
        let expanded = if arg.starts_with('(') && arg.ends_with(')') {
            parse_fetch_list(&arg[1..arg.len() - 1])
        } else {
            vec![arg.clone()]
        };
        for item in expanded {
            match item.to_ascii_uppercase().as_str() {
                "ALL" => {
                    items.extend(
                        ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"]
                            .into_iter()
                            .map(str::to_string),
                    );
                }
                "FAST" => {
                    items.extend(
                        ["FLAGS", "INTERNALDATE", "RFC822.SIZE"]
                            .into_iter()
                            .map(str::to_string),
                    );
                }
                "FULL" => {
                    items.extend(
                        ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"]
                            .into_iter()
                            .map(str::to_string),
                    );
                }
                _ => items.push(item),
            }
        }
    }
    if is_uid && !items.iter().any(|i| i.eq_ignore_ascii_case("UID")) {
        items.insert(0, "UID".to_string());
    }
    items
}

fn parse_fetch_list(input: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut current = String::new();
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;

    for ch in input.chars() {
        match ch {
            '[' => {
                bracket_depth += 1;
                current.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                current.push(ch);
            }
            '(' => {
                paren_depth += 1;
                current.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                current.push(ch);
            }
            c if c.is_ascii_whitespace() && bracket_depth == 0 && paren_depth == 0 => {
                if !current.is_empty() {
                    items.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        items.push(current);
    }
    items
}

async fn build_fetch_response<S: MailStore>(
    store: &Arc<S>,
    account: &str,
    mailbox_id: MailboxId,
    seq_num: usize,
    msg: &MessageMeta,
    items: &[String],
    read_only: bool,
) -> Vec<u8> {
    let needs_body = items.iter().any(|item| {
        let u = item.to_ascii_uppercase();
        u.starts_with("BODY") || (u.starts_with("RFC822") && u != "RFC822.SIZE") || u == "ENVELOPE"
    });
    let raw_body = if needs_body {
        store
            .get_message_body(account, mailbox_id, msg.uid)
            .await
            .ok()
    } else {
        None
    };

    let mut mark_seen = false;
    let mut out = format!("* {seq_num} FETCH (").into_bytes();

    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        let upper = item.to_ascii_uppercase();
        if upper == "UID" {
            out.extend_from_slice(format!("UID {}", msg.uid).as_bytes());
        } else if upper == "FLAGS" {
            let flags_str = format_flags(&msg.flags);
            out.extend_from_slice(format!("FLAGS ({flags_str})").as_bytes());
        } else if upper == "INTERNALDATE" {
            let date_str = msg.internal_date.format("%d-%b-%Y %H:%M:%S %z");
            out.extend_from_slice(format!("INTERNALDATE \"{date_str}\"").as_bytes());
        } else if upper == "RFC822.SIZE" {
            out.extend_from_slice(format!("RFC822.SIZE {}", msg.size).as_bytes());
        } else if upper == "MODSEQ" {
            out.extend_from_slice(format!("MODSEQ ({})", msg.modseq).as_bytes());
        } else if upper == "ENVELOPE" {
            let env = raw_body.as_deref().map_or_else(
                || "(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)".to_string(),
                |raw| ParsedMime::parse(raw).imap_envelope(),
            );
            out.extend_from_slice(format!("ENVELOPE {env}").as_bytes());
        } else if upper == "BODYSTRUCTURE" || upper == "BODY" {
            let bs = raw_body.as_deref().map_or_else(
                || "(\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 0 0)".to_string(),
                ParsedMime::imap_bodystructure,
            );
            out.extend_from_slice(format!("{upper} {bs}").as_bytes());
        } else if upper == "RFC822" || upper == "RFC822.HEADER" || upper == "RFC822.TEXT" {
            if upper != "RFC822.HEADER" {
                mark_seen = true;
            }
            let raw = raw_body.as_deref().unwrap_or(&[]);
            let slice = match upper.as_str() {
                "RFC822.HEADER" => split_headers_and_body(raw).0.to_vec(),
                "RFC822.TEXT" => split_headers_and_body(raw).1.to_vec(),
                _ => raw.to_vec(),
            };
            out.extend_from_slice(format!("{upper} {{{}}}\r\n", slice.len()).as_bytes());
            out.extend_from_slice(&slice);
        } else if upper.starts_with("BODY[") || upper.starts_with("BODY.PEEK[") {
            let is_peek = upper.starts_with("BODY.PEEK[");
            if !is_peek {
                mark_seen = true;
            }
            let section_start = item.find('[').map_or(0, |p| p + 1);
            let section_end = item.rfind(']').unwrap_or(item.len());
            let section = &item[section_start..section_end];
            let raw = raw_body.as_deref().unwrap_or(&[]);
            let payload = extract_body_section(raw, section);
            let resp_key = format!("BODY[{section}]");
            out.extend_from_slice(format!("{resp_key} {{{}}}\r\n", payload.len()).as_bytes());
            out.extend_from_slice(&payload);
        }
    }

    if mark_seen && !read_only && !msg.flags.contains(&Flag::Seen) {
        let _ = store
            .update_flags(
                account,
                mailbox_id,
                &[msg.uid],
                FlagUpdate {
                    operation: FlagOperation::Add,
                    flags: BTreeSet::from([Flag::Seen]),
                },
            )
            .await;
    }

    out.extend_from_slice(b")\r\n");
    out
}

fn extract_body_section(raw: &[u8], section: &str) -> Vec<u8> {
    let trimmed = section.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.is_empty() {
        return raw.to_vec();
    }
    if upper == "HEADER" {
        let mut h = split_headers_and_body(raw).0.to_vec();
        if !h.ends_with(b"\r\n\r\n") {
            h.extend_from_slice(b"\r\n");
        }
        return h;
    }
    if upper == "TEXT" {
        return split_headers_and_body(raw).1.to_vec();
    }
    if upper.starts_with("HEADER.FIELDS.NOT") {
        if let (Some(l), Some(r)) = (trimmed.find('('), trimmed.rfind(')')) {
            let fields = parse_paren_list(&trimmed[l..=r]);
            return extract_header_fields(raw, &fields, true);
        }
    }
    if upper.starts_with("HEADER.FIELDS") {
        if let (Some(l), Some(r)) = (trimmed.find('('), trimmed.rfind(')')) {
            let fields = parse_paren_list(&trimmed[l..=r]);
            return extract_header_fields(raw, &fields, false);
        }
    }
    if let Some(part) = extract_mime_part(raw, trimmed) {
        return part;
    }
    raw.to_vec()
}

fn parse_list_return_status(extra_args: &[String]) -> Option<Vec<String>> {
    let mut i = 0;
    while i + 1 < extra_args.len() {
        if extra_args[i].eq_ignore_ascii_case("RETURN") {
            let inner = extra_args[i + 1].trim();
            let stripped = inner
                .strip_prefix('(')
                .and_then(|s| s.strip_suffix(')'))
                .unwrap_or(inner);
            let upper = stripped.to_ascii_uppercase();
            if upper.starts_with("STATUS") {
                if let (Some(l), Some(r)) = (stripped.find('('), stripped.rfind(')')) {
                    return Some(parse_paren_list(&stripped[l..=r]));
                }
            }
        }
        i += 1;
    }
    None
}

fn format_status_items(st: &crate::store::MailboxStatus, items: &[String]) -> String {
    let mut parts = Vec::new();
    for item in items {
        match item.to_ascii_uppercase().as_str() {
            "MESSAGES" => parts.push(format!("MESSAGES {}", st.messages)),
            "RECENT" => parts.push(format!("RECENT {}", st.recent)),
            "UNSEEN" => parts.push(format!("UNSEEN {}", st.unseen)),
            "UIDVALIDITY" => parts.push(format!("UIDVALIDITY {}", st.uid_validity)),
            "UIDNEXT" => parts.push(format!("UIDNEXT {}", st.uid_next)),
            "HIGHESTMODSEQ" => parts.push(format!("HIGHESTMODSEQ {}", st.highest_modseq)),
            _ => {}
        }
    }
    parts.join(" ")
}

fn resolve_target_messages<'a>(
    messages: &'a [MessageMeta],
    seq_set: &str,
    is_uid: bool,
) -> Vec<(usize, &'a MessageMeta)> {
    if is_uid {
        let avail_uids: Vec<u32> = messages.iter().map(|m| m.uid).collect();
        let uids = resolve_sequence_set(seq_set, &avail_uids);
        messages
            .iter()
            .enumerate()
            .filter(|(_, m)| uids.contains(&m.uid))
            .map(|(idx, m)| (idx + 1, m))
            .collect()
    } else {
        let avail_seqs: Vec<u32> = (1..=(messages.len() as u32)).collect();
        let seqs = resolve_sequence_set(seq_set, &avail_seqs);
        seqs.into_iter()
            .filter_map(|seq| {
                let idx = seq.checked_sub(1)? as usize;
                messages.get(idx).map(|m| (seq as usize, m))
            })
            .collect()
    }
}

fn resolve_target_uids(messages: &[MessageMeta], seq_set: &str, is_uid: bool) -> Vec<u32> {
    resolve_target_messages(messages, seq_set, is_uid)
        .into_iter()
        .map(|(_, m)| m.uid)
        .collect()
}

fn format_flags(flags: &BTreeSet<Flag>) -> String {
    flags
        .iter()
        .map(Flag::as_imap_str)
        .collect::<Vec<_>>()
        .join(" ")
}
