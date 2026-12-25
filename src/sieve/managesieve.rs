use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::store::{MailStore, MetricProtocol, MetricsRegistry, Protocol};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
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

use crate::sieve::parser::parse_script;

/// Configuration for the RFC 5804 `ManageSieve` server.
#[derive(Debug, Clone)]
pub struct ManageSieveConfig {
    pub bind_addr: SocketAddr,
    pub implementation: String,
    pub tls_config: Option<Arc<ServerConfig>>,
    pub io_timeout: Duration,
    pub max_script_bytes: usize,
    pub max_line_bytes: usize,
    pub metrics: Option<Arc<MetricsRegistry>>,
}

impl Default for ManageSieveConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 4190)),
            implementation: "dovecrate-sieve 0.2".into(),
            tls_config: None,
            io_timeout: Duration::from_secs(300),
            max_script_bytes: 256 * 1024,
            max_line_bytes: 16 * 1024,
            metrics: None,
        }
    }
}

/// Async RFC 5804 `ManageSieve` TCP server with STARTTLS support.
#[derive(Debug)]
pub struct ManageSieveServer<S: MailStore> {
    store: Arc<S>,
    config: ManageSieveConfig,
}

impl<S: MailStore + 'static> ManageSieveServer<S> {
    /// Creates a new `ManageSieve` server.
    pub fn new(store: Arc<S>, config: ManageSieveConfig) -> Self {
        Self { store, config }
    }

    /// Runs the `ManageSieve` accept loop indefinitely.
    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        self.serve_with_shutdown(listener, CancellationToken::new())
            .await
    }

    /// Runs the `ManageSieve` accept loop until shutdown is cancelled, draining active connections.
    pub async fn serve_with_shutdown(
        self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> std::io::Result<()> {
        info!(addr = %listener.local_addr()?, "ManageSieve server listening");
        let mut tasks = tokio::task::JoinSet::new();

        loop {
            tokio::select! {
                () = shutdown.cancelled() => {
                    info!("ManageSieve server shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    let (stream, peer) = accept_res?;
                    let store = Arc::clone(&self.store);
                    let config = self.config.clone();
                    let span = info_span!("managesieve_session", %peer);
                    tasks.spawn(async move {
                        let _session_guard = config
                            .metrics
                            .as_ref()
                            .map(|m| m.track_session(MetricProtocol::ManageSieve));
                        if let Err(err) = handle_session(stream, store, config).await {
                            warn!(error = %err, "ManageSieve session ended with error");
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

enum SieveStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for SieveStream {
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

impl AsyncWrite for SieveStream {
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

async fn write_line<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    io_timeout: Duration,
) -> std::io::Result<()> {
    timeout(io_timeout, async {
        w.write_all(data).await?;
        w.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timeout"))?
}

async fn send_capabilities<W: AsyncWrite + Unpin>(
    w: &mut W,
    config: &ManageSieveConfig,
    is_tls: bool,
) -> std::io::Result<()> {
    let mut caps = format!(
        "\"IMPLEMENTATION\" \"{}\"\r\n\"SIEVE\" \"fileinto reject vacation imap4flags\"\r\n\"SASL\" \"PLAIN\"\r\n\"VERSION\" \"1.0\"\r\n",
        config.implementation
    );
    if !is_tls && config.tls_config.is_some() {
        caps.push_str("\"STARTTLS\"\r\n");
    }
    caps.push_str("OK \"dovecrate ManageSieve ready\"\r\n");
    write_line(w, caps.as_bytes(), config.io_timeout).await
}

async fn handle_session<S: MailStore>(
    stream: TcpStream,
    store: Arc<S>,
    config: ManageSieveConfig,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(SieveStream::Plain(stream));
    let mut is_tls = false;
    send_capabilities(reader.get_mut(), &config, is_tls).await?;

    let mut authed_account: Option<String> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let read_res = timeout(config.io_timeout, reader.read_line(&mut line)).await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = write_line(
                    reader.get_mut(),
                    b"BYE \"Session timed out\"\r\n",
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
            write_line(
                reader.get_mut(),
                b"NO \"Command line too long\"\r\n",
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
        debug!(%cmd, "ManageSieve command");

        match cmd.as_str() {
            "CAPABILITY" => {
                send_capabilities(reader.get_mut(), &config, is_tls).await?;
            }
            "STARTTLS" => {
                if is_tls {
                    write_line(
                        reader.get_mut(),
                        b"NO \"TLS already active\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                }
                let Some(tls_cfg) = config.tls_config.clone() else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"STARTTLS not configured\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                write_line(
                    reader.get_mut(),
                    b"OK \"Begin TLS negotiation\"\r\n",
                    config.io_timeout,
                )
                .await?;
                let inner = reader.into_inner();
                let SieveStream::Plain(tcp) = inner else {
                    return Ok(());
                };
                let acceptor = TlsAcceptor::from(tls_cfg);
                let tls_stream = timeout(config.io_timeout, acceptor.accept(tcp))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timeout")
                    })??;
                reader = BufReader::new(SieveStream::Tls(Box::new(tls_stream)));
                is_tls = true;
                authed_account = None;
                send_capabilities(reader.get_mut(), &config, is_tls).await?;
            }
            "NOOP" => {
                write_line(
                    reader.get_mut(),
                    b"OK \"NOOP completed\"\r\n",
                    config.io_timeout,
                )
                .await?;
            }
            "LOGOUT" => {
                write_line(reader.get_mut(), b"OK \"Goodbye\"\r\n", config.io_timeout).await?;
                return Ok(());
            }
            "AUTHENTICATE" => {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() >= 2 && unquote(parts[0]).eq_ignore_ascii_case("PLAIN") {
                    let b64 = unquote(parts[1]);
                    if let Ok(decoded) = BASE64.decode(b64) {
                        let fields: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
                        if fields.len() == 3 {
                            let user = String::from_utf8_lossy(fields[1]).into_owned();
                            let pass = String::from_utf8_lossy(fields[2]).into_owned();
                            let auth_ok = store
                                .authenticate_for(&user, &pass, Protocol::Sieve)
                                .await
                                .unwrap_or(false);
                            if let Some(m) = &config.metrics {
                                m.record_auth(MetricProtocol::ManageSieve, auth_ok);
                            }
                            if auth_ok {
                                authed_account = Some(user);
                                write_line(
                                    reader.get_mut(),
                                    b"OK \"Authenticated\"\r\n",
                                    config.io_timeout,
                                )
                                .await?;
                                continue;
                            }
                        }
                    }
                }
                write_line(
                    reader.get_mut(),
                    b"NO \"Authentication failed\"\r\n",
                    config.io_timeout,
                )
                .await?;
            }
            "HAVESPACE" => {
                let Some(_) = &authed_account else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Not authenticated\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let parts: Vec<&str> = rest.split_whitespace().collect();
                let size = parts
                    .get(1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                if size <= config.max_script_bytes {
                    write_line(reader.get_mut(), b"OK\r\n", config.io_timeout).await?;
                } else {
                    write_line(
                        reader.get_mut(),
                        b"NO (QUOTA/MAXSIZE) \"Script exceeds max size\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                }
            }
            "LISTSCRIPTS" => {
                let Some(account) = &authed_account else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Not authenticated\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                match store.list_sieve_scripts(account).await {
                    Ok(scripts) => {
                        let mut out = String::new();
                        for s in scripts {
                            if s.active {
                                out.push_str(&format!("\"{}\" ACTIVE\r\n", s.name));
                            } else {
                                out.push_str(&format!("\"{}\"\r\n", s.name));
                            }
                        }
                        out.push_str("OK\r\n");
                        write_line(reader.get_mut(), out.as_bytes(), config.io_timeout).await?;
                    }
                    Err(e) => {
                        let msg = format!("NO \"{e}\"\r\n");
                        write_line(reader.get_mut(), msg.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "GETSCRIPT" => {
                let Some(account) = &authed_account else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Not authenticated\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let name = unquote(rest);
                match store.list_sieve_scripts(account).await {
                    Ok(scripts) => {
                        if let Some(script) = scripts.into_iter().find(|s| s.name == name) {
                            let resp = format!(
                                "{{{}}}\r\n{}\r\nOK\r\n",
                                script.source.len(),
                                script.source
                            );
                            write_line(reader.get_mut(), resp.as_bytes(), config.io_timeout)
                                .await?;
                        } else {
                            write_line(
                                reader.get_mut(),
                                b"NO (NONEXISTENT) \"Script not found\"\r\n",
                                config.io_timeout,
                            )
                            .await?;
                        }
                    }
                    Err(e) => {
                        let msg = format!("NO \"{e}\"\r\n");
                        write_line(reader.get_mut(), msg.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "CHECKSCRIPT" => {
                let Some(_) = &authed_account else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Not authenticated\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let Some(script_src) = read_sieve_literal(
                    &mut reader,
                    rest,
                    config.max_script_bytes,
                    config.io_timeout,
                )
                .await?
                else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Invalid CHECKSCRIPT literal\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                match parse_script(&script_src) {
                    Ok(_) => {
                        write_line(
                            reader.get_mut(),
                            b"OK \"Script valid\"\r\n",
                            config.io_timeout,
                        )
                        .await?;
                    }
                    Err(err) => {
                        let msg = format!("NO \"Sieve syntax error: {err}\"\r\n");
                        write_line(reader.get_mut(), msg.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "PUTSCRIPT" => {
                let Some(account) = &authed_account else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Not authenticated\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let Some((raw_name, raw_lit)) = rest.split_once(' ') else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Invalid PUTSCRIPT syntax\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let name = unquote(raw_name.trim());
                let Some(script_src) = read_sieve_literal(
                    &mut reader,
                    raw_lit.trim(),
                    config.max_script_bytes,
                    config.io_timeout,
                )
                .await?
                else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Invalid or oversized PUTSCRIPT literal\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };

                if let Err(err) = parse_script(&script_src) {
                    let msg = format!("NO \"Sieve syntax error: {err}\"\r\n");
                    write_line(reader.get_mut(), msg.as_bytes(), config.io_timeout).await?;
                    continue;
                }

                match store.put_sieve_script(account, &name, &script_src).await {
                    Ok(()) => {
                        write_line(
                            reader.get_mut(),
                            b"OK \"PUTSCRIPT completed\"\r\n",
                            config.io_timeout,
                        )
                        .await?;
                    }
                    Err(e) => {
                        let msg = format!("NO \"{e}\"\r\n");
                        write_line(reader.get_mut(), msg.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "SETACTIVE" => {
                let Some(account) = &authed_account else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Not authenticated\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let name = unquote(rest);
                let target = if name.is_empty() {
                    None
                } else {
                    Some(name.as_str())
                };
                match store.set_active_sieve_script(account, target).await {
                    Ok(()) => {
                        write_line(
                            reader.get_mut(),
                            b"OK \"SETACTIVE completed\"\r\n",
                            config.io_timeout,
                        )
                        .await?;
                    }
                    Err(e) => {
                        let msg = format!("NO \"{e}\"\r\n");
                        write_line(reader.get_mut(), msg.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "RENAMESCRIPT" => {
                let Some(account) = &authed_account else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Not authenticated\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let args = split_two_quoted_args(rest);
                let Some((old_name, new_name)) = args else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Invalid RENAMESCRIPT syntax\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                match store
                    .rename_sieve_script(account, &old_name, &new_name)
                    .await
                {
                    Ok(()) => {
                        write_line(
                            reader.get_mut(),
                            b"OK \"RENAMESCRIPT completed\"\r\n",
                            config.io_timeout,
                        )
                        .await?;
                    }
                    Err(e) => {
                        let msg = format!("NO \"{e}\"\r\n");
                        write_line(reader.get_mut(), msg.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            "DELETESCRIPT" => {
                let Some(account) = &authed_account else {
                    write_line(
                        reader.get_mut(),
                        b"NO \"Not authenticated\"\r\n",
                        config.io_timeout,
                    )
                    .await?;
                    continue;
                };
                let name = unquote(rest);
                match store.delete_sieve_script(account, &name).await {
                    Ok(()) => {
                        write_line(
                            reader.get_mut(),
                            b"OK \"DELETESCRIPT completed\"\r\n",
                            config.io_timeout,
                        )
                        .await?;
                    }
                    Err(e) => {
                        let msg = format!("NO \"{e}\"\r\n");
                        write_line(reader.get_mut(), msg.as_bytes(), config.io_timeout).await?;
                    }
                }
            }
            _ => {
                write_line(
                    reader.get_mut(),
                    b"NO \"Unknown command\"\r\n",
                    config.io_timeout,
                )
                .await?;
            }
        }
    }
}

async fn read_sieve_literal<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    token: &str,
    max_bytes: usize,
    io_timeout: Duration,
) -> std::io::Result<Option<String>> {
    if let Some(len) = parse_literal_len(token) {
        if len > max_bytes {
            return Ok(None);
        }
        let mut buf = vec![0u8; len];
        timeout(io_timeout, reader.read_exact(&mut buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "literal timeout"))??;
        let mut crlf = String::new();
        let _ = timeout(io_timeout, reader.read_line(&mut crlf)).await;
        Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
    } else if token.starts_with('"') && token.ends_with('"') && token.len() >= 2 {
        Ok(Some(unquote(token)))
    } else {
        Ok(None)
    }
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

fn parse_literal_len(s: &str) -> Option<usize> {
    let s = s.trim();
    if s.starts_with('{') && s.ends_with('}') {
        let inner = &s[1..s.len() - 1];
        let digits = inner.trim_end_matches('+');
        digits.parse::<usize>().ok()
    } else {
        None
    }
}

fn split_two_quoted_args(input: &str) -> Option<(String, String)> {
    let mut parts = Vec::new();
    let mut chars = input.trim().chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        if ch == '"' {
            chars.next();
            let mut val = String::new();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        val.push(esc);
                    }
                } else if c == '"' {
                    break;
                } else {
                    val.push(c);
                }
            }
            parts.push(val);
        } else {
            let mut val = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                val.push(c);
                chars.next();
            }
            parts.push(val);
        }
    }
    if parts.len() == 2 {
        Some((parts[0].clone(), parts[1].clone()))
    } else {
        None
    }
}
