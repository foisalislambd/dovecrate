#![forbid(unsafe_code)]
//! Standalone daemon and administration CLI for dovecrate.

mod config;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use dovecrate::fts::FtsIndex;
use dovecrate::imap::{ImapConfig, ImapServer};
use dovecrate::lmtp::{LmtpConfig, LmtpServer};
use dovecrate::outbound::SmtpRelayTransport;
use dovecrate::pop3::{Pop3Config, Pop3Server};
use dovecrate::sieve::{parse_script, ManageSieveConfig, ManageSieveServer};
use dovecrate::store::{
    load_tls_server_config, AccountAccess, FsBlobStore, InMemoryMailStore, MailStore,
    MetricsRegistry, PgMailStore,
};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::Config;

#[derive(Debug, Parser)]
#[command(
    name = "dovecrate",
    version,
    about = "Modern Rust mail store, IMAP4rev2/IMAPS, POP3/POP3S, LMTP, Sieve, JMAP, and Tantivy FTS daemon"
)]
struct Cli {
    /// Path to dovecrate.toml configuration file.
    #[arg(short, long, env = "DOVECRATE_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Runs IMAP/IMAPS, POP3/POP3S, LMTP, `ManageSieve`, and JMAP servers with graceful shutdown.
    Serve,
    /// Validates a Sieve script file against the RFC 5228 parser.
    CheckSieve {
        /// Path to the .sieve script file.
        script: PathBuf,
    },
    /// Validates the dovecrate.toml configuration file and exits.
    CheckConfig,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cfg = Config::load(cli.config.as_deref())?;

    match cli.command {
        Commands::CheckConfig => {
            println!("Configuration is valid.");
            Ok(())
        }
        Commands::CheckSieve { script } => {
            let source = std::fs::read_to_string(&script)
                .with_context(|| format!("failed to read {}", script.display()))?;
            let parsed =
                parse_script(&source).map_err(|e| anyhow::anyhow!("sieve syntax error: {e}"))?;
            println!(
                "Sieve script {} is valid ({} top-level commands).",
                script.display(),
                parsed.commands.len()
            );
            Ok(())
        }
        Commands::Serve => run_daemon(cfg).await,
    }
}

async fn run_daemon(cfg: Config) -> Result<()> {
    let tls_config: Option<Arc<ServerConfig>> = match (&cfg.tls.cert_path, &cfg.tls.key_path) {
        (Some(cert), Some(key)) => {
            Some(load_tls_server_config(cert, key).context("failed to load TLS certificate/key")?)
        }
        _ => None,
    };

    let blob_store = FsBlobStore::with_compression(&cfg.storage.data_dir, cfg.storage.compression)
        .await
        .context("failed to initialize filesystem blob store")?;

    let fts_dir = cfg
        .storage
        .fts_dir
        .clone()
        .unwrap_or_else(|| cfg.storage.data_dir.join("fts"));
    let fts =
        Arc::new(FtsIndex::open_in_dir(&fts_dir).context("failed to open Tantivy FTS index")?);

    if let Some(ref db_url) = cfg.storage.database_url {
        info!("Connecting to PostgreSQL mail store");
        let pg_store = PgMailStore::connect(db_url, blob_store)
            .await
            .context("failed to connect to PostgreSQL")?;
        pg_store
            .migrate()
            .await
            .context("failed to run PostgreSQL migrations")?;
        serve_with_store(Arc::new(pg_store), fts, tls_config, cfg).await
    } else {
        info!(data_dir = %cfg.storage.data_dir.display(), "Starting with InMemoryMailStore + FsBlobStore");
        let mem_store = Arc::new(InMemoryMailStore::with_blob_store(blob_store));
        serve_with_store(mem_store, fts, tls_config, cfg).await
    }
}

async fn serve_with_store<S: MailStore + 'static>(
    store: Arc<S>,
    fts: Arc<FtsIndex>,
    tls_config: Option<Arc<ServerConfig>>,
    cfg: Config,
) -> Result<()> {
    for acc in &cfg.accounts {
        store
            .ensure_account(&acc.email, &acc.password, acc.quota_bytes)
            .await
            .with_context(|| format!("failed to ensure bootstrap account {}", acc.email))?;
        store
            .set_account_access(
                &acc.email,
                AccountAccess {
                    imap: acc.imap_access,
                    pop3: acc.pop3_access,
                    sieve: acc.sieve_access,
                    dav: acc.dav_access,
                    jmap: acc.jmap_access,
                    eas: acc.imap_access,
                },
            )
            .await
            .with_context(|| format!("failed to set access toggles for {}", acc.email))?;
        info!(email = %acc.email, "Ensured bootstrap account");
    }

    let shutdown = CancellationToken::new();
    let metrics = MetricsRegistry::new();
    let mut handles = Vec::new();

    if cfg.imap.enabled {
        let listener = TcpListener::bind(cfg.imap.bind).await?;
        let server = ImapServer::new(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            ImapConfig {
                bind_addr: cfg.imap.bind,
                hostname: cfg.imap.hostname.clone(),
                tls_config: tls_config.clone(),
                implicit_tls: false,
                metrics: Some(Arc::clone(&metrics)),
                ..ImapConfig::default()
            },
        );
        let token = shutdown.clone();
        handles.push(tokio::spawn(async move {
            if let Err(err) = server.serve_with_shutdown(listener, token).await {
                warn!(error = %err, "IMAP server exited with error");
            }
        }));

        if let Some(imaps_addr) = cfg.imap.imaps_bind {
            let imaps_listener = TcpListener::bind(imaps_addr).await?;
            let imaps_server = ImapServer::new(
                Arc::clone(&store),
                Some(Arc::clone(&fts)),
                ImapConfig {
                    bind_addr: imaps_addr,
                    hostname: cfg.imap.hostname.clone(),
                    tls_config: tls_config.clone(),
                    implicit_tls: true,
                    ..ImapConfig::default()
                },
            );
            let token = shutdown.clone();
            handles.push(tokio::spawn(async move {
                if let Err(err) = imaps_server
                    .serve_with_shutdown(imaps_listener, token)
                    .await
                {
                    warn!(error = %err, "IMAPS server exited with error");
                }
            }));
        }
    }

    if cfg.pop3.enabled {
        let listener = TcpListener::bind(cfg.pop3.bind).await?;
        let server = Pop3Server::new(
            Arc::clone(&store),
            Pop3Config {
                bind_addr: cfg.pop3.bind,
                hostname: cfg.pop3.hostname.clone(),
                tls_config: tls_config.clone(),
                implicit_tls: false,
                metrics: Some(Arc::clone(&metrics)),
                ..Pop3Config::default()
            },
        );
        let token = shutdown.clone();
        handles.push(tokio::spawn(async move {
            if let Err(err) = server.serve_with_shutdown(listener, token).await {
                warn!(error = %err, "POP3 server exited with error");
            }
        }));

        if let Some(pop3s_addr) = cfg.pop3.pop3s_bind {
            let pop3s_listener = TcpListener::bind(pop3s_addr).await?;
            let pop3s_server = Pop3Server::new(
                Arc::clone(&store),
                Pop3Config {
                    bind_addr: pop3s_addr,
                    hostname: cfg.pop3.hostname.clone(),
                    tls_config: tls_config.clone(),
                    implicit_tls: true,
                    ..Pop3Config::default()
                },
            );
            let token = shutdown.clone();
            handles.push(tokio::spawn(async move {
                if let Err(err) = pop3s_server
                    .serve_with_shutdown(pop3s_listener, token)
                    .await
                {
                    warn!(error = %err, "POP3S server exited with error");
                }
            }));
        }
    }

    // One outbound SMTP relay, shared by LMTP Sieve actions
    // (vacation/redirect) and JMAP EmailSubmission/set (webmail
    // send). Built regardless of which of those servers is enabled.
    let outbound_relay: Option<Arc<SmtpRelayTransport>> =
        std::env::var("DOVECRATE_OUTBOUND_SMTP_ADDR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| cfg.outbound.smtp_addr.clone())
            .map(|addr| {
                info!(
                    relay = %addr,
                    "Outbound mail (Sieve vacation/redirect, JMAP submission) will relay via SMTP"
                );
                Arc::new(SmtpRelayTransport::new(
                    addr,
                    cfg.outbound
                        .helo_domain
                        .clone()
                        .unwrap_or_else(|| cfg.lmtp.hostname.clone()),
                ))
            });
    if outbound_relay.is_none() {
        warn!("no outbound SMTP relay configured: Sieve vacation replies/redirects and JMAP EmailSubmission/set cannot send (set DOVECRATE_OUTBOUND_SMTP_ADDR or [outbound] smtp_addr)");
    }

    if cfg.lmtp.enabled {
        let listener = TcpListener::bind(cfg.lmtp.bind).await?;
        let outbound = outbound_relay
            .clone()
            .map(|relay| relay as Arc<dyn dovecrate::outbound::OutboundTransport>);
        let server = LmtpServer::new(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            LmtpConfig {
                bind_addr: cfg.lmtp.bind,
                hostname: cfg.lmtp.hostname.clone(),
                max_message_size: cfg.lmtp.max_message_size,
                metrics: Some(Arc::clone(&metrics)),
                outbound,
                ..LmtpConfig::default()
            },
        );
        let token = shutdown.clone();
        handles.push(tokio::spawn(async move {
            if let Err(err) = server.serve_with_shutdown(listener, token).await {
                warn!(error = %err, "LMTP server exited with error");
            }
        }));
    }

    if cfg.managesieve.enabled {
        let listener = TcpListener::bind(cfg.managesieve.bind).await?;
        let server = ManageSieveServer::new(
            Arc::clone(&store),
            ManageSieveConfig {
                bind_addr: cfg.managesieve.bind,
                tls_config: tls_config.clone(),
                metrics: Some(Arc::clone(&metrics)),
                ..ManageSieveConfig::default()
            },
        );
        let token = shutdown.clone();
        handles.push(tokio::spawn(async move {
            if let Err(err) = server.serve_with_shutdown(listener, token).await {
                warn!(error = %err, "ManageSieve server exited with error");
            }
        }));
    }

    if cfg.jmap.enabled || cfg.activesync.enabled {
        let listener = TcpListener::bind(cfg.jmap.bind).await?;
        let mut jmap_state = dovecrate::jmap::JmapState::new(
            Arc::clone(&store),
            Some(Arc::clone(&fts)),
            cfg.jmap.base_url.clone(),
        )
        .with_metrics(Arc::clone(&metrics))
        .with_service_secret(
            std::env::var("DOVECRATE_JMAP_SERVICE_SECRET")
                .ok()
                .filter(|v| !v.is_empty())
                .or_else(|| cfg.jmap.service_secret.clone()),
        );
        if let Some(relay) = &outbound_relay {
            info!(
                relay = %relay.addr,
                "JMAP EmailSubmission/set will relay via SMTP"
            );
            jmap_state = jmap_state.with_submission_transport(
                Arc::clone(relay) as Arc<dyn dovecrate::jmap::SubmissionTransport>
            );
        } else {
            warn!("JMAP is enabled but no outbound SMTP relay is configured: EmailSubmission/set will fail with cannotSend and webmail-sent mail will NOT be delivered (set DOVECRATE_OUTBOUND_SMTP_ADDR or [outbound] smtp_addr)");
        }
        let mut app = if cfg.jmap.enabled {
            dovecrate::jmap::router(jmap_state)
        } else {
            axum::Router::new()
        };
        if cfg.activesync.enabled {
            let eas_state = dovecrate::activesync::ActiveSyncState::new(Arc::clone(&store))
                .with_metrics(Arc::clone(&metrics))
                .with_public_url(
                    std::env::var("DOVECRATE_ACTIVESYNC_PUBLIC_URL")
                        .ok()
                        .filter(|v| !v.is_empty())
                        .or_else(|| cfg.activesync.public_url.clone()),
                )
                .with_submission_transport(outbound_relay.as_ref().map(|relay| {
                    Arc::clone(relay) as Arc<dyn dovecrate::jmap::SubmissionTransport>
                }));
            app = app.merge(dovecrate::activesync::router(eas_state));
            info!("ActiveSync + Autodiscover enabled on the HTTP listener");
        }
        let token = shutdown.clone();
        info!(addr = %cfg.jmap.bind, "JMAP/ActiveSync HTTP server listening");
        handles.push(tokio::spawn(async move {
            let res = axum::serve(listener, app)
                .with_graceful_shutdown(async move { token.cancelled().await })
                .await;
            if let Err(err) = res {
                warn!(error = %err, "JMAP server exited with error");
            }
        }));
    }

    wait_for_shutdown_signal().await;
    info!("Shutdown signal received; draining active connections...");
    shutdown.cancel();

    for h in handles {
        let _ = h.await;
    }
    info!("dovecrate shut down cleanly");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
