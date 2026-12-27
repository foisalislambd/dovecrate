//! Lightweight lock-free Prometheus metrics registry for dovecrate protocols and storage.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

/// Mail protocol label for session and authentication metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricProtocol {
    Imap,
    Pop3,
    Lmtp,
    ManageSieve,
    Jmap,
    ActiveSync,
}

/// Lock-free atomic metrics registry shared across IMAP, POP3, LMTP, `ManageSieve`, JMAP, and FTS.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    active_imap: AtomicI64,
    active_pop3: AtomicI64,
    active_lmtp: AtomicI64,
    active_managesieve: AtomicI64,
    active_jmap: AtomicI64,
    active_activesync: AtomicI64,

    auth_imap_ok: AtomicU64,
    auth_imap_err: AtomicU64,
    auth_pop3_ok: AtomicU64,
    auth_pop3_err: AtomicU64,
    auth_managesieve_ok: AtomicU64,
    auth_managesieve_err: AtomicU64,
    auth_jmap_ok: AtomicU64,
    auth_jmap_err: AtomicU64,
    auth_activesync_ok: AtomicU64,
    auth_activesync_err: AtomicU64,

    messages_delivered: AtomicU64,
    messages_appended: AtomicU64,
    fts_indexed_docs: AtomicU64,
    sieve_executions: AtomicU64,
}

/// RAII guard that decrements the active session gauge when dropped.
#[derive(Debug)]
pub struct SessionGuard {
    registry: Arc<MetricsRegistry>,
    protocol: MetricProtocol,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.registry.dec_active(self.protocol);
    }
}

impl MetricsRegistry {
    /// Creates a new zeroed metrics registry wrapped in an Arc.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Increments the active session gauge for protocol and returns a drop guard.
    #[must_use]
    pub fn track_session(self: &Arc<Self>, protocol: MetricProtocol) -> SessionGuard {
        self.active_counter(protocol)
            .fetch_add(1, Ordering::Relaxed);
        SessionGuard {
            registry: Arc::clone(self),
            protocol,
        }
    }

    fn dec_active(&self, protocol: MetricProtocol) {
        let counter = self.active_counter(protocol);
        let mut cur = counter.load(Ordering::Relaxed);
        while let Err(next) = counter.compare_exchange_weak(
            cur,
            cur.saturating_sub(1).max(0),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = next;
        }
    }

    fn active_counter(&self, protocol: MetricProtocol) -> &AtomicI64 {
        match protocol {
            MetricProtocol::Imap => &self.active_imap,
            MetricProtocol::Pop3 => &self.active_pop3,
            MetricProtocol::Lmtp => &self.active_lmtp,
            MetricProtocol::ManageSieve => &self.active_managesieve,
            MetricProtocol::Jmap => &self.active_jmap,
            MetricProtocol::ActiveSync => &self.active_activesync,
        }
    }

    /// Records an authentication attempt outcome for protocol.
    pub fn record_auth(&self, protocol: MetricProtocol, success: bool) {
        let counter = match (protocol, success) {
            (MetricProtocol::Imap, true) => &self.auth_imap_ok,
            (MetricProtocol::Imap, false) => &self.auth_imap_err,
            (MetricProtocol::Pop3, true) => &self.auth_pop3_ok,
            (MetricProtocol::Pop3, false) => &self.auth_pop3_err,
            (MetricProtocol::ManageSieve, true) => &self.auth_managesieve_ok,
            (MetricProtocol::ManageSieve, false) => &self.auth_managesieve_err,
            (MetricProtocol::Jmap | MetricProtocol::Lmtp, true) => &self.auth_jmap_ok,
            (MetricProtocol::Jmap | MetricProtocol::Lmtp, false) => &self.auth_jmap_err,
            (MetricProtocol::ActiveSync, true) => &self.auth_activesync_ok,
            (MetricProtocol::ActiveSync, false) => &self.auth_activesync_err,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the LMTP delivered message counter.
    pub fn record_message_delivered(&self) {
        self.messages_delivered.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the IMAP/JMAP appended message counter.
    pub fn record_message_appended(&self) {
        self.messages_appended.fetch_add(1, Ordering::Relaxed);
    }

    /// Sets the observed FTS indexed document count.
    pub fn set_fts_indexed_docs(&self, count: u64) {
        self.fts_indexed_docs.store(count, Ordering::Relaxed);
    }

    /// Increments the Sieve script execution counter (LMTP Sieve or `IMAPSieve`).
    pub fn record_sieve_execution(&self) {
        self.sieve_executions.fetch_add(1, Ordering::Relaxed);
    }

    /// Renders all metrics in Prometheus text exposition format (0.0.4).
    #[must_use]
    pub fn render_prometheus(&self, live_fts_docs: Option<u64>) -> String {
        let fts_docs =
            live_fts_docs.unwrap_or_else(|| self.fts_indexed_docs.load(Ordering::Relaxed));
        let mut out = String::with_capacity(1024);

        let _ = writeln!(
            out,
            "# HELP dovecrate_active_sessions Current number of active client sessions by protocol."
        );
        let _ = writeln!(out, "# TYPE dovecrate_active_sessions gauge");
        let _ = writeln!(
            out,
            "dovecrate_active_sessions{{protocol=\"imap\"}} {}",
            self.active_imap.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_active_sessions{{protocol=\"pop3\"}} {}",
            self.active_pop3.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_active_sessions{{protocol=\"lmtp\"}} {}",
            self.active_lmtp.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_active_sessions{{protocol=\"managesieve\"}} {}",
            self.active_managesieve.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_active_sessions{{protocol=\"jmap\"}} {}",
            self.active_jmap.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_active_sessions{{protocol=\"activesync\"}} {}",
            self.active_activesync.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP dovecrate_auth_total Total authentication attempts by protocol and result."
        );
        let _ = writeln!(out, "# TYPE dovecrate_auth_total counter");
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"imap\",result=\"success\"}} {}",
            self.auth_imap_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"imap\",result=\"failure\"}} {}",
            self.auth_imap_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"pop3\",result=\"success\"}} {}",
            self.auth_pop3_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"pop3\",result=\"failure\"}} {}",
            self.auth_pop3_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"managesieve\",result=\"success\"}} {}",
            self.auth_managesieve_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"managesieve\",result=\"failure\"}} {}",
            self.auth_managesieve_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"jmap\",result=\"success\"}} {}",
            self.auth_jmap_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"jmap\",result=\"failure\"}} {}",
            self.auth_jmap_err.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"activesync\",result=\"success\"}} {}",
            self.auth_activesync_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "dovecrate_auth_total{{protocol=\"activesync\",result=\"failure\"}} {}",
            self.auth_activesync_err.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP dovecrate_messages_delivered_total Total messages delivered via LMTP."
        );
        let _ = writeln!(out, "# TYPE dovecrate_messages_delivered_total counter");
        let _ = writeln!(
            out,
            "dovecrate_messages_delivered_total {}",
            self.messages_delivered.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP dovecrate_messages_appended_total Total messages appended via IMAP or JMAP."
        );
        let _ = writeln!(out, "# TYPE dovecrate_messages_appended_total counter");
        let _ = writeln!(
            out,
            "dovecrate_messages_appended_total {}",
            self.messages_appended.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP dovecrate_fts_indexed_docs Number of documents currently indexed in Tantivy FTS."
        );
        let _ = writeln!(out, "# TYPE dovecrate_fts_indexed_docs gauge");
        let _ = writeln!(out, "dovecrate_fts_indexed_docs {fts_docs}");

        let _ = writeln!(
            out,
            "# HELP dovecrate_sieve_executions_total Total Sieve and IMAPSieve script executions."
        );
        let _ = writeln!(out, "# TYPE dovecrate_sieve_executions_total counter");
        let _ = writeln!(
            out,
            "dovecrate_sieve_executions_total {}",
            self.sieve_executions.load(Ordering::Relaxed)
        );

        out
    }
}
