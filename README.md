# dovecrate

[![Crates.io](https://img.shields.io/crates/v/dovecrate.svg)](https://crates.io/crates/dovecrate)
[![Docs.rs](https://docs.rs/dovecrate/badge.svg)](https://docs.rs/dovecrate)
[![CI](https://github.com/foisalislambd/dovecrate/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/dovecrate/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Current release: **0.2.7**. Apache-2.0 only.

**dovecrate** is a modern, memory-safe Rust mail store and mailbox access server built with `#![forbid(unsafe_code)]`. It serves IMAP4rev2/IMAPS, POP3/POP3S, LMTP local delivery, ManageSieve filtering, JMAP over HTTP, Exchange ActiveSync basic mail sync with Autodiscover, and embedded Tantivy full-text search from a single binary backed by compressed filesystem blobs and PostgreSQL (or in-memory metadata for quick local setups).

**Replaces:** Dovecot (IMAP/POP3/LMTP/Sieve) plus a JMAP mail store.

## Architecture

```text
  mxwire ──LMTP :24──▶ ┌────────────────── dovecrate ──────────────────┐
  Mail clients ─IMAP/POP3─▶│ mailbox core ─▶ blob store (SHA-256, zstd)  │
  mailox webmail ─JMAP :8080─▶│ Sieve on delivery   metadata: PostgreSQL │
  Users ─ManageSieve :4190─▶│ Tantivy full-text search index              │
  mailox panel ─service auth─▶│ provisioning via JMAP service secret      │
                           └──────────────────────────────────────────────┘
```

## Role in the mailox suite

dovecrate is the mail store of [mailox](https://github.com/foisalislambd/mailox), a self-hosted mail server suite made of five focused Rust engines. mailox is the control plane (admin panel, webmail, provisioning, TLS); dovecrate stores the mail and serves it to clients. In a mailox deployment it:

- receives local deliveries from [mxwire](https://github.com/foisalislambd/mxwire) over LMTP,
- serves mailboxes to desktop/mobile clients over IMAP, POP3 and ActiveSync, and to the mailox webmail over JMAP,
- runs each user's Sieve filters on delivery and lets users manage them via ManageSieve,
- is provisioned by mailox through its JMAP service-auth endpoint (see [Integration with mailox](#integration-with-mailox)).

It also runs standalone with accounts declared in its config file.

## Features

- **Complete mailbox protocols** — IMAP4rev2/IMAPS (IDLE, CONDSTORE, QRESYNC, MOVE, SPECIAL-USE + CREATE-SPECIAL-USE, QUOTA), POP3/POP3S, LMTP, ManageSieve (RFC 5228), and JMAP (RFC 8620/8621, plus RFC 9425 `Quota/get`).
- **Special-use folders** — INBOX, Sent, Drafts, Trash, Junk and Archive are auto-created for new accounts and backfilled for existing accounts (migration, `ensure_account`, and first login); a plain folder already carrying a canonical name is tagged with the role instead of duplicated, roles are unique per account, and special-use folders cannot be deleted or renamed.
- **Real quota usage** — IMAP `GETQUOTA`/`GETQUOTAROOT` and JMAP `Quota/get` report usage computed from the messages actually stored, never a drift-prone counter.
- **Exchange ActiveSync (basic mail sync)** — EAS 12.1/14.0/14.1 `FolderSync`, `Sync` (mail Add/Change/Delete/Fetch, read-flag changes, delete-to-Trash), `Ping`, `Provision` (no device policy enforced), `SendMail`/`SmartReply`/`SmartForward` via the outbound relay, `MoveItems`, folder create/delete/update, `GetItemEstimate`, `Search` (Mailbox store free-text), `ItemOperations` Fetch (attachment download by `FileReference`, whole-item fetch), attachment metadata in Sync, `OPTIONS`, and POX Autodiscover at `/autodiscover/autodiscover.xml`. Honest limits: no calendar/contacts/tasks sync (davbay serves those over CalDAV/CardDAV; dovecrate has no davbay client), no GAL search, no Settings/ResolveRecipients, and `FilterType` date windows are ignored (whole mailbox syncs, paged by window size).
- **Embedded full-text search** — Tantivy indexing inside the daemon, no external search service.
- **Compressed mail storage** — content-addressed (SHA-256) filesystem blob store with Zstd (or gzip/none) compression; metadata in PostgreSQL with migrations run automatically on startup, or in memory for development.
- **Per-account control** — quotas, per-protocol access toggles (IMAP, POP3, Sieve, DAV, JMAP) and per-protocol app passwords (Argon2id hashes provisioned by mailox) per account.
- **Sieve filtering** — server-side filter scripts applied on LMTP delivery, manageable by users over ManageSieve. `vacation` auto-replies (once per sender per interval, auto-submitted/list mail suppressed) and `redirect` forwarding — and JMAP `EmailSubmission/set` webmail sends — are submitted to the MTA via the `[outbound]` SMTP relay (`DOVECRATE_OUTBOUND_SMTP_ADDR`, e.g. `mxwire:25` on a trusted internal network).
- **Observability** — HTTP health and Prometheus metrics endpoints alongside JMAP.

## Quick start

### Docker

```bash
docker pull ghcr.io/foisalislambd/dovecrate:latest
docker run -d --name dovecrate \
  -p 143:143 -p 993:993 -p 110:110 -p 995:995 -p 4190:4190 \
  -p 127.0.0.1:24:24 -p 127.0.0.1:8080:8080 \
  -v $(pwd)/dovecrate.toml:/etc/dovecrate/dovecrate.toml:ro \
  -v dovecrate-data:/var/lib/dovecrate \
  ghcr.io/foisalislambd/dovecrate:latest serve --config /etc/dovecrate/dovecrate.toml
curl http://localhost:8080/healthz
```

Set `[storage] data_dir = "/var/lib/dovecrate/data"` in your config so mail blobs land on the volume, point `[storage] database_url` at PostgreSQL for production, and mount your TLS certificate/key at the paths your `[tls]` section points to. LMTP (24) and the JMAP/health port (8080) are bound to localhost above on purpose — they are for your MTA and webmail, not the public internet.

### Cargo

Available on [crates.io/crates/dovecrate](https://crates.io/crates/dovecrate) (Rust 1.82+):

```bash
cargo install dovecrate
cp dovecrate.example.toml dovecrate.toml   # then edit storage, TLS, accounts
dovecrate --config dovecrate.toml check-config
dovecrate --config dovecrate.toml serve
```

## Configuration

One TOML file, passed with `--config` (or the `DOVECRATE_CONFIG` environment variable). Start from [`dovecrate.example.toml`](dovecrate.example.toml), which documents every option. The main sections:

| Section | What it controls |
| :--- | :--- |
| `[storage]` | `data_dir` for mail blobs, optional PostgreSQL `database_url` (omit for in-memory metadata), blob `compression` (`zstd` / `gzip` / `none`) |
| `[tls]` | Optional PEM `cert_path` / `key_path` for STARTTLS, IMAPS and POP3S |
| `[imap]` | `enabled`, `bind`, optional `imaps_bind`, `hostname` |
| `[pop3]` | `enabled`, `bind`, optional `pop3s_bind`, `hostname` |
| `[lmtp]` | `enabled`, `bind`, `hostname`, `max_message_size` |
| `[managesieve]` | `enabled`, `bind` |
| `[outbound]` | `smtp_addr`, `helo_domain` — relay for Sieve vacation/redirect mail and JMAP `EmailSubmission/set` (webmail send) |
| `[jmap]` | `enabled`, `bind`, `base_url`, optional `service_secret` for mailox provisioning (prefer the `DOVECRATE_JMAP_SERVICE_SECRET` env var) |
| `[activesync]` | `enabled`, optional `public_url` advertised by Autodiscover (else derived from Host/`X-Forwarded-Proto`); served on the `[jmap]` HTTP listener |
| `[[accounts]]` | Standalone accounts: `email`, `password` (plaintext is hashed before storage; an Argon2id PHC string is stored as-is), `quota_bytes`, per-protocol access toggles |

Minimal example:

```toml
[storage]
data_dir = "/var/lib/dovecrate/data"
# Omit database_url for in-memory metadata (development only);
# set a PostgreSQL URL for production:
# database_url = "postgres://dovecrate:secret@db:5432/dovecrate"
compression = "zstd"

[tls]
cert_path = "/etc/dovecrate/fullchain.pem"
key_path = "/etc/dovecrate/privkey.pem"

[imap]
enabled = true
bind = "0.0.0.0:143"
imaps_bind = "0.0.0.0:993"
hostname = "mail.example.com"

[pop3]
enabled = true
bind = "0.0.0.0:110"
pop3s_bind = "0.0.0.0:995"
hostname = "mail.example.com"

[lmtp]
enabled = true
bind = "127.0.0.1:24"
hostname = "mail.example.com"
max_message_size = 52428800

[managesieve]
enabled = true
bind = "0.0.0.0:4190"

[jmap]
enabled = true
bind = "127.0.0.1:8080"
base_url = "http://127.0.0.1:8080"

[activesync]
enabled = true
# public_url = "https://mail.example.com"
```

Keep the config file `0600` if it contains account passwords or a database URL.

## Ports & protocols

| Port | Protocol | Purpose |
| :--- | :--- | :--- |
| `143` / `993` | IMAP4rev2 (STARTTLS) / IMAPS (implicit TLS) | Mailbox access |
| `110` / `995` | POP3 (STARTTLS) / POP3S (implicit TLS) | Mailbox access |
| `24` | LMTP | Local delivery from your MTA (keep private) |
| `4190` | ManageSieve | User filter-script management |
| `8080` | HTTP | JMAP API, ActiveSync (`/Microsoft-Server-ActiveSync`), Autodiscover (`/autodiscover/autodiscover.xml`), `GET /healthz`, `GET /metrics` (keep private / behind your proxy; route the ActiveSync/Autodiscover paths publicly over TLS) |

## Integration with mailox

In the full [mailox](https://github.com/foisalislambd/mailox) stack you normally do not configure dovecrate by hand — mailox generates its config and certificates, and provisions accounts as mailboxes are created in the panel:

- **Provisioning / webmail access:** mailox talks to the JMAP endpoint with service auth — `Authorization: Bearer <secret>` plus `X-Dovecrate-Account: user@example.com` — where the secret comes from `[jmap] service_secret` or, preferably, the `DOVECRATE_JMAP_SERVICE_SECRET` environment variable (at least 16 characters). With accounts provisioned this way you can drop the `[[accounts]]` section entirely.
- **Delivery:** mxwire delivers accepted inbound mail to dovecrate's LMTP listener; Sieve filters run at delivery time.
- **Storage:** mailox points `[storage] database_url` at the shared PostgreSQL and `data_dir` at a persistent volume.
- **Health:** mailox's watchdog polls `GET /healthz`.

Standalone, declare `[[accounts]]` in the config and point any MTA's LMTP at port 24.

## CLI

```bash
# Validate your configuration file
dovecrate --config dovecrate.toml check-config

# Validate a Sieve filter script (RFC 5228)
dovecrate check-sieve ./filters/default.sieve

# Start all mailbox listeners (IMAP, POP3, LMTP, ManageSieve, JMAP, ActiveSync)
dovecrate --config dovecrate.toml serve
```

## Security

- `#![forbid(unsafe_code)]`; unprivileged user in Docker.
- TLS for IMAP/POP3 (STARTTLS + implicit); keep LMTP and JMAP/health on private networks.
- Account passwords stored hashed (Argon2id PHC accepted in config); service secret via environment, ≥ 16 chars, constant-time compared by the caller contract.
- Per-account quotas and protocol toggles limit abuse; config file `0600`.

## Documentation

Full guides live in [`docs/`](docs/README.md): [installation](docs/installation.md) · [configuration reference](docs/configuration-reference.md) · [protocols & API reference](docs/protocols-or-api-reference.md) · [integration with mailox](docs/integration-with-mailox.md) · [operations](docs/operations.md) · [troubleshooting](docs/troubleshooting.md) · [AI agent guide](docs/ai-agent-guide.md).

## Development

Requires Rust 1.82+ (see `rust-version` in `Cargo.toml`).

```bash
git clone https://github.com/foisalislambd/dovecrate.git
cd dovecrate
cargo build --release
cargo test --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

`#![forbid(unsafe_code)]` is enforced. See [CONTRIBUTING.md](CONTRIBUTING.md).

## The mailox suite

Mailox is built as five focused, standalone Rust engines that work together or independently:

| Engine | Crate | Role |
| :--- | :--- | :--- |
| **[mailox](https://github.com/foisalislambd/mailox)** | [`mailox`](https://crates.io/crates/mailox) | Control plane, Admin API & Web UI, Webmail, ACME TLS, Autodiscover, Watchdog, and Backup CLI |
| **[mxwire](https://github.com/foisalislambd/mxwire)** | [`mxwire`](https://crates.io/crates/mxwire) | Async SMTP / MTA server, submission, outbound queue, DKIM signing, and MTA-STS / DANE |
| **[mxshield](https://github.com/foisalislambd/mxshield)** | [`mxshield`](https://crates.io/crates/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC authentication, Bayes classifier, and MIME/macro security |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** | [`dovecrate`](https://crates.io/crates/dovecrate) | Mail store, IMAP4rev2/IMAPS, POP3/POP3S, LMTP, ManageSieve, JMAP, and Tantivy full-text search |
| **[davbay](https://github.com/foisalislambd/davbay)** | [`davbay`](https://crates.io/crates/davbay) | CalDAV, CardDAV, and WebDAV server for calendars, contacts, tasks, and iMIP scheduling |

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE) or
<https://www.apache.org/licenses/LICENSE-2.0>).
