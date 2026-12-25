# dovecrate configuration reference

Configuration file: dovecrate.toml (`--config` flag or `DOVECRATE_CONFIG` env; start from `dovecrate.example.toml`).

| Key | Default (example) | Meaning |
| :--- | :--- | :--- |
| `[storage] data_dir` | `./dovecrate-data` | Mail blob directory (put on a volume) |
| `[storage] database_url` | unset | PostgreSQL metadata; omit = in-memory (development only, lost on restart). Migrations run automatically |
| `[storage] compression` | `zstd` | Blob compression: `zstd`, `gzip` or `none` |
| `[tls] cert_path` / `key_path` | unset | PEM chain + key for STARTTLS/IMAPS/POP3S |
| `[imap] enabled/bind/imaps_bind/hostname` | `true`, example binds `127.0.0.1:1143` | IMAP listener; set `bind = "0.0.0.0:143"`, `imaps_bind = "0.0.0.0:993"` for production |
| `[pop3] enabled/bind/pop3s_bind/hostname` | `true`, example `127.0.0.1:1100` | POP3 listener; production `0.0.0.0:110` / `0.0.0.0:995` |
| `[lmtp] enabled/bind/hostname/max_message_size` | `true`, example `127.0.0.1:2424`, `52428800` | LMTP delivery; production bind `127.0.0.1:24` or stack-internal |
| `[managesieve] enabled/bind` | `true`, `127.0.0.1:4190` | ManageSieve listener |
| `[jmap] enabled/bind/base_url` | `true`, `127.0.0.1:8080` | JMAP + health/metrics HTTP listener |
| `[jmap] service_secret` | unset | Service-auth secret for mailox provisioning; prefer env `DOVECRATE_JMAP_SERVICE_SECRET` (≥ 16 chars) |
| `[[accounts]] email/password/quota_bytes` | example `alice@example.com` | Standalone bootstrap accounts; password may be plaintext (hashed before storage) or an Argon2id PHC string |
| `[[accounts]] imap_access/pop3_access/sieve_access/dav_access/jmap_access` | `true` | Per-protocol access toggles |

Environment: `DOVECRATE_CONFIG` (config path), `DOVECRATE_JMAP_SERVICE_SECRET` (provisioning secret). Keep the config `0600` if it holds passwords or a database URL.

See also: [installation](installation.md) · [troubleshooting](troubleshooting.md)
