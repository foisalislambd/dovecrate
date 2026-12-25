# Operating dovecrate

- **Health:** `curl http://localhost:8080/healthz` (Docker healthcheck uses the same endpoint).
- **Metrics:** `GET /metrics` on port 8080. Keep private.
- **Logs:** stdout/stderr.
- **State to back up:** `data_dir` (mail blobs + Tantivy index) **and** the PostgreSQL database (metadata) together — one without the other is not a restore. In-memory metadata mode is development-only.
- **Config check:** `dovecrate --config dovecrate.toml check-config` before restarting with a new config.
- **Sieve:** validate scripts offline with `dovecrate check-sieve <file>`.

See also: [troubleshooting](troubleshooting.md) · [configuration reference](configuration-reference.md)
