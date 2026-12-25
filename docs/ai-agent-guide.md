# dovecrate — AI agent guide

Exact, copy-pasteable instructions for an AI agent (or a human in a hurry) deploying, configuring and verifying dovecrate v0.2.1. dovecrate is the Rust mail store and mailbox access server of the [mailox](https://github.com/foisalislambd/mailox) suite; it replaces Dovecot (IMAP/POP3/LMTP/Sieve) plus a JMAP mail store.

## Rules

- Prefer the Docker image `ghcr.io/foisalislambd/dovecrate:latest`. Do not invent config keys — the full list is in [configuration-reference.md](configuration-reference.md).
- Never commit secrets (database URLs, tokens, passwords, private keys). Pass them via environment or a `0600` config file.
- Keep private ports private (see the port table in [protocols-or-api-reference.md](protocols-or-api-reference.md)).
- If the user runs the full mailox stack, do not hand-edit dovecrate's config — mailox generates it; change settings in the mailox panel instead. See [integration-with-mailox.md](integration-with-mailox.md).

## Deploy (standalone, Docker)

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

Set `[storage] data_dir = "/var/lib/dovecrate/data"`, point `[storage] database_url` at PostgreSQL for production, and mount TLS cert/key at the `[tls]` paths. LMTP and JMAP/health are bound to localhost above on purpose.

## Configure

Configuration file: dovecrate.toml (`--config` flag or `DOVECRATE_CONFIG` env; start from `dovecrate.example.toml`). Every key, default and environment variable: [configuration-reference.md](configuration-reference.md).

## Verify

```bash
curl -fsS http://localhost:8080/healthz
dovecrate --config dovecrate.toml check-config
# IMAP greeting:
printf 'a001 CAPABILITY\r\na002 LOGOUT\r\n' | nc -w 5 localhost 143
```

A healthy deployment passes every command above with exit code 0. If one fails, match the symptom in [troubleshooting.md](troubleshooting.md) before changing config.

## Operate

Health, metrics, logs and backup: [operations.md](operations.md).
