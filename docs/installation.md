# Installing dovecrate

dovecrate replaces Dovecot (IMAP/POP3/LMTP/Sieve) plus a JMAP mail store in the [mailox](https://github.com/foisalislambd/mailox) suite, and also runs standalone. If you want the full mail server, install mailox itself — it deploys and configures dovecrate for you. This page is for running dovecrate on its own.

## Docker (recommended)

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

## Cargo

Available on [crates.io/crates/dovecrate](https://crates.io/crates/dovecrate) (Rust 1.82+):

```bash
cargo install dovecrate
dovecrate --help
```

## Build from source

```bash
git clone https://github.com/foisalislambd/dovecrate.git
cd dovecrate
cargo build --release --locked
./target/release/dovecrate --help
```

## Next steps

- Configure it: [configuration reference](configuration-reference.md)
- Check ports and contracts: [protocols & API reference](protocols-or-api-reference.md)
- Running inside mailox instead: [integration with mailox](integration-with-mailox.md)
