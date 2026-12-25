# dovecrate protocols & API reference

## Ports

| Port | Protocol | Exposure |
| :--- | :--- | :--- |
| `143` / `993` | IMAP4rev2 STARTTLS / IMAPS implicit TLS | Public |
| `110` / `995` | POP3 STARTTLS / POP3S implicit TLS | Public |
| `24` | LMTP local delivery | Private (MTA only) |
| `4190` | ManageSieve | Public or private |
| `8080` | HTTP JMAP, `GET /healthz`, `GET /metrics` | Private / behind proxy |

## Mailbox protocols

- **IMAP4rev2** (143 STARTTLS / 993 implicit TLS): IDLE, CONDSTORE, QRESYNC, MOVE, SPECIAL-USE, QUOTA.
- **POP3** (110 / 995), **ManageSieve** (4190, RFC 5228 script management), **LMTP** (24, delivery from the MTA; Sieve runs here).

## JMAP / HTTP (port 8080)

- JMAP core + mail (RFC 8620/8621) for the mailox webmail and JMAP clients.
- Service auth for provisioning/webmail: `Authorization: Bearer <service-secret>` plus `X-Dovecrate-Account: user@example.com`.
- `GET /healthz` liveness, `GET /metrics` Prometheus metrics.

## CLI

```bash
dovecrate --config dovecrate.toml check-config
dovecrate check-sieve ./filters/default.sieve
dovecrate --config dovecrate.toml serve
```

See also: [configuration reference](configuration-reference.md) · [integration with mailox](integration-with-mailox.md)
