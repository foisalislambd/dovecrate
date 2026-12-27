# dovecrate protocols & API reference

## Ports

| Port | Protocol | Exposure |
| :--- | :--- | :--- |
| `143` / `993` | IMAP4rev2 STARTTLS / IMAPS implicit TLS | Public |
| `110` / `995` | POP3 STARTTLS / POP3S implicit TLS | Public |
| `24` | LMTP local delivery | Private (MTA only) |
| `4190` | ManageSieve | Public or private |
| `8080` | HTTP JMAP, ActiveSync, Autodiscover, `GET /healthz`, `GET /metrics` | Private / behind proxy (route ActiveSync/Autodiscover publicly over TLS) |

## Mailbox protocols

- **IMAP4rev2** (143 STARTTLS / 993 implicit TLS): IDLE, CONDSTORE, QRESYNC, MOVE, SPECIAL-USE + CREATE-SPECIAL-USE, QUOTA (usage computed from stored messages). Special-use folders (INBOX, Sent, Drafts, Trash, Junk, Archive) are auto-created and backfilled for existing accounts, and cannot be deleted or renamed.
- **POP3** (110 / 995), **ManageSieve** (4190, RFC 5228 script management), **LMTP** (24, delivery from the MTA; Sieve runs here).

## JMAP / HTTP (port 8080)

- JMAP core + mail (RFC 8620/8621) for the mailox webmail and JMAP clients, plus RFC 9425 `Quota/get` with real stored usage.
- Exchange ActiveSync basic mail sync (EAS 12.1/14.0/14.1) at `/Microsoft-Server-ActiveSync`: FolderSync, Sync, Ping, Provision (no policy enforced), SendMail/SmartReply/SmartForward via the outbound relay, MoveItems, folder create/delete/update, GetItemEstimate, Search (Mailbox free-text), ItemOperations Fetch (attachment download + whole-item fetch), attachment metadata in Sync, OPTIONS. POX Autodiscover at `/autodiscover/autodiscover.xml`. No calendar/contacts/tasks sync (davbay CalDAV/CardDAV), no GAL search, no Settings; FilterType windows are ignored.
- Service auth for provisioning/webmail: `Authorization: Bearer <service-secret>` plus `X-Dovecrate-Account: user@example.com`.
- `GET /healthz` liveness, `GET /metrics` Prometheus metrics.

## CLI

```bash
dovecrate --config dovecrate.toml check-config
dovecrate check-sieve ./filters/default.sieve
dovecrate --config dovecrate.toml serve
```

See also: [configuration reference](configuration-reference.md) · [integration with mailox](integration-with-mailox.md)
