# dovecrate integration with mailox

In the full [mailox](https://github.com/foisalislambd/mailox) stack, mailox generates dovecrate's config and certificates — you do not edit them by hand.

- **Provisioning:** as mailboxes are created in the panel, mailox provisions them through the JMAP service-auth endpoint (`Authorization: Bearer $DOVECRATE_JMAP_SERVICE_SECRET`, `X-Dovecrate-Account: user@example.com`); no `[[accounts]]` section is needed in that mode.
- **Delivery:** mxwire delivers accepted inbound mail to the LMTP listener; Sieve filters run at delivery.
- **Webmail:** the mailox webmail reads and sends through JMAP on port 8080 (stack-internal).
- **Storage:** mailox sets the PostgreSQL `database_url` and a persistent volume for `data_dir` (blobs + search index).
- **Health:** the mailox watchdog polls `GET /healthz`.

Standalone: declare `[[accounts]]`, point any MTA's LMTP at port 24, and serve IMAP/POP3 directly.

## The mailox suite

| Engine | Role |
| :--- | :--- |
| [mailox](https://github.com/foisalislambd/mailox) | Control plane: admin panel, webmail, provisioning, ACME TLS, watchdog, backup |
| [mxwire](https://github.com/foisalislambd/mxwire) | SMTP MTA: reception, submission, queue, DKIM signing, MTA-STS/DANE |
| [mxshield](https://github.com/foisalislambd/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, MIME/macro inspection |
| [dovecrate](https://github.com/foisalislambd/dovecrate) | Mail store: IMAP, POP3, LMTP, ManageSieve, JMAP, full-text search |
| [davbay](https://github.com/foisalislambd/davbay) | CalDAV, CardDAV, WebDAV: calendars, contacts, tasks |

See also: [protocols & API reference](protocols-or-api-reference.md) · [operations](operations.md)
