# Troubleshooting dovecrate

| Symptom | Likely cause / fix |
| :--- | :--- |
| Mail disappears after restart | `database_url` omitted → in-memory metadata. Set PostgreSQL for production |
| IMAP works locally but not from outside | Example config binds `127.0.0.1:1143`; set production binds (`0.0.0.0:143`, `imaps_bind = "0.0.0.0:993"`) and publish the ports |
| mxwire cannot deliver | LMTP bind/port mismatch (example uses `127.0.0.1:2424`, stack uses `24`) or message over `[lmtp] max_message_size` |
| Webmail/provisioning gets 401 | `DOVECRATE_JMAP_SERVICE_SECRET` mismatch between mailox and dovecrate, or shorter than 16 chars |
| Login fails for a config account | Password in `[[accounts]]` changed but metadata DB already has the old hash, or the account's protocol toggle (`imap_access` etc.) is `false` |
| Search returns nothing | Tantivy index lives under `data_dir`; if the volume was not mounted, the index (and blobs) started empty |

Still stuck? Check the logs first, then the [configuration reference](configuration-reference.md) for the exact key names — a typo'd key is the most common cause of "my setting does nothing".
