//! dovecrate — Memory-safe Rust `IMAP4rev2`, POP3, LMTP, JMAP, Sieve, and Tantivy FTS mail store server.

#![forbid(unsafe_code)]

pub mod fts;
pub mod imap;
pub mod jmap;
pub mod lmtp;
pub mod outbound;
pub mod pop3;
pub mod sieve;
pub mod store;
