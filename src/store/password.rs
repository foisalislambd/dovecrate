//! Password hashing and verification (Argon2id PHC strings).
//!
//! `accounts.password_hash` must hold an Argon2 PHC string
//! (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`), exactly the format
//! mailox writes into its own `mailboxes.password_hash`, so a hash can be
//! copied between the two databases unchanged. Plaintext values are never
//! accepted as a stored credential: a non-PHC stored value fails
//! verification for every candidate (including itself). Legacy plaintext
//! rows are migrated by `ensure_account`, which re-hashes the bootstrap
//! config password over a non-PHC stored value; accounts provisioned only
//! in the DB need a password reset / re-provisioning with a PHC hash.

use std::sync::OnceLock;

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;

use crate::store::error::{StoreError, StoreResult};

/// Returns true if `stored` looks like an Argon2 PHC string.
pub fn is_argon2_phc(stored: &str) -> bool {
    stored.starts_with("$argon2id$")
        || stored.starts_with("$argon2i$")
        || stored.starts_with("$argon2d$")
}

/// Hashes a plaintext password into an Argon2id PHC string.
pub fn hash_password(plaintext: &str) -> StoreResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| StoreError::InvalidArgument(format!("password hashing failed: {e}")))
}

/// Normalises a credential supplied to `ensure_account`: an existing
/// Argon2 PHC string is stored as-is (provisioning copy), anything else is
/// treated as plaintext and hashed. Plaintext is never persisted.
pub fn credential_to_store(supplied: &str) -> StoreResult<String> {
    if is_argon2_phc(supplied) {
        // Validate it parses with salt, params and hash present; the PHC
        // parser alone accepts truncated strings like "$argon2id$junk".
        let parsed = PasswordHash::new(supplied)
            .map_err(|e| StoreError::InvalidArgument(format!("invalid Argon2 PHC hash: {e}")))?;
        if parsed.salt.is_none() || parsed.hash.is_none() || parsed.params.is_empty() {
            return Err(StoreError::InvalidArgument(
                "invalid Argon2 PHC hash: missing salt/params/hash".into(),
            ));
        }
        Ok(supplied.to_string())
    } else {
        hash_password(supplied)
    }
}

fn dummy_phc() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| hash_password("dovecrate-dummy-credential-for-timing").unwrap_or_default())
}

/// Verifies `candidate` against a stored Argon2 PHC string.
/// Non-PHC stored values (legacy plaintext) always fail; a dummy verify
/// still runs so timing does not reveal which case was hit.
pub fn verify_password(stored: &str, candidate: &str) -> bool {
    if is_argon2_phc(stored) {
        if let Ok(parsed) = PasswordHash::new(stored) {
            return Argon2::default()
                .verify_password(candidate.as_bytes(), &parsed)
                .is_ok();
        }
    }
    if let Ok(parsed) = PasswordHash::new(dummy_phc()) {
        let _ = Argon2::default().verify_password(candidate.as_bytes(), &parsed);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_phc_round_trip_and_plaintext_rejected() {
        let phc = hash_password("correct horse").unwrap();
        assert!(phc.starts_with("$argon2id$"), "phc={phc}");
        assert!(verify_password(&phc, "correct horse"));
        assert!(!verify_password(&phc, "wrong"));
        // Legacy plaintext stored value: never verifies, not even itself.
        assert!(!verify_password("correct horse", "correct horse"));
        assert!(!verify_password("", ""));
        // credential_to_store passes PHC through, hashes plaintext.
        assert_eq!(credential_to_store(&phc).unwrap(), phc);
        let from_plain = credential_to_store("correct horse").unwrap();
        assert!(is_argon2_phc(&from_plain));
        assert!(verify_password(&from_plain, "correct horse"));
        assert!(credential_to_store("$argon2id$not-a-real-phc").is_err());
    }
}
