//! Generate nearcore-compatible key files (node_key.json, validator_key.json).
//!
//! nearcore key files have this format:
//! {
//!   "account_id": "validator.bitinfinity",
//!   "public_key": "ed25519:BASE58_PUBKEY",
//!   "secret_key": "ed25519:BASE58_SECRET"
//! }

use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// nearcore-compatible key file format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyFile {
    pub account_id: String,
    pub public_key: String,
    pub secret_key: String,
}

fn generate_signing_key() -> SigningKey {
    let mut seed = Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *seed);
    SigningKey::from_bytes(&seed)
}

/// Generate a new ed25519 key file for the given account ID.
pub fn generate_key_file(account_id: &str) -> KeyFile {
    let signing_key = generate_signing_key();
    let verifying_key = signing_key.verifying_key();

    let public_key = format!(
        "ed25519:{}",
        bs58::encode(verifying_key.as_bytes()).into_string()
    );
    let secret_key = format!(
        "ed25519:{}",
        bs58::encode(signing_key.to_keypair_bytes()).into_string()
    );

    KeyFile {
        account_id: account_id.to_string(),
        public_key,
        secret_key,
    }
}

pub fn generate_hybrid_validator_key_file(account_id: &str) -> KeyFile {
    let ed25519 = generate_signing_key();
    let mut seed = Zeroizing::new([0; bitinfinity_pq::SEED_LEN]);
    OsRng.fill_bytes(&mut *seed);
    let ml_dsa = bitinfinity_pq::SigningKey::from_seed(&seed);
    let key_type = bitinfinity_pq::VALIDATOR_KEY_TYPE;
    let ed_secret = Zeroizing::new(hex::encode(ed25519.to_keypair_bytes()));
    let pq_secret = Zeroizing::new(hex::encode(&seed[..]));
    KeyFile {
        account_id: account_id.to_owned(),
        public_key: format!(
            "{key_type}:{}{}",
            hex::encode(ed25519.verifying_key().as_bytes()),
            hex::encode(ml_dsa.public_key())
        ),
        secret_key: format!("{key_type}:{}{}", ed_secret.as_str(), pq_secret.as_str()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_key_file() {
        let kf = generate_key_file("test.near");
        assert_eq!(kf.account_id, "test.near");
        assert!(kf.public_key.starts_with("ed25519:"));
        assert!(kf.secret_key.starts_with("ed25519:"));

        // Public key should be 32 bytes = ~44 base58 chars
        let pub_b58 = kf.public_key.strip_prefix("ed25519:").unwrap();
        let pub_bytes = bs58::decode(pub_b58).into_vec().unwrap();
        assert_eq!(pub_bytes.len(), 32);

        // Secret key should be 64 bytes (keypair) = ~88 base58 chars
        let sec_b58 = kf.secret_key.strip_prefix("ed25519:").unwrap();
        let sec_bytes = bs58::decode(sec_b58).into_vec().unwrap();
        assert_eq!(sec_bytes.len(), 64);
    }

    #[test]
    fn test_key_file_serialization() {
        let kf = generate_key_file("validator.bitinfinity");
        let json = serde_json::to_string_pretty(&kf).unwrap();
        let parsed: KeyFile = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.account_id, "validator.bitinfinity");
        assert_eq!(parsed.public_key, kf.public_key);
        assert_eq!(parsed.secret_key, kf.secret_key);
    }

    #[test]
    fn test_generate_signing_key_produces_valid_unique_key() {
        let key1 = generate_signing_key();
        let key2 = generate_signing_key();
        // Both must be 32-byte verifying keys and differ with overwhelming probability.
        assert_eq!(key1.verifying_key().as_bytes().len(), 32);
        assert_eq!(key2.verifying_key().as_bytes().len(), 32);
        assert_ne!(
            key1.verifying_key().as_bytes(),
            key2.verifying_key().as_bytes(),
            "two generated signing keys must differ"
        );
        // to_keypair_bytes must be 64 bytes and its second half must equal the verifying key.
        let pair_bytes = key1.to_keypair_bytes();
        assert_eq!(pair_bytes.len(), 64);
        assert_eq!(&pair_bytes[32..64], key1.verifying_key().as_bytes());
        // A SigningKey reconstructed from the seed half must reproduce the same verifying key.
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&pair_bytes[..32]);
        let reconstructed = SigningKey::from_bytes(&seed);
        assert_eq!(
            reconstructed.verifying_key().as_bytes(),
            key1.verifying_key().as_bytes()
        );
    }

    #[test]
    fn test_generate_key_file_secret_matches_public() {
        let kf = generate_key_file("vault.bitinfinity");
        assert_eq!(kf.account_id, "vault.bitinfinity");
        let pub_bytes = bs58::decode(kf.public_key.strip_prefix("ed25519:").unwrap())
            .into_vec()
            .unwrap();
        let sec_bytes = bs58::decode(kf.secret_key.strip_prefix("ed25519:").unwrap())
            .into_vec()
            .unwrap();
        assert_eq!(pub_bytes.len(), 32);
        assert_eq!(sec_bytes.len(), 64);
        // ed25519-dalek keypair layout: seed(32) || public_key(32)
        assert_eq!(
            &sec_bytes[32..64],
            pub_bytes.as_slice(),
            "secret keypair tail must equal public key"
        );
        // Reconstruct signing key from seed and verify it reproduces the public key.
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&sec_bytes[..32]);
        let signing = SigningKey::from_bytes(&seed);
        assert_eq!(signing.verifying_key().as_bytes(), pub_bytes.as_slice());
    }

    #[test]
    fn test_generate_key_file_unique_per_call() {
        let a = generate_key_file("same.bitinfinity");
        let b = generate_key_file("same.bitinfinity");
        assert_eq!(a.account_id, b.account_id);
        assert_ne!(a.public_key, b.public_key);
        assert_ne!(a.secret_key, b.secret_key);
    }

    #[test]
    fn test_generate_hybrid_validator_key_file_structure_and_uniqueness() {
        let account = "validator.bitinfinity";
        let kf = generate_hybrid_validator_key_file(account);
        assert_eq!(kf.account_id, account);
        let prefix = format!("{}:", bitinfinity_pq::VALIDATOR_KEY_TYPE);
        assert!(kf.public_key.starts_with(&prefix));
        assert!(kf.secret_key.starts_with(&prefix));

        let pub_hex = kf.public_key.strip_prefix(&prefix).unwrap();
        let sec_hex = kf.secret_key.strip_prefix(&prefix).unwrap();

        // Public: hex(ed25519_pubkey 32 || ml-dsa pubkey PUBLIC_KEY_LEN)
        let expected_pub_hex_len = (32 + bitinfinity_pq::PUBLIC_KEY_LEN) * 2;
        assert_eq!(pub_hex.len(), expected_pub_hex_len);
        assert!(pub_hex.chars().all(|c| c.is_ascii_hexdigit()));
        let pub_bytes = hex::decode(pub_hex).unwrap();
        assert_eq!(pub_bytes.len(), 32 + bitinfinity_pq::PUBLIC_KEY_LEN);

        // Secret: hex(ed25519_keypair 64 || ml-dsa seed 32) = 192 hex chars.
        let expected_sec_hex_len = (64 + bitinfinity_pq::SEED_LEN) * 2;
        assert_eq!(sec_hex.len(), expected_sec_hex_len);
        assert!(sec_hex.chars().all(|c| c.is_ascii_hexdigit()));
        let sec_bytes = hex::decode(sec_hex).unwrap();
        assert_eq!(sec_bytes.len(), 64 + bitinfinity_pq::SEED_LEN);

        // ed25519 half of secret must correspond to ed25519 half of public.
        let pub_ed = &pub_bytes[..32];
        let sec_ed_keypair = &sec_bytes[..64];
        assert_eq!(
            &sec_ed_keypair[32..64],
            pub_ed,
            "hybrid secret ed25519 tail must match hybrid public ed25519 half"
        );
        // Verify the seed reconstructs the same ed25519 verifying key.
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&sec_ed_keypair[..32]);
        let signing = SigningKey::from_bytes(&seed);
        assert_eq!(signing.verifying_key().as_bytes(), pub_ed);

        // Two generations must differ (fresh entropy for both components).
        let kf2 = generate_hybrid_validator_key_file(account);
        assert_ne!(kf.public_key, kf2.public_key);
        assert_ne!(kf.secret_key, kf2.secret_key);
        assert_eq!(kf2.account_id, account);

        // Different account IDs are preserved independently.
        let other = generate_hybrid_validator_key_file("other.bitinfinity");
        assert_eq!(other.account_id, "other.bitinfinity");
    }
}
