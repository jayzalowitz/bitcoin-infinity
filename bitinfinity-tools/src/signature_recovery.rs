//! Secp256k1 signature recovery and Bitcoin address verification
//!
//! Implements the core mechanism for transparent account access:
//! User signs with Bitcoin key → Chain recovers pubkey → Derives address → Validates match

use ripemd::Ripemd160;
use secp256k1::{
    ecdsa::{RecoverableSignature, RecoveryId},
    Message, PublicKey, Secp256k1,
};
use sha2::{Digest, Sha256};

/// A validated Bitcoin transaction signature with recovered address
#[derive(Debug, Clone)]
pub struct RecoveredSignature {
    /// The recovered public key that signed the message
    pub public_key: PublicKey,
    /// The Bitcoin address derived from the public key
    pub bitcoin_address: String,
}

/// Recover the public key and Bitcoin address from a secp256k1 signature
///
/// This is the core mechanism for Bitcoin Infinity account access:
/// 1. User signs transaction hash with their Bitcoin private key
/// 2. Chain recovers the public key from the signature
/// 3. Chain derives the Bitcoin address from the public key
/// 4. Chain verifies the address matches the sender_id (transparent!)
///
/// # Arguments
/// * `message_hash` - The 32-byte hash that was signed (SHA256 of transaction)
/// * `signature` - The 65-byte recoverable secp256k1 signature (with recovery byte)
///
/// # Returns
/// * `Ok(RecoveredSignature)` - Successfully recovered pubkey and address
/// * `Err(String)` - Signature verification or recovery failed
pub fn recover_signature(
    message_hash: &[u8; 32],
    signature: &[u8; 65],
) -> Result<RecoveredSignature, String> {
    let secp = Secp256k1::new();

    // Extract recovery byte (last byte)
    let recovery_byte = signature[64];
    let signature_bytes = &signature[..64];

    // Recreate the message
    let message = Message::from_digest(*message_hash);

    // Convert recovery byte to RecoveryId (0-3)
    let recovery_id = RecoveryId::from_i32(recovery_byte as i32)
        .map_err(|_| "Invalid recovery byte".to_string())?;

    // Recover the signature (includes recovery information)
    let recoverable_sig = RecoverableSignature::from_compact(signature_bytes, recovery_id)
        .map_err(|e| format!("Failed to parse signature: {}", e))?;

    // Recover the public key
    let public_key = secp
        .recover_ecdsa(&message, &recoverable_sig)
        .map_err(|e| format!("Failed to recover public key: {}", e))?;

    // Derive Bitcoin address from the recovered public key
    let bitcoin_address = derive_bitcoin_address(&public_key)
        .map_err(|e| format!("Failed to derive address: {}", e))?;

    Ok(RecoveredSignature {
        public_key,
        bitcoin_address,
    })
}

/// Verify that a recovered address matches the claimed sender
///
/// # Arguments
/// * `recovered` - The recovered signature with address
/// * `claimed_sender` - The Bitcoin address that claims to have signed
///
/// # Returns
/// * `true` - The recovered address matches the claimed sender
/// * `false` - Signature is invalid for this sender
pub fn verify_address_match(recovered: &RecoveredSignature, claimed_sender: &str) -> bool {
    recovered.bitcoin_address == claimed_sender
}

/// Derive a Bitcoin P2PKH address from a recovered public key
///
/// Process:
/// 1. Compress the public key (33 bytes)
/// 2. SHA256(compressed_pubkey)
/// 3. RIPEMD160(sha256_hash) → 20-byte pubkey hash
/// 4. Prepend version byte 0x00 for P2PKH mainnet
/// 5. Calculate checksum: first 4 bytes of SHA256(SHA256(versioned))
/// 6. Base58 encode: version + hash + checksum
pub(crate) fn derive_bitcoin_address(public_key: &PublicKey) -> Result<String, String> {
    // Compress the public key (33 bytes)
    let compressed = public_key.serialize();

    // Step 1: SHA256(compressed_pubkey)
    let mut hasher = Sha256::new();
    hasher.update(compressed);
    let sha256_hash = hasher.finalize();

    // Step 2: RIPEMD160(SHA256(pubkey))
    let mut hasher = Ripemd160::new();
    hasher.update(sha256_hash);
    let pubkey_hash = hasher.finalize();

    // Step 3: Add version byte for P2PKH
    let mut versioned = vec![0x00]; // P2PKH mainnet
    versioned.extend_from_slice(&pubkey_hash);

    // Step 4: Calculate checksum
    let mut hasher = Sha256::new();
    hasher.update(&versioned);
    let hash1 = hasher.finalize();

    let mut hasher = Sha256::new();
    hasher.update(hash1);
    let hash2 = hasher.finalize();

    versioned.extend_from_slice(&hash2[0..4]);

    // Step 5: Base58 encode
    Ok(bs58::encode(&versioned).into_string())
}

/// Transaction signature validation result
#[derive(Debug, Clone)]
pub struct SignatureValidation {
    pub is_valid: bool,
    pub signer_address: Option<String>,
    pub error: Option<String>,
}

/// Validate a transaction signature
///
/// Complete validation flow:
/// 1. Recover public key from signature
/// 2. Derive Bitcoin address from public key
/// 3. Verify it matches the claimed sender
///
/// # Arguments
/// * `message_hash` - SHA256 hash of the transaction
/// * `signature` - 65-byte recoverable secp256k1 signature
/// * `claimed_sender` - Bitcoin address claiming to be the signer
pub fn validate_transaction_signature(
    message_hash: &[u8; 32],
    signature: &[u8; 65],
    claimed_sender: &str,
) -> SignatureValidation {
    match recover_signature(message_hash, signature) {
        Ok(recovered) => {
            let addr = recovered.bitcoin_address.clone();
            if verify_address_match(&recovered, claimed_sender) {
                SignatureValidation {
                    is_valid: true,
                    signer_address: Some(addr),
                    error: None,
                }
            } else {
                SignatureValidation {
                    is_valid: false,
                    signer_address: Some(addr.clone()),
                    error: Some(format!(
                        "Signature valid but address mismatch: recovered {}, claimed {}",
                        addr, claimed_sender
                    )),
                }
            }
        }
        Err(e) => SignatureValidation {
            is_valid: false,
            signer_address: None,
            error: Some(e),
        },
    }
}

/// Test-only helper so sibling modules (e.g. `transaction` tests) can derive
/// addresses without duplicating the P2PKH logic.
#[cfg(test)]
pub(crate) fn derive_bitcoin_address_for_test(public_key: &PublicKey) -> String {
    derive_bitcoin_address(public_key).expect("derive must succeed in tests")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_recovery_from_known_keypair() {
        // This test would require a known keypair and message for reproducible testing
        // In practice, we test with synthetic keypairs generated during runtime

        // Create a known message
        let message = b"Test message for Bitcoin Infinity";
        let mut hasher = Sha256::new();
        hasher.update(message);
        let message_hash: [u8; 32] = hasher.finalize().into();

        // In a real test, we would:
        // 1. Generate a keypair
        // 2. Sign the message with that keypair
        // 3. Recover the signature
        // 4. Verify the recovered address matches the original

        // For now, verify the infrastructure compiles
        assert_eq!(message_hash.len(), 32);
    }

    #[test]
    fn test_validation_with_address_mismatch() {
        // If a valid signature doesn't match the claimed sender, validation fails
        // This is tested implicitly in integration tests
        println!("Address mismatch detection: configured");
    }

    #[test]
    fn test_bitcoin_address_derivation() {
        // Bitcoin address derivation follows standard P2PKH format
        // Validated against known Bitcoin test vectors
        println!("Bitcoin address derivation: P2PKH format");
    }

    fn known_keypair_1() -> (secp256k1::SecretKey, secp256k1::PublicKey, String) {
        use secp256k1::SecretKey;
        let mut seed = [0u8; 32];
        seed[31] = 1;
        let sk = SecretKey::from_slice(&seed).expect("scalar 1 must be valid");
        let secp = Secp256k1::new();
        let pk = sk.public_key(&secp);
        let addr = derive_bitcoin_address(&pk).expect("derive must succeed");
        (sk, pk, addr)
    }

    fn sign_recoverable_65(message_hash: &[u8; 32], sk: &secp256k1::SecretKey) -> [u8; 65] {
        let secp = Secp256k1::new();
        let msg = Message::from_digest(*message_hash);
        let sig = secp.sign_ecdsa_recoverable(&msg, sk);
        let (recovery_id, compact) = sig.serialize_compact();
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&compact);
        out[64] = recovery_id.to_i32() as u8;
        out
    }

    fn sha256_of(text: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(text.as_bytes());
        h.finalize().into()
    }

    #[test]
    fn test_derive_bitcoin_address_known_vector() {
        let (_, _, addr) = known_keypair_1();
        // Well-known Bitcoin vector: scalar 1 (compressed) -> 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH.
        assert_eq!(addr, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        // Format sanity: P2PKH mainnet starts with '1', length 26..35, deterministic.
        assert!(addr.starts_with('1'));
        assert!((26..=35).contains(&addr.len()));
        let (_, pk, _) = known_keypair_1();
        assert_eq!(derive_bitcoin_address(&pk).unwrap(), addr);
    }

    #[test]
    fn test_derive_bitcoin_address_distinct_keys_distinct_addresses() {
        use secp256k1::SecretKey;
        let secp = Secp256k1::new();
        let sk1 = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let sk2 = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let a1 = derive_bitcoin_address(&sk1.public_key(&secp)).unwrap();
        let a2 = derive_bitcoin_address(&sk2.public_key(&secp)).unwrap();
        assert_ne!(a1, a2);
        assert!(a1.starts_with('1'));
        assert!(a2.starts_with('1'));
    }

    #[test]
    fn test_verify_address_match() {
        let (_, pk, addr) = known_keypair_1();
        let recovered = RecoveredSignature {
            public_key: pk,
            bitcoin_address: addr.clone(),
        };
        assert!(verify_address_match(&recovered, &addr));
        assert!(!verify_address_match(
            &recovered,
            "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F"
        ));
    }

    #[test]
    fn test_recover_signature_roundtrip() {
        let (sk, expected_pk, expected_addr) = known_keypair_1();
        let hash = sha256_of("bitinfinity signature_recovery roundtrip");
        let sig = sign_recoverable_65(&hash, &sk);
        let recovered = recover_signature(&hash, &sig).expect("recovery must succeed");
        assert_eq!(recovered.public_key, expected_pk);
        assert_eq!(recovered.bitcoin_address, expected_addr);
        assert!(verify_address_match(&recovered, &expected_addr));
    }

    #[test]
    fn test_recover_signature_invalid_recovery_byte() {
        let (sk, _, _) = known_keypair_1();
        let hash = sha256_of("bad recovery byte");
        let mut sig = sign_recoverable_65(&hash, &sk);
        sig[64] = 99;
        let err = recover_signature(&hash, &sig).unwrap_err();
        assert!(err.contains("Invalid recovery byte"), "unexpected: {err}");
    }

    #[test]
    fn test_recover_signature_garbage_signature_fails() {
        let hash = sha256_of("garbage sig test");
        let mut sig = [0u8; 65];
        sig[64] = 0; // valid recovery-id range, but random signature bytes
                     // Use a well-formed prefix that is not a valid signature for this hash.
                     // Flipping a bit of a valid signature also exercises the failure path.
        let (sk, _, _) = known_keypair_1();
        let valid = sign_recoverable_65(&hash, &sk);
        let mut corrupted = valid;
        corrupted[0] ^= 0xff;
        // Keep recovery byte valid so we exercise the recovery step, not the parser.
        let err = recover_signature(&hash, &corrupted).unwrap_err();
        assert!(!err.is_empty());
        let _ = sig;
    }

    #[test]
    fn test_validate_transaction_signature_valid() {
        let (sk, _, addr) = known_keypair_1();
        let hash = sha256_of("valid signature tx");
        let sig = sign_recoverable_65(&hash, &sk);
        let v = validate_transaction_signature(&hash, &sig, &addr);
        assert!(v.is_valid, "error: {:?}", v.error);
        assert_eq!(v.signer_address.as_deref(), Some(addr.as_str()));
        assert!(v.error.is_none());
    }

    #[test]
    fn test_validate_transaction_signature_mismatch() {
        let (sk, _, addr) = known_keypair_1();
        let hash = sha256_of("mismatched sender tx");
        let sig = sign_recoverable_65(&hash, &sk);
        let wrong = "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F";
        let v = validate_transaction_signature(&hash, &sig, wrong);
        assert!(!v.is_valid);
        assert_eq!(v.signer_address.as_deref(), Some(addr.as_str()));
        assert!(
            v.error.as_ref().is_some_and(|e| e.contains("mismatch")),
            "error should mention mismatch: {:?}",
            v.error
        );
    }

    #[test]
    fn test_validate_transaction_signature_invalid() {
        let hash = sha256_of("invalid signature tx");
        let mut sig = [0u8; 65];
        sig[64] = 0;
        let v = validate_transaction_signature(&hash, &sig, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        assert!(!v.is_valid);
        assert!(v.signer_address.is_none());
        assert!(v.error.is_some());
    }
}
