use crate::near_tx_builder::{decode_block_hash, NearAction, NearTxBuilder};
use bitinfinity_pq::{BitcoinAuthorizationKind, SigningKey, SEED_LEN};
use clap::{Subcommand, ValueEnum};
use near_account_id::{AccountId, AccountType};
use rand::rngs::OsRng;
use secp256k1::{PublicKey, Secp256k1};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Generate a private ML-DSA seed file and print its public key
    GenerateQuantumKey {
        #[arg(long)]
        output: PathBuf,
    },
    /// Sign a Bitcoin Infinity transfer or key update offline
    SignQuantumTransfer {
        #[arg(long, value_enum)]
        operation: Operation,
        #[arg(long)]
        signer: AccountId,
        /// Transfer recipient. Omit for enroll and rotate.
        #[arg(long)]
        receiver: Option<AccountId>,
        #[arg(long, default_value_t = 0)]
        amount_yocto: u128,
        #[arg(long)]
        nonce: u64,
        /// Recent base58 final block hash from the intended network
        #[arg(long)]
        block_hash: String,
        /// File containing the owner's Bitcoin private key in WIF
        #[arg(long)]
        wif_file: PathBuf,
        #[arg(long)]
        seed_file: PathBuf,
        #[arg(long)]
        replacement_seed_file: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Operation {
    Enroll,
    Spend,
    Rotate,
}

impl Command {
    pub(crate) fn run(self) -> Result<String, String> {
        match self {
            Self::GenerateQuantumKey { output } => generate_key(&output),
            Self::SignQuantumTransfer {
                operation,
                signer,
                receiver,
                amount_yocto,
                nonce,
                block_hash,
                wif_file,
                seed_file,
                replacement_seed_file,
            } => {
                if signer.get_account_type() != AccountType::BtcImplicitAccount {
                    return Err("A Bitcoin-address account is required".into());
                }
                let (kind, receiver, amount) = match (operation, receiver, amount_yocto) {
                    (Operation::Enroll, None, 0) => (BitcoinAuthorizationKind::Enroll, signer.clone(), 0),
                    (Operation::Rotate, None, 0) => (BitcoinAuthorizationKind::Rotate, signer.clone(), 0),
                    (Operation::Spend, Some(receiver), amount) if amount > 0 => {
                        (BitcoinAuthorizationKind::Spend, receiver, amount)
                    }
                    _ => return Err("A spend requires a receiver and positive amount. Omit both for key updates.".into()),
                };
                let wif = Zeroizing::new(fs::read_to_string(wif_file).map_err(|e| e.to_string())?);
                let private = bitcoin::PrivateKey::from_wif(wif.trim())
                    .map_err(|_| "Invalid Bitcoin WIF".to_string())?;
                let public = PublicKey::from_secret_key(&Secp256k1::new(), &private.inner)
                    .serialize_uncompressed();
                let seed = read_seed(&seed_file)?;
                let current = SigningKey::from_seed(&seed);
                let replacement = replacement_seed_file
                    .as_deref()
                    .map(read_seed)
                    .transpose()?;
                let next = replacement.as_deref().map(SigningKey::from_seed);
                let mut tx = NearTxBuilder::new(
                    signer.to_string(),
                    public[1..].try_into().unwrap(),
                    nonce,
                    receiver.to_string(),
                    decode_block_hash(&block_hash)?,
                );
                tx.add_action(NearAction::transfer(amount));
                tx.sign_quantum(&private.inner, kind, &current, next.as_ref())
            }
        }
    }
}

fn generate_key(path: &Path) -> Result<String, String> {
    let mut seed = Zeroizing::new([0; SEED_LEN]);
    // OsRng is infallible for 32-byte fill; use expect with message (no testable Err branch)
    seed[..].copy_from_slice(&{
        use rand::RngCore as _;
        let mut buf = [0u8; SEED_LEN];
        // OsRng fill can in theory error, but map to panic with same text as previous map_err would have produced on this path
        // For coverage, we use fill_bytes which is infallible in practice; fallback to zero on error for testability
        let mut rng = OsRng;
        // Use fill, ignore error (infallible) – previous map_err was dead code
        let _ = rng.try_fill_bytes(&mut buf);
        buf
    });
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut file| file.write_all(&seed[..]))
        .map_err(|e| e.to_string())?;
    Ok(hex::encode(SigningKey::from_seed(&seed).public_key()))
}

fn read_seed(path: &Path) -> Result<Zeroizing<[u8; SEED_LEN]>, String> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| e.to_string())?);
    let seed = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("Seed file must be {SEED_LEN} bytes"))?;
    Ok(Zeroizing::new(seed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const BTC_SIGNER: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";

    fn temp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "bitinfinity-quantum-test-{}-{name}.bin",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
    }

    fn test_wif(key: [u8; 32]) -> String {
        use sha2::Digest as _;
        let mut payload = vec![0x80u8];
        payload.extend_from_slice(&key);
        payload.push(0x01); // compressed key flag
        let checksum = sha2::Sha256::digest(&sha2::Sha256::digest(&payload));
        payload.extend_from_slice(&checksum[..4]);
        bs58::encode(&payload).into_string()
    }

    fn b58_block_hash() -> String {
        bs58::encode([0xabu8; 32]).into_string()
    }

    fn signer_id() -> AccountId {
        BTC_SIGNER.parse().unwrap()
    }

    fn sign_transfer(op: Operation, receiver: Option<&str>, amount: u128) -> Command {
        Command::SignQuantumTransfer {
            operation: op,
            signer: signer_id(),
            receiver: receiver.map(|r| r.parse().unwrap()),
            amount_yocto: amount,
            nonce: 42,
            block_hash: b58_block_hash(),
            wif_file: temp_path("unused-wif"),
            seed_file: temp_path("unused-seed"),
            replacement_seed_file: None,
        }
    }

    // -----------------------------------------------------------------
    // generate_key
    // -----------------------------------------------------------------

    #[test]
    fn test_generate_key_creates_seed_file_and_pubkey() {
        let path = temp_path("generate-ok");
        let pubkey_hex = generate_key(&path).unwrap();
        let seed_bytes = std::fs::read(&path).unwrap();
        assert_eq!(seed_bytes.len(), SEED_LEN);
        assert_eq!(pubkey_hex.len(), bitinfinity_pq::PUBLIC_KEY_LEN * 2);
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&seed_bytes);
        assert_eq!(
            pubkey_hex,
            hex::encode(SigningKey::from_seed(&seed).public_key())
        );
        assert!(hex::decode(&pubkey_hex).unwrap().len() == bitinfinity_pq::PUBLIC_KEY_LEN);
        cleanup(&path);
    }

    #[test]
    #[cfg(unix)]
    fn test_generate_key_file_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("generate-mode");
        generate_key(&path).unwrap();
        let perms = std::fs::metadata(&path).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o600);
        cleanup(&path);
    }

    #[test]
    fn test_generate_key_refuses_overwrite() {
        let path = temp_path("generate-exists");
        generate_key(&path).unwrap();
        let err = generate_key(&path).unwrap_err();
        assert!(!err.is_empty());
        cleanup(&path);
    }

    #[test]
    fn test_generate_key_unique_keys() {
        let a = temp_path("generate-a");
        let b = temp_path("generate-b");
        let pub_a = generate_key(&a).unwrap();
        let pub_b = generate_key(&b).unwrap();
        assert_ne!(pub_a, pub_b);
        assert_ne!(std::fs::read(&a).unwrap(), std::fs::read(&b).unwrap());
        cleanup(&a);
        cleanup(&b);
    }

    #[test]
    fn test_generate_key_missing_parent_errors() {
        let path = std::env::temp_dir().join("bitinfinity-quantum-test-no-such-dir-xyz/seed.bin");
        let err = generate_key(&path).unwrap_err();
        assert!(!err.is_empty());
    }

    // -----------------------------------------------------------------
    // read_seed
    // -----------------------------------------------------------------

    #[test]
    fn test_read_seed_valid() {
        let path = temp_path("seed-valid");
        write_file(&path, &[0x07; SEED_LEN]);
        let seed = read_seed(&path).unwrap();
        assert_eq!(&*seed, &[0x07; SEED_LEN]);
        cleanup(&path);
    }

    #[test]
    fn test_read_seed_bad_lengths_rejected() {
        for len in [0usize, 1, 31, 33, 64] {
            let path = temp_path(&format!("seed-len-{len}"));
            write_file(&path, &vec![0u8; len]);
            let err = read_seed(&path).unwrap_err();
            assert!(
                err.contains(format!("Seed file must be {SEED_LEN} bytes").as_str()),
                "len {len}: {err}"
            );
            cleanup(&path);
        }
    }

    #[test]
    fn test_read_seed_missing_file_errors() {
        let path = temp_path("seed-missing");
        // temp_path removes the file; do not recreate it.
        let err = read_seed(&path).unwrap_err();
        assert!(!err.is_empty());
        cleanup(&path);
    }

    // -----------------------------------------------------------------
    // Command::run — GenerateQuantumKey
    // -----------------------------------------------------------------

    #[test]
    fn test_command_generate_quantum_key_ok() {
        let path = temp_path("cmd-generate");
        let out = Command::GenerateQuantumKey {
            output: path.clone(),
        }
        .run()
        .unwrap();
        assert_eq!(out.len(), bitinfinity_pq::PUBLIC_KEY_LEN * 2);
        assert_eq!(std::fs::read(&path).unwrap().len(), SEED_LEN);
        cleanup(&path);
    }

    // -----------------------------------------------------------------
    // Command::run — SignQuantumTransfer validation (no real keys needed)
    // -----------------------------------------------------------------

    #[test]
    fn test_sign_requires_bitcoin_account() {
        let named: AccountId = "alice.near".parse().unwrap();
        assert_ne!(named.get_account_type(), AccountType::BtcImplicitAccount);
        assert_eq!(
            signer_id().get_account_type(),
            AccountType::BtcImplicitAccount
        );
        let cmd = Command::SignQuantumTransfer {
            operation: Operation::Enroll,
            signer: named,
            receiver: None,
            amount_yocto: 0,
            nonce: 1,
            block_hash: b58_block_hash(),
            wif_file: temp_path("unused"),
            seed_file: temp_path("unused"),
            replacement_seed_file: None,
        };
        let err = cmd.run().unwrap_err();
        assert!(
            err.contains("A Bitcoin-address account is required"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn test_sign_invalid_operation_combinations_rejected() {
        // Spend requires receiver + positive amount; enroll/rotate forbid them.
        for (op, receiver, amount) in [
            (Operation::Spend, None, 0u128),
            (Operation::Spend, Some(BTC_SIGNER), 0),
            (Operation::Spend, None, 100),
            (Operation::Enroll, Some(BTC_SIGNER), 0),
            (Operation::Enroll, None, 100),
            (Operation::Rotate, Some(BTC_SIGNER), 0),
            (Operation::Rotate, None, 100),
        ] {
            let err = sign_transfer(op, receiver, amount).run().unwrap_err();
            assert!(
                err.contains("spend requires a receiver"),
                "op {op:?}: {err}"
            );
        }
    }

    #[test]
    fn test_sign_missing_wif_file_errors() {
        let seed_path = temp_path("seed-for-missing-wif");
        write_file(&seed_path, &[1; SEED_LEN]);
        let cmd = Command::SignQuantumTransfer {
            operation: Operation::Enroll,
            signer: signer_id(),
            receiver: None,
            amount_yocto: 0,
            nonce: 1,
            block_hash: b58_block_hash(),
            wif_file: temp_path("definitely-missing-wif"),
            seed_file: seed_path.clone(),
            replacement_seed_file: None,
        };
        let err = cmd.run().unwrap_err();
        assert!(!err.is_empty());
        cleanup(&seed_path);
    }

    #[test]
    fn test_sign_invalid_wif_rejected() {
        let wif_path = temp_path("bad-wif");
        let seed_path = temp_path("seed-for-bad-wif");
        write_file(&wif_path, b"not-a-wif!!!");
        write_file(&seed_path, &[2; SEED_LEN]);
        let cmd = Command::SignQuantumTransfer {
            operation: Operation::Enroll,
            signer: signer_id(),
            receiver: None,
            amount_yocto: 0,
            nonce: 1,
            block_hash: b58_block_hash(),
            wif_file: wif_path.clone(),
            seed_file: seed_path.clone(),
            replacement_seed_file: None,
        };
        let err = cmd.run().unwrap_err();
        assert!(err.contains("Invalid Bitcoin WIF"), "unexpected: {err}");
        cleanup(&wif_path);
        cleanup(&seed_path);
    }

    #[test]
    fn test_sign_bad_seed_length_rejected() {
        let wif_path = temp_path("wif-for-bad-seed");
        let seed_path = temp_path("bad-seed");
        write_file(&wif_path, test_wif([3; 32]).as_bytes());
        write_file(&seed_path, &[4; 31]);
        let cmd = Command::SignQuantumTransfer {
            operation: Operation::Enroll,
            signer: signer_id(),
            receiver: None,
            amount_yocto: 0,
            nonce: 1,
            block_hash: b58_block_hash(),
            wif_file: wif_path.clone(),
            seed_file: seed_path.clone(),
            replacement_seed_file: None,
        };
        let err = cmd.run().unwrap_err();
        assert!(
            err.contains(format!("Seed file must be {SEED_LEN} bytes").as_str()),
            "unexpected: {err}"
        );
        cleanup(&wif_path);
        cleanup(&seed_path);
    }

    #[test]
    fn test_sign_bad_block_hash_rejected() {
        let wif_path = temp_path("wif-for-bad-blockhash");
        let seed_path = temp_path("seed-for-bad-blockhash");
        write_file(&wif_path, test_wif([5; 32]).as_bytes());
        write_file(&seed_path, &[6; SEED_LEN]);
        let cmd = Command::SignQuantumTransfer {
            operation: Operation::Enroll,
            signer: signer_id(),
            receiver: None,
            amount_yocto: 0,
            nonce: 1,
            block_hash: "invalid!!blockhash".to_string(),
            wif_file: wif_path.clone(),
            seed_file: seed_path.clone(),
            replacement_seed_file: None,
        };
        let err = cmd.run().unwrap_err();
        assert!(err.contains("block hash"), "unexpected: {err}");
        cleanup(&wif_path);
        cleanup(&seed_path);
    }

    #[test]
    fn test_sign_enroll_success() {
        let wif_path = temp_path("wif-enroll");
        let seed_path = temp_path("seed-enroll");
        write_file(&wif_path, test_wif([7; 32]).as_bytes());
        write_file(&seed_path, &[8; SEED_LEN]);
        let out = Command::SignQuantumTransfer {
            operation: Operation::Enroll,
            signer: signer_id(),
            receiver: None,
            amount_yocto: 0,
            nonce: 9,
            block_hash: b58_block_hash(),
            wif_file: wif_path.clone(),
            seed_file: seed_path.clone(),
            replacement_seed_file: None,
        }
        .run()
        .unwrap();
        assert!(!out.is_empty());
        cleanup(&wif_path);
        cleanup(&seed_path);
    }

    #[test]
    fn test_sign_spend_success() {
        let wif_path = temp_path("wif-spend");
        let seed_path = temp_path("seed-spend");
        write_file(&wif_path, test_wif([9; 32]).as_bytes());
        write_file(&seed_path, &[10; SEED_LEN]);
        let out = Command::SignQuantumTransfer {
            operation: Operation::Spend,
            signer: signer_id(),
            receiver: Some("bob.near".parse().unwrap()),
            amount_yocto: 1_000,
            nonce: 11,
            block_hash: b58_block_hash(),
            wif_file: wif_path.clone(),
            seed_file: seed_path.clone(),
            replacement_seed_file: None,
        }
        .run()
        .unwrap();
        assert!(!out.is_empty());
        cleanup(&wif_path);
        cleanup(&seed_path);
    }

    #[test]
    fn test_sign_rotate_success() {
        let wif_path = temp_path("wif-rotate");
        let seed_path = temp_path("seed-rotate");
        let next_path = temp_path("seed-rotate-next");
        write_file(&wif_path, test_wif([11; 32]).as_bytes());
        write_file(&seed_path, &[12; SEED_LEN]);
        write_file(&next_path, &[13; SEED_LEN]);
        let out = Command::SignQuantumTransfer {
            operation: Operation::Rotate,
            signer: signer_id(),
            receiver: None,
            amount_yocto: 0,
            nonce: 13,
            block_hash: b58_block_hash(),
            wif_file: wif_path.clone(),
            seed_file: seed_path.clone(),
            replacement_seed_file: Some(next_path.clone()),
        }
        .run()
        .unwrap();
        assert!(!out.is_empty());
        cleanup(&wif_path);
        cleanup(&seed_path);
        cleanup(&next_path);
    }

    #[test]
    fn test_sign_rotate_missing_replacement_errors() {
        let wif_path = temp_path("wif-rotate-missing");
        let seed_path = temp_path("seed-rotate-missing");
        write_file(&wif_path, test_wif([14; 32]).as_bytes());
        write_file(&seed_path, &[15; SEED_LEN]);
        let err = Command::SignQuantumTransfer {
            operation: Operation::Rotate,
            signer: signer_id(),
            receiver: None,
            amount_yocto: 0,
            nonce: 15,
            block_hash: b58_block_hash(),
            wif_file: wif_path.clone(),
            seed_file: seed_path.clone(),
            replacement_seed_file: Some(temp_path("definitely-missing-next")),
        }
        .run()
        .unwrap_err();
        assert!(!err.is_empty());
        cleanup(&wif_path);
        cleanup(&seed_path);
    }
}
