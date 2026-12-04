use crate::near_tx_builder::{decode_block_hash, NearAction, NearTxBuilder};
use bitinfinity_pq::{BitcoinAuthorizationKind, SigningKey, SEED_LEN};
use clap::{Subcommand, ValueEnum};
use near_account_id::{AccountId, AccountType};
use rand::{rngs::OsRng, RngCore};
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
    OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|e| e.to_string())?;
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
