use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::address::AddressType;
use bitcoin::{Address, Network, PrivateKey, PublicKey};
use clap::Args;
use secp256k1::{ecdsa::RecoverableSignature, ecdsa::RecoveryId, Message, Secp256k1};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, str::FromStr};

pub(crate) const RECORD_KEY: &[u8] = b"bitinfinity:patoshi:v2";
pub(crate) const METHOD: &str = "__bitinfinity_patoshi_v1";
pub(crate) const GAS: u64 = 10_000_000_000_000;

#[derive(Debug)]
pub(crate) struct Lock {
    pub(crate) floor: u128,
    pub(crate) domain: [u8; 32],
    pub(crate) unlock_at_ns: Option<u64>,
    pub(crate) nonce: u64,
}

impl Lock {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 64 {
            return Err(format!("invalid Patoshi record length {}", bytes.len()));
        }
        let timestamp = u64::from_le_bytes(bytes[48..56].try_into().unwrap());
        Ok(Self {
            floor: u128::from_le_bytes(bytes[..16].try_into().unwrap()),
            domain: bytes[16..48].try_into().unwrap(),
            unlock_at_ns: (timestamp != 0).then_some(timestamp),
            nonce: u64::from_le_bytes(bytes[56..].try_into().unwrap()),
        })
    }
}

pub(crate) enum Operation {
    Unlock,
    Stake { amount: u128, validator: [u8; 32] },
}

impl Operation {
    pub(crate) fn stake(amount: u128, validator: &str) -> Result<Self, String> {
        let key = validator
            .strip_prefix("ed25519:")
            .ok_or("validator key must use the ed25519: prefix")?;
        let mut bytes = [0; 32];
        let len = bs58::decode(key)
            .onto(&mut bytes)
            .map_err(|_| "invalid validator key")?;
        if len != bytes.len() {
            return Err("invalid validator key length".into());
        }
        Ok(Self::Stake {
            amount,
            validator: bytes,
        })
    }

    pub(crate) fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Unlock => vec![0],
            Self::Stake { amount, validator } => {
                let mut result = vec![1];
                result.extend_from_slice(&amount.to_le_bytes());
                result.extend_from_slice(validator);
                result
            }
        }
    }
}

pub(crate) fn owner_address(value: &str) -> Result<Address, String> {
    let address = Address::from_str(value)
        .and_then(|address| address.require_network(Network::Bitcoin))
        .map_err(|_| "expected a mainnet Bitcoin address")?;
    if !matches!(
        address.address_type(),
        Some(AddressType::P2pkh | AddressType::P2wpkh)
    ) || address.to_string() != value
    {
        return Err("expected a canonical P2PKH or P2WPKH address".into());
    }
    Ok(address)
}

fn challenge(address: &Address, domain: &[u8; 32], nonce: u64, operation: &[u8]) -> Message {
    let address = address.to_string();
    let mut hash = Sha256::new();
    hash.update(b"bitinfinity:patoshi:authorize:v1\0");
    hash.update(domain);
    hash.update((address.len() as u32).to_le_bytes());
    hash.update(address.as_bytes());
    hash.update(nonce.to_le_bytes());
    hash.update(operation);
    Message::from_digest(hash.finalize().into())
}

fn matches_owner(address: &Address, public: secp256k1::PublicKey) -> bool {
    match address.address_type() {
        Some(AddressType::P2pkh) => {
            Address::p2pkh(PublicKey::new(public), Network::Bitcoin) == *address
                || Address::p2pkh(PublicKey::new_uncompressed(public), Network::Bitcoin) == *address
        }
        Some(AddressType::P2wpkh) => {
            Address::p2wpkh(&bitcoin::CompressedPublicKey(public), Network::Bitcoin) == *address
        }
        _ => false,
    }
}

pub(crate) fn authorization_args(
    address: &Address,
    domain: &[u8; 32],
    nonce: u64,
    operation: &Operation,
    proof: &str,
) -> Result<Vec<u8>, String> {
    let mut encoded = [0; 65];
    if STANDARD.decode_slice(proof, &mut encoded).ok() != Some(encoded.len()) {
        return Err("expected a base64 65-byte owner signature".into());
    }
    let id = RecoveryId::from_i32(i32::from(encoded[64]))
        .map_err(|_| "invalid owner signature recovery ID")?;
    let signature = RecoverableSignature::from_compact(&encoded[..64], id)
        .map_err(|_| "invalid owner signature")?;
    let operation = operation.bytes();
    let message = challenge(address, domain, nonce, &operation);
    let public = Secp256k1::verification_only()
        .recover_ecdsa(&message, &signature)
        .map_err(|_| "invalid owner signature")?;
    if !matches_owner(address, public) {
        return Err(
            "signature does not match the original address, chain domain, nonce and operation"
                .into(),
        );
    }

    let mut args = nonce.to_le_bytes().to_vec();
    args.extend_from_slice(&operation);
    args.extend_from_slice(&encoded);
    Ok(args)
}

#[derive(Debug, Args)]
pub(crate) struct SignCommand {
    /// Original canonical Bitcoin address
    #[arg(long)]
    address: String,
    /// 32-byte chain domain in hex from getpatoshistatus
    #[arg(long)]
    domain: String,
    #[arg(long)]
    nonce: u64,
    /// Private file containing the original Bitcoin key in WIF
    #[arg(long)]
    wif_file: PathBuf,
    /// Omit for an unlock authorization. Zero is valid for unstaking.
    #[arg(long, requires = "validator_key")]
    stake_yocto: Option<u128>,
    /// Validator key as ed25519:<base58>
    #[arg(long, requires = "stake_yocto")]
    validator_key: Option<String>,
}

impl SignCommand {
    pub(crate) fn run(self) -> Result<String, String> {
        let address = owner_address(&self.address)?;
        let mut domain = [0; 32];
        hex::decode_to_slice(&self.domain, &mut domain)
            .map_err(|_| "domain must be exactly 32 bytes in hex")?;
        let operation = match (self.stake_yocto, self.validator_key.as_deref()) {
            (Some(stake), Some(key)) => Operation::stake(stake, key)?,
            (None, None) => Operation::Unlock,
            _ => return Err("staking requires an amount and validator key".into()),
        };
        let wif = std::fs::read_to_string(self.wif_file)
            .map_err(|error| format!("could not read WIF file: {error}"))?;
        let key = PrivateKey::from_wif(wif.trim()).map_err(|_| "invalid WIF")?;
        let secp = Secp256k1::new();
        if !matches_owner(&address, key.public_key(&secp).inner) {
            return Err("WIF does not match the original Bitcoin address".into());
        }
        let message = challenge(&address, &domain, self.nonce, &operation.bytes());
        let (id, sig) = secp
            .sign_ecdsa_recoverable(&message, &key.inner)
            .serialize_compact();
        let mut proof = sig.to_vec();
        proof.push(id.to_i32() as u8);
        Ok(STANDARD.encode(proof))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exact_record_and_deadline() {
        let mut bytes = vec![0; 64];
        bytes[..16].copy_from_slice(&123u128.to_le_bytes());
        bytes[16..48].fill(7);
        let fresh = Lock::decode(&bytes).unwrap();
        assert_eq!(fresh.floor, 123);
        assert_eq!(fresh.domain, [7; 32]);
        assert_eq!(fresh.unlock_at_ns, None);
        bytes[48..56].copy_from_slice(&42u64.to_le_bytes());
        bytes[56..].copy_from_slice(&1u64.to_le_bytes());
        let pending = Lock::decode(&bytes).unwrap();
        assert_eq!(pending.unlock_at_ns, Some(42));
        assert_eq!(pending.nonce, 1);
        assert!(Lock::decode(&bytes[..63]).is_err());
        bytes.push(0);
        assert!(Lock::decode(&bytes).is_err());
    }

    #[test]
    fn owner_signature_binds_chain_nonce_and_operation_for_uncompressed_address() {
        let secp = Secp256k1::new();
        let key = secp256k1::SecretKey::from_slice(&[9; 32]).unwrap();
        let public = secp256k1::PublicKey::from_secret_key(&secp, &key);
        let owner = Address::p2pkh(PublicKey::new_uncompressed(public), Network::Bitcoin);
        let domain = [7; 32];
        let proof = secp.sign_ecdsa_recoverable(&challenge(&owner, &domain, 4, &[0]), &key);
        let (id, sig) = proof.serialize_compact();
        let signature = STANDARD.encode([sig.as_slice(), &[id.to_i32() as u8]].concat());
        let wire = authorization_args(&owner, &domain, 4, &Operation::Unlock, &signature).unwrap();
        assert_eq!(&wire[..9], &[4, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(authorization_args(&owner, &[0; 32], 4, &Operation::Unlock, &signature).is_err());
        assert!(authorization_args(&owner, &domain, 5, &Operation::Unlock, &signature).is_err());
        assert!(authorization_args(
            &owner,
            &domain,
            4,
            &Operation::Stake {
                amount: 1,
                validator: [1; 32]
            },
            &signature
        )
        .is_err());
    }
}
