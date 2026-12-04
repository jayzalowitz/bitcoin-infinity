//! ML-DSA-65 encodings and signing domains shared by the node and wallet tools.

use borsh::{BorshDeserialize, BorshSerialize};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use sha2::{Digest, Sha512};

pub const PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
pub const SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
pub const SEED_LEN: usize = 32;
pub const BITCOIN_TX_VERSION: u8 = 2;
pub const VALIDATOR_KEY_TYPE: &str = "ed25519-ml-dsa-65";
/// Borsh wire tag of the full hybrid validator public key and signature.
pub const VALIDATOR_KEY_TAG: u8 = 4;
pub const VALIDATOR_CONTEXT: &[u8] = b"Bitcoin Infinity Ed25519+ML-DSA-65 validator v1";
const BITCOIN_CONTEXT: &[u8] = b"Bitcoin Infinity ML-DSA-65 account authorization v1";

pub type PublicKey = [u8; PUBLIC_KEY_LEN];
pub type Signature = [u8; SIGNATURE_LEN];

pub struct SigningKey(ml_dsa_65::PrivateKey);

impl SigningKey {
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self(ml_dsa_65::KG::keygen_from_seed(seed).1)
    }

    pub fn public_key(&self) -> PublicKey {
        self.0.get_public_key().into_bytes()
    }

    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Signature, &'static str> {
        self.0.try_sign(message, context)
    }
}

pub fn verify(key: &PublicKey, message: &[u8], signature: &Signature, context: &[u8]) -> bool {
    ml_dsa_65::PublicKey::try_from_bytes(*key)
        .is_ok_and(|key| key.verify(message, signature, context))
}

/// Borsh wire tag for the account authorization attached to a version 2 transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BitcoinAuthorizationKind {
    Enroll = 0,
    Spend = 1,
    Rotate = 2,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct BitcoinKeyProof {
    pub key: Box<PublicKey>,
    pub signature: Box<Signature>,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum BitcoinAuthorization {
    Enroll(BitcoinKeyProof),
    Spend(BitcoinKeyProof),
    Rotate {
        current: BitcoinKeyProof,
        next: BitcoinKeyProof,
    },
}

impl BitcoinAuthorization {
    pub fn signed(
        kind: BitcoinAuthorizationKind,
        transaction_body: &[u8],
        current: &SigningKey,
        next: Option<&SigningKey>,
    ) -> Result<Self, &'static str> {
        let current_key = current.public_key();
        let next_key = next.map(SigningKey::public_key);
        let message =
            authorization_message(kind, transaction_body, &current_key, next_key.as_ref());
        let current_proof = BitcoinKeyProof {
            key: Box::new(current_key),
            signature: Box::new(current.sign(&message, BITCOIN_CONTEXT)?),
        };
        match (kind, next, next_key) {
            (BitcoinAuthorizationKind::Enroll, None, None) => Ok(Self::Enroll(current_proof)),
            (BitcoinAuthorizationKind::Spend, None, None) => Ok(Self::Spend(current_proof)),
            (BitcoinAuthorizationKind::Rotate, Some(next), Some(next_key)) => Ok(Self::Rotate {
                current: current_proof,
                next: BitcoinKeyProof {
                    key: Box::new(next_key),
                    signature: Box::new(next.sign(&message, BITCOIN_CONTEXT)?),
                },
            }),
            _ => Err("Bitcoin authorization must supply a second key exactly when rotating"),
        }
    }

    pub fn current_key(&self) -> &PublicKey {
        self.parts().1.key.as_ref()
    }

    /// Returns the public key to commit on a successful enrollment or rotation.
    pub fn new_key(&self) -> Option<&PublicKey> {
        match self {
            Self::Enroll(proof) => Some(&proof.key),
            Self::Spend(_) => None,
            Self::Rotate { next, .. } => Some(&next.key),
        }
    }

    pub fn verify(&self, transaction_body: &[u8]) -> bool {
        let (kind, current, next) = self.parts();
        let message = authorization_message(
            kind,
            transaction_body,
            &current.key,
            next.map(|p| p.key.as_ref()),
        );
        verify(&current.key, &message, &current.signature, BITCOIN_CONTEXT)
            && next.is_none_or(|p| verify(&p.key, &message, &p.signature, BITCOIN_CONTEXT))
    }

    fn parts(
        &self,
    ) -> (
        BitcoinAuthorizationKind,
        &BitcoinKeyProof,
        Option<&BitcoinKeyProof>,
    ) {
        match self {
            Self::Enroll(proof) => (BitcoinAuthorizationKind::Enroll, proof, None),
            Self::Spend(proof) => (BitcoinAuthorizationKind::Spend, proof, None),
            Self::Rotate { current, next } => {
                (BitcoinAuthorizationKind::Rotate, current, Some(next))
            }
        }
    }
}

fn authorization_message(
    kind: BitcoinAuthorizationKind,
    transaction_body: &[u8],
    current: &PublicKey,
    next: Option<&PublicKey>,
) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update([kind as u8]);
    hash.update(current);
    if let Some(next) = next {
        hash.update(next);
    }
    hash.update(transaction_body);
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_proves_both_keys_and_binds_the_transaction_and_operation() {
        let key = SigningKey::from_seed(&[1; SEED_LEN]);
        let replacement = SigningKey::from_seed(&[2; SEED_LEN]);
        let tx_body = b"unsigned transaction body";
        let rotation = BitcoinAuthorization::signed(
            BitcoinAuthorizationKind::Rotate,
            tx_body,
            &key,
            Some(&replacement),
        )
        .unwrap();
        let bytes = borsh::to_vec(&rotation).unwrap();
        let decoded: BitcoinAuthorization = borsh::from_slice(&bytes).unwrap();
        assert!(decoded.verify(tx_body));
        assert!(!decoded.verify(b"different transaction body"));
        let BitcoinAuthorization::Rotate { current, next } = decoded else {
            panic!("wrong operation")
        };
        assert!(!BitcoinAuthorization::Spend(current.clone()).verify(tx_body));
        assert!(!BitcoinAuthorization::Rotate {
            current: next,
            next: current
        }
        .verify(tx_body));
    }
}
