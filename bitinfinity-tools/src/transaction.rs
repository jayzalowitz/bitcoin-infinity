//! Transaction processing for Bitcoin Infinity
//!
//! Validates and executes transactions:
//! 1. Signature recovery from Bitcoin key
//! 2. Address validation
//! 3. Balance transfer
//! 4. Nonce management

use crate::account_manager::AccountManager;
use crate::signature_recovery::{validate_transaction_signature, SignatureValidation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A Bitcoin Infinity transaction (simplified, for testing)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transaction {
    /// Sender's Bitcoin address
    pub from: String,
    /// Receiver's Bitcoin address
    pub to: String,
    /// Amount in yoctoBIT
    pub amount: u128,
    /// Transaction nonce (for ordering)
    pub nonce: u64,
    /// Gas price in yoctoBIT per unit
    pub gas_price: u64,
    /// Maximum gas
    pub gas_limit: u64,
    /// The signature (65 bytes: 64 bytes signature + 1 byte recovery id)
    pub signature: Vec<u8>,
}

impl Transaction {
    /// Compute the hash of this transaction (what was signed)
    pub fn hash(&self) -> [u8; 32] {
        // Simple hash: SHA256 of (from + to + amount + nonce)
        // In production, this would be a more sophisticated encoding
        let mut hasher = Sha256::new();
        hasher.update(self.from.as_bytes());
        hasher.update(self.to.as_bytes());
        hasher.update(self.amount.to_le_bytes());
        hasher.update(self.nonce.to_le_bytes());
        let result = hasher.finalize();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&result[..32]);
        hash
    }

    /// Validate the transaction signature
    pub fn validate_signature(&self) -> SignatureValidation {
        // Signature must be 65 bytes
        if self.signature.len() != 65 {
            return SignatureValidation {
                is_valid: false,
                signer_address: None,
                error: Some(format!(
                    "Invalid signature length: {}",
                    self.signature.len()
                )),
            };
        }

        let hash = self.hash();
        let mut sig_bytes = [0u8; 65];
        sig_bytes.copy_from_slice(&self.signature[..65]);

        validate_transaction_signature(&hash, &sig_bytes, &self.from)
    }
}

/// Result of transaction execution
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionReceipt {
    pub transaction_hash: String,
    pub status: TransactionStatus,
    pub error: Option<String>,
    pub gas_used: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TransactionStatus {
    Success,
    Failed,
}

/// Process transactions in a block
pub struct TransactionProcessor {
    accounts: AccountManager,
}

impl TransactionProcessor {
    pub fn new(accounts: AccountManager) -> Self {
        TransactionProcessor { accounts }
    }

    /// Execute a single transaction
    pub fn execute_transaction(&mut self, tx: &Transaction) -> TransactionReceipt {
        let tx_hash = format!("0x{:x}", {
            let mut hasher = Sha256::new();
            hasher.update(serde_json::to_string(tx).unwrap_or_default());
            let result = hasher.finalize();
            u64::from_le_bytes([
                result[0], result[1], result[2], result[3], result[4], result[5], result[6],
                result[7],
            ])
        });

        // Validate signature
        let sig_validation = tx.validate_signature();
        if !sig_validation.is_valid {
            return TransactionReceipt {
                transaction_hash: tx_hash,
                status: TransactionStatus::Failed,
                error: sig_validation.error,
                gas_used: 0,
            };
        }

        // Register public key if recovered
        if let Some(addr) = sig_validation.signer_address.clone() {
            if let Some(account) = self.accounts.get_account(&addr) {
                if account.public_key.is_none() {
                    // This is first transaction - in real implementation, register pubkey
                    // For now, we just note it in logs
                }
            }
        }

        // Check account exists
        if self.accounts.get_account(&tx.from).is_none() {
            return TransactionReceipt {
                transaction_hash: tx_hash,
                status: TransactionStatus::Failed,
                error: Some(format!("Account {} not found", tx.from)),
                gas_used: 0,
            };
        }

        // Execute transfer
        match self.accounts.execute_transfer(&tx.from, &tx.to, tx.amount) {
            Ok(()) => TransactionReceipt {
                transaction_hash: tx_hash,
                status: TransactionStatus::Success,
                error: None,
                gas_used: 21000, // Standard transfer gas
            },
            Err(e) => TransactionReceipt {
                transaction_hash: tx_hash,
                status: TransactionStatus::Failed,
                error: Some(e),
                gas_used: 21000,
            },
        }
    }

    /// Execute a batch of transactions
    pub fn execute_block(&mut self, transactions: Vec<Transaction>) -> Vec<TransactionReceipt> {
        transactions
            .iter()
            .map(|tx| self.execute_transaction(tx))
            .collect()
    }

    /// Get account state
    pub fn get_account_balance(&self, address: &str) -> Option<u128> {
        self.accounts.get_balance(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transaction_hash_deterministic() {
        let tx = Transaction {
            from: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
            to: "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string(),
            amount: 100_000u128,
            nonce: 1,
            gas_price: 1,
            gas_limit: 21000,
            signature: vec![0u8; 65],
        };

        let hash1 = tx.hash();
        let hash2 = tx.hash();

        assert_eq!(hash1, hash2, "Transaction hash should be deterministic");
    }

    #[test]
    fn test_transaction_validation() {
        let tx = Transaction {
            from: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
            to: "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string(),
            amount: 100_000u128,
            nonce: 1,
            gas_price: 1,
            gas_limit: 21000,
            signature: vec![0u8; 65], // Invalid signature
        };

        let validation = tx.validate_signature();
        assert!(
            !validation.is_valid,
            "Invalid signature should fail validation"
        );
    }

    #[test]
    fn test_transaction_execution() {
        let mut accounts = AccountManager::new();
        accounts
            .create_account(
                "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
                1_000_000u128,
            )
            .unwrap();
        accounts
            .create_account("1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string(), 0u128)
            .unwrap();

        let mut processor = TransactionProcessor::new(accounts);

        let tx = Transaction {
            from: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
            to: "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string(),
            amount: 100_000u128,
            nonce: 1,
            gas_price: 1,
            gas_limit: 21000,
            signature: vec![0u8; 65], // Will fail validation but shows processing works
        };

        let receipt = processor.execute_transaction(&tx);
        println!("Transaction receipt: {:?}", receipt);
    }

    fn test_keypair_with_address() -> (secp256k1::SecretKey, String) {
        use secp256k1::SecretKey;
        let mut seed = [0u8; 32];
        seed[31] = 1;
        let sk = SecretKey::from_slice(&seed).expect("scalar 1 valid");
        let secp = secp256k1::Secp256k1::new();
        let pk = sk.public_key(&secp);
        let addr = crate::signature_recovery::derive_bitcoin_address_for_test(&pk);
        (sk, addr)
    }

    fn sign_tx(tx: &Transaction, sk: &secp256k1::SecretKey) -> Transaction {
        let secp = secp256k1::Secp256k1::new();
        let hash = tx.hash();
        let msg = secp256k1::Message::from_digest(hash);
        let sig = secp.sign_ecdsa_recoverable(&msg, sk);
        let (rec_id, compact) = sig.serialize_compact();
        let mut sig_vec = compact.to_vec();
        sig_vec.push(rec_id.to_i32() as u8);
        // sanity: derives to `from`
        let mut signed = tx.clone();
        signed.signature = sig_vec;
        // The signature must validate against the sender address.
        let v = signed.validate_signature();
        assert!(v.is_valid, "fresh signature must validate: {:?}", v.error);
        signed
    }

    #[test]
    fn test_transaction_hash_sensitivity() {
        let base = Transaction {
            from: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
            to: "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string(),
            amount: 100u128,
            nonce: 1,
            gas_price: 1,
            gas_limit: 21000,
            signature: vec![0u8; 65],
        };
        let h0 = base.hash();
        // Changing any hashed field changes the hash.
        let mut a = base.clone();
        a.amount = 101;
        assert_ne!(a.hash(), h0);
        let mut b = base.clone();
        b.nonce = 2;
        assert_ne!(b.hash(), h0);
        let mut c = base.clone();
        c.from = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string();
        assert_ne!(c.hash(), h0);
        let mut d = base.clone();
        d.to = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_string();
        assert_ne!(d.hash(), h0);
        // gas_price/gas_limit/signature are not part of the signed hash.
        let mut e = base.clone();
        e.gas_price = 99;
        e.gas_limit = 1;
        assert_eq!(e.hash(), h0);
    }

    #[test]
    fn test_transaction_validation_valid_and_wrong_length() {
        let (sk, addr) = test_keypair_with_address();
        let mut unsigned = Transaction {
            from: addr.clone(),
            to: "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string(),
            amount: 50u128,
            nonce: 7,
            gas_price: 1,
            gas_limit: 21000,
            signature: vec![0u8; 65],
        };
        // Bad length -> invalid before any crypto.
        unsigned.signature = vec![0u8; 64];
        let v_short = unsigned.validate_signature();
        assert!(!v_short.is_valid);
        assert!(v_short.error.as_ref().unwrap().contains("length"));

        // Valid signature validates and reports the signer address.
        let signed = sign_tx(
            &Transaction {
                from: addr.clone(),
                to: "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string(),
                amount: 50u128,
                nonce: 7,
                gas_price: 1,
                gas_limit: 21000,
                signature: vec![0u8; 65],
            },
            &sk,
        );
        let v = signed.validate_signature();
        assert!(v.is_valid, "error: {:?}", v.error);
        assert_eq!(v.signer_address.as_deref(), Some(addr.as_str()));

        // Tampering with the amount invalidates the signature.
        let mut tampered = signed.clone();
        tampered.amount = 51;
        let v_tampered = tampered.validate_signature();
        assert!(!v_tampered.is_valid);
    }

    #[test]
    fn test_transaction_execution_success_transfers_and_nonces() {
        let (sk, from) = test_keypair_with_address();
        let to = "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string();
        let mut accounts = AccountManager::new();
        accounts.create_account(from.clone(), 1_000u128).unwrap();
        accounts.create_account(to.clone(), 0u128).unwrap();
        let mut processor = TransactionProcessor::new(accounts);
        let signed = sign_tx(
            &Transaction {
                from: from.clone(),
                to: to.clone(),
                amount: 100u128,
                nonce: 0,
                gas_price: 1,
                gas_limit: 21000,
                signature: vec![0u8; 65],
            },
            &sk,
        );
        let receipt = processor.execute_transaction(&signed);
        assert_eq!(receipt.status, TransactionStatus::Success);
        assert!(receipt.error.is_none());
        assert_eq!(receipt.gas_used, 21000);
        assert!(receipt.transaction_hash.starts_with("0x"));
        assert_eq!(processor.get_account_balance(&from), Some(900));
        assert_eq!(processor.get_account_balance(&to), Some(100));
        assert_eq!(processor.get_account_balance("nonexistent"), None);
        // Nonce incremented via AccountManager::execute_transfer.
        assert_eq!(processor.accounts.get_account(&from).unwrap().nonce, 1);
    }

    #[test]
    fn test_transaction_execution_insufficient_balance_fails() {
        let (sk, from) = test_keypair_with_address();
        let to = "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string();
        let mut accounts = AccountManager::new();
        accounts.create_account(from.clone(), 10u128).unwrap();
        accounts.create_account(to.clone(), 0u128).unwrap();
        let mut processor = TransactionProcessor::new(accounts);
        let signed = sign_tx(
            &Transaction {
                from: from.clone(),
                to: to.clone(),
                amount: 1_000u128,
                nonce: 0,
                gas_price: 1,
                gas_limit: 21000,
                signature: vec![0u8; 65],
            },
            &sk,
        );
        let receipt = processor.execute_transaction(&signed);
        assert_eq!(receipt.status, TransactionStatus::Failed);
        assert!(receipt.error.as_ref().unwrap().contains("Insufficient"));
        assert_eq!(receipt.gas_used, 21000);
        // Balances unchanged on failure.
        assert_eq!(processor.get_account_balance(&from), Some(10));
        assert_eq!(processor.get_account_balance(&to), Some(0));
    }

    #[test]
    fn test_transaction_execution_missing_sender_fails() {
        let (sk, from) = test_keypair_with_address();
        let to = "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string();
        let mut accounts = AccountManager::new();
        accounts.create_account(to.clone(), 0u128).unwrap();
        // `from` intentionally absent.
        let mut processor = TransactionProcessor::new(accounts);
        let signed = sign_tx(
            &Transaction {
                from: from.clone(),
                to: to.clone(),
                amount: 1u128,
                nonce: 0,
                gas_price: 1,
                gas_limit: 21000,
                signature: vec![0u8; 65],
            },
            &sk,
        );
        let receipt = processor.execute_transaction(&signed);
        assert_eq!(receipt.status, TransactionStatus::Failed);
        assert!(receipt.error.as_ref().unwrap().contains("not found"));
        assert_eq!(receipt.gas_used, 0);
    }

    #[test]
    fn test_transaction_execution_bad_signature_fails_with_zero_gas() {
        let (sk, _) = test_keypair_with_address();
        let (_, addr2) = test_keypair_with_address();
        let _ = addr2;
        let mut accounts = AccountManager::new();
        let from = crate::signature_recovery::derive_bitcoin_address_for_test(
            &sk.public_key(&secp256k1::Secp256k1::new()),
        );
        let to = "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string();
        accounts.create_account(from.clone(), 1_000u128).unwrap();
        accounts.create_account(to.clone(), 0u128).unwrap();
        let mut processor = TransactionProcessor::new(accounts);
        let bad = Transaction {
            from: from.clone(),
            to: to.clone(),
            amount: 1u128,
            nonce: 0,
            gas_price: 1,
            gas_limit: 21000,
            signature: vec![0u8; 65],
        };
        let receipt = processor.execute_transaction(&bad);
        assert_eq!(receipt.status, TransactionStatus::Failed);
        assert_eq!(receipt.gas_used, 0);
        assert!(receipt.error.is_some());
    }

    #[test]
    fn test_transaction_execute_block_batch() {
        let (sk, from) = test_keypair_with_address();
        let to = "1FP5gk4z7mDdSb3m3YvUwFb1BDUvcLYe1F".to_string();
        let mut accounts = AccountManager::new();
        accounts.create_account(from.clone(), 1_000u128).unwrap();
        accounts.create_account(to.clone(), 0u128).unwrap();
        let mut processor = TransactionProcessor::new(accounts);
        let tx1 = sign_tx(
            &Transaction {
                from: from.clone(),
                to: to.clone(),
                amount: 10u128,
                nonce: 0,
                gas_price: 1,
                gas_limit: 21000,
                signature: vec![0u8; 65],
            },
            &sk,
        );
        let tx2 = sign_tx(
            &Transaction {
                from: from.clone(),
                to: to.clone(),
                amount: 20u128,
                nonce: 1,
                gas_price: 1,
                gas_limit: 21000,
                signature: vec![0u8; 65],
            },
            &sk,
        );
        let bad = Transaction {
            from: from.clone(),
            to: to.clone(),
            amount: 5u128,
            nonce: 2,
            gas_price: 1,
            gas_limit: 21000,
            signature: vec![0u8; 65],
        };
        let receipts = processor.execute_block(vec![tx1, tx2, bad]);
        assert_eq!(receipts.len(), 3);
        assert_eq!(receipts[0].status, TransactionStatus::Success);
        assert_eq!(receipts[1].status, TransactionStatus::Success);
        assert_eq!(receipts[2].status, TransactionStatus::Failed);
        assert_eq!(processor.get_account_balance(&from), Some(970));
        assert_eq!(processor.get_account_balance(&to), Some(30));
        // Empty block is a no-op.
        assert!(processor.execute_block(vec![]).is_empty());
    }
}
