//! Convert aggregated UTXO balances into nearcore-compatible genesis format
//!
//! nearcore has very specific requirements for its genesis JSON. This module
//! produces a single genesis.json file (with embedded records) that passes
//! nearcore's genesis validation.

use crate::YOCTO_PER_SATOSHI;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bitcoin::{Address, AddressType, Network};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::str::FromStr;
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

// ============================================================================
// nearcore-compatible genesis types
// ============================================================================

/// Complete genesis file structure matching nearcore's expected format.
/// All fields are at the top level (GenesisConfig fields + records).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Genesis {
    pub protocol_version: u32,
    pub genesis_time: String,
    pub chain_id: String,
    pub genesis_height: u64,
    pub num_block_producer_seats: u64,
    pub dynamic_resharding: bool,
    pub protocol_upgrade_stake_threshold: [i32; 2],
    pub epoch_length: u64,
    pub gas_limit: u64,
    pub min_gas_price: String,
    pub max_gas_price: String,
    pub block_producer_kickout_threshold: u8,
    pub chunk_producer_kickout_threshold: u8,
    pub chunk_validator_only_kickout_threshold: u8,
    pub target_validator_mandates_per_shard: u64,
    pub online_min_threshold: [i32; 2],
    pub online_max_threshold: [i32; 2],
    pub gas_price_adjustment_rate: [i32; 2],
    pub validators: Vec<ValidatorInfo>,
    pub transaction_validity_period: u64,
    pub protocol_reward_rate: [i32; 2],
    pub max_inflation_rate: [i32; 2],
    pub total_supply: String,
    pub num_blocks_per_year: u64,
    pub protocol_treasury_account: String,
    pub fishermen_threshold: String,
    pub minimum_stake_divisor: u64,
    pub shard_layout: ShardLayout,
    pub minimum_validators_per_shard: u64,
    pub max_kickout_stake_perc: u8,
    pub minimum_stake_ratio: [i32; 2],
    pub use_production_config: bool,
    pub records: Vec<StateRecord>,
}

/// Validator entry in genesis (matches nearcore's AccountInfo)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorInfo {
    pub account_id: String,
    pub public_key: String,
    pub amount: String,
}

/// Shard layout — using V0 for simplicity (single shard)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ShardLayout {
    V0 { num_shards: u64, version: u64 },
}

/// State record — nearcore uses externally-tagged enum
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StateRecord {
    Account {
        account_id: String,
        account: AccountData,
    },
    AccessKey {
        account_id: String,
        public_key: String,
        access_key: AccessKeyData,
    },
    Data {
        account_id: String,
        data_key: String,
        value: String,
    },
}

/// Account data matching nearcore's SerdeAccount
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountData {
    pub amount: String,
    pub locked: String,
    pub code_hash: String,
    pub storage_usage: u64,
    #[serde(default = "default_account_version")]
    pub version: String,
}

fn default_account_version() -> String {
    "V1".to_string()
}

/// Access key data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessKeyData {
    pub nonce: u64,
    pub permission: AccessKeyPermission,
}

/// Access key permission — "FullAccess" or FunctionCall object
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccessKeyPermission {
    FullAccess(String),
}

/// No-code hash: 32 zero bytes encoded as base58
const NO_CODE_HASH: &str = "11111111111111111111111111111111";
const PATOSHI_RECORD_DATA_KEY: &[u8] = b"bitinfinity:patoshi:v2";
const PATOSHI_DOMAIN_TAG: &[u8] = b"bitinfinity:patoshi:genesis-domain:v2\0";
const PATOSHI_INDEX_DATA_KEY: &[u8] = b"bitinfinity:patoshi:index:v1";

#[derive(Debug, Clone, BorshDeserialize, BorshSerialize)]
struct PatoshiRecord {
    genesis_balance: u128,
    domain: [u8; 32],
    unlock_at_ns: u64,
    next_nonce: u64,
}

// ============================================================================
// Builder
// ============================================================================

pub struct GenesisBuilder {
    chain_id: String,
    output_dir: std::path::PathBuf,
    genesis_time: Option<String>,
}

/// Configuration for the validator that will produce blocks
pub struct ValidatorConfig {
    pub account_id: String,
    pub public_key_ed25519: String,
    pub stake_yocto: u128,
    /// Extra free balance for the validator account (for gas, etc.)
    pub balance_yocto: u128,
}

fn genesis_timestamp(time: OffsetDateTime) -> Result<String, Box<dyn std::error::Error>> {
    let utc = time
        .checked_to_offset(UtcOffset::UTC)
        .ok_or("Genesis time is outside the UTC date range")?
        .replace_nanosecond(0)?;
    Ok(utc.format(&Rfc3339)?)
}

impl GenesisBuilder {
    pub fn new(chain_id: String, output_dir: std::path::PathBuf) -> Self {
        GenesisBuilder {
            chain_id,
            output_dir,
            genesis_time: None,
        }
    }

    pub fn with_genesis_time(
        mut self,
        genesis_time: Option<String>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        if let Some(raw) = genesis_time {
            let parsed = OffsetDateTime::parse(&raw, &Rfc3339)
                .map_err(|e| format!("Invalid --genesis-time (RFC3339 required): {}", e))?;
            let mut canonical = genesis_timestamp(parsed)?;
            // The time crate maps a leap second to 59.999999999. Keep the RFC 3339
            // second when serializing so existing genesis timestamps hash identically.
            if raw.get(17..19) == Some("60") {
                canonical.replace_range(17..19, "60");
            }
            self.genesis_time = Some(canonical);
        }
        Ok(self)
    }

    /// Build a complete nearcore-compatible genesis.json from UTXO data + validator config.
    pub fn build(
        &self,
        utxo_map: &BTreeMap<String, u64>,
        validator: &ValidatorConfig,
        patoshi_addresses: &HashSet<String>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let canonical_validator_address = Address::from_str(&validator.account_id)
            .ok()
            .and_then(|address| address.require_network(Network::Bitcoin).ok())
            .map(|address| address.to_string());
        if utxo_map.contains_key(&validator.account_id)
            || canonical_validator_address.is_some_and(|address| utxo_map.contains_key(&address))
        {
            return Err("Validator account collides with a Bitcoin snapshot address".into());
        }

        let mut records = Vec::new();
        let mut total_supply: u128 = 0;

        // 1. Add validator account (uses ed25519 key, has stake)
        let validator_amount = validator.balance_yocto;
        let validator_locked = validator.stake_yocto;
        let validator_total = validator_amount
            .checked_add(validator_locked)
            .ok_or("Validator amount+locked overflow in genesis builder")?;
        total_supply = total_supply
            .checked_add(validator_total)
            .ok_or("Total supply overflow in genesis builder")?;

        records.push(StateRecord::Account {
            account_id: validator.account_id.clone(),
            account: AccountData {
                amount: validator_amount.to_string(),
                locked: validator_locked.to_string(),
                code_hash: NO_CODE_HASH.to_string(),
                storage_usage: 0,
                version: "V1".to_string(),
            },
        });
        records.push(StateRecord::AccessKey {
            account_id: validator.account_id.clone(),
            public_key: validator.public_key_ed25519.clone(),
            access_key: AccessKeyData {
                nonce: 0,
                permission: AccessKeyPermission::FullAccess("FullAccess".to_string()),
            },
        });

        // 2. Add protocol treasury account if different from validator
        let treasury_account = "near".to_string();
        if treasury_account != validator.account_id {
            let treasury_balance: u128 = 1_000_000_000_000_000_000_000_000; // 1 BIT
            total_supply = total_supply
                .checked_add(treasury_balance)
                .ok_or("Total supply overflow adding treasury")?;

            records.push(StateRecord::Account {
                account_id: treasury_account.clone(),
                account: AccountData {
                    amount: treasury_balance.to_string(),
                    locked: "0".to_string(),
                    code_hash: NO_CODE_HASH.to_string(),
                    storage_usage: 0,
                    version: "V1".to_string(),
                },
            });
        }

        // 3. Add all Bitcoin address accounts from UTXO data.
        // Keep canonical address casing so account IDs match real Bitcoin addresses.
        let mut patoshi_registry = Vec::new();
        for (addr, satoshis) in utxo_map {
            if addr == &treasury_account {
                return Err("Treasury account collides with a Bitcoin snapshot address".into());
            }

            let yocto = u128::from(*satoshis) * YOCTO_PER_SATOSHI;
            if *satoshis != 0 && patoshi_addresses.contains(addr) {
                let supports_owner_proof = Address::from_str(addr)
                    .and_then(|address| address.require_network(Network::Bitcoin))
                    .is_ok_and(|address| {
                        matches!(
                            address.address_type(),
                            Some(AddressType::P2pkh | AddressType::P2wpkh)
                        ) && address.to_string() == *addr
                    });
                if !supports_owner_proof {
                    return Err(format!(
                        "Funded Patoshi CSV address {addr} must be canonical mainnet P2PKH or P2WPKH for v89 owner proofs"
                    ).into());
                }
                patoshi_registry.push((addr, yocto));
            }
            total_supply = total_supply
                .checked_add(yocto)
                .ok_or("Total supply overflow")?;

            records.push(StateRecord::Account {
                account_id: addr.clone(),
                account: AccountData {
                    amount: yocto.to_string(),
                    locked: "0".to_string(),
                    code_hash: NO_CODE_HASH.to_string(),
                    storage_usage: 0,
                    version: "V1".to_string(),
                },
            });
            // No AccessKey records for Bitcoin accounts — auto-registered on first tx.
        }

        // 4. Write Patoshi lock records + global Patoshi index as protocol-level contract data.
        let patoshi_start = records.len();
        if !patoshi_registry.is_empty() {
            let key_b64 = BASE64_STANDARD.encode(PATOSHI_RECORD_DATA_KEY);
            let mut patoshi_accounts = Vec::with_capacity(patoshi_registry.len());
            for &(account_id, genesis_balance) in &patoshi_registry {
                patoshi_accounts.push(account_id.clone());
                let value = PatoshiRecord {
                    genesis_balance,
                    domain: [0; 32],
                    unlock_at_ns: 0,
                    next_nonce: 0,
                };
                let value_b64 = BASE64_STANDARD.encode(borsh::to_vec(&value)?);
                records.push(StateRecord::Data {
                    account_id: account_id.clone(),
                    data_key: key_b64.clone(),
                    value: value_b64,
                });
            }

            // The runtime uses this index to perform epoch sweeps without full trie scans.
            let index_key_b64 = BASE64_STANDARD.encode(PATOSHI_INDEX_DATA_KEY);
            let index_value_b64 = BASE64_STANDARD.encode(borsh::to_vec(&patoshi_accounts)?);
            records.push(StateRecord::Data {
                account_id: treasury_account.clone(),
                data_key: index_key_b64,
                value: index_value_b64,
            });
        }

        // 5. Build the complete genesis
        let mut genesis = Genesis {
            protocol_version: if patoshi_registry.is_empty() { 88 } else { 89 },
            genesis_time: match &self.genesis_time {
                Some(time) => time.clone(),
                None => genesis_timestamp(OffsetDateTime::now_utc())?,
            },
            chain_id: self.chain_id.clone(),
            genesis_height: 0,
            num_block_producer_seats: 1,
            dynamic_resharding: false,
            protocol_upgrade_stake_threshold: [4, 5],
            epoch_length: 500,
            gas_limit: 1_000_000_000_000_000,
            min_gas_price: "100000000".to_string(),
            max_gas_price: "10000000000000000000000".to_string(),
            block_producer_kickout_threshold: 90,
            chunk_producer_kickout_threshold: 90,
            chunk_validator_only_kickout_threshold: 80,
            target_validator_mandates_per_shard: 68,
            online_min_threshold: [9, 10],
            online_max_threshold: [99, 100],
            gas_price_adjustment_rate: [1, 100],
            validators: vec![ValidatorInfo {
                account_id: validator.account_id.clone(),
                public_key: validator.public_key_ed25519.clone(),
                amount: validator.stake_yocto.to_string(),
            }],
            transaction_validity_period: 100,
            protocol_reward_rate: [0, 1],
            max_inflation_rate: [0, 1],
            total_supply: total_supply.to_string(),
            num_blocks_per_year: 31_536_000,
            protocol_treasury_account: treasury_account,
            fishermen_threshold: "10000000000000000000000000".to_string(),
            minimum_stake_divisor: 10,
            shard_layout: ShardLayout::V0 {
                num_shards: 1,
                version: 0,
            },
            minimum_validators_per_shard: 1,
            max_kickout_stake_perc: 100,
            minimum_stake_ratio: [1, 6250],
            use_production_config: false,
            records,
        };

        if !patoshi_registry.is_empty() {
            // Hash the whole manifest with the lock domains zeroed to avoid a circular hash.
            let mut hasher = Sha256::new();
            hasher.update(PATOSHI_DOMAIN_TAG);
            serde_json::to_writer(&mut hasher, &genesis)?;
            let domain = hasher.finalize().into();

            for record in
                &mut genesis.records[patoshi_start..patoshi_start + patoshi_registry.len()]
            {
                if let StateRecord::Data { value, .. } = record {
                    let mut lock =
                        PatoshiRecord::try_from_slice(&BASE64_STANDARD.decode(&*value)?)?;
                    lock.domain = domain;
                    *value = BASE64_STANDARD.encode(borsh::to_vec(&lock)?);
                }
            }
        }

        fs::create_dir_all(&self.output_dir)?;
        let genesis_path = self.output_dir.join("genesis.json");
        let genesis_json = serde_json::to_string_pretty(&genesis)?;
        fs::write(&genesis_path, &genesis_json)?;
        println!("✓ Wrote genesis to {}", genesis_path.display());
        println!("  Chain ID: {}", self.chain_id);
        println!("  Total supply: {} yoctoBIT", total_supply);
        println!(
            "  Validator: {} (stake: {} yoctoBIT)",
            validator.account_id, validator.stake_yocto
        );
        println!("  Bitcoin address accounts: {}", utxo_map.len());
        println!("  Patoshi locked accounts: {}", patoshi_registry.len());

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_genesis_time_preserves_offset_and_leap_second_inputs() {
        for (input, expected) in [
            ("2026-01-01T01:00:00.123+01:00", "2026-01-01T00:00:00Z"),
            ("2017-01-01T00:59:60+01:00", "2016-12-31T23:59:60Z"),
        ] {
            let builder = GenesisBuilder::new(String::new(), Default::default())
                .with_genesis_time(Some(input.to_owned()))
                .unwrap();
            assert_eq!(builder.genesis_time.as_deref(), Some(expected));
        }
    }

    fn test_validator() -> ValidatorConfig {
        ValidatorConfig {
            account_id: "validator.bitinfinity".to_string(),
            public_key_ed25519: "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp".to_string(),
            stake_yocto: 50_000_000_000_000_000_000_000_000_000_000, // 50,000 BIT
            balance_yocto: 1_000_000_000_000_000_000_000_000_000_000, // 1,000,000 BIT
        }
    }

    #[test]
    fn test_genesis_builder_produces_valid_format() -> Result<(), Box<dyn std::error::Error>> {
        let temp_dir = std::path::PathBuf::from("/tmp/test_genesis_nearcore");
        let _ = fs::remove_dir_all(&temp_dir);

        let builder = GenesisBuilder::new("bitinfinity-testnet".to_string(), temp_dir.clone());

        let mut utxos = BTreeMap::new();
        utxos.insert(
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string(),
            5_000_000_000,
        );
        utxos.insert(
            "3J98t1WpEZ73CNmYviecrnyiWrnqRhWNLy".to_string(),
            1_000_000_000,
        );

        builder.build(&utxos, &test_validator(), &HashSet::new())?;

        let genesis_path = temp_dir.join("genesis.json");
        assert!(genesis_path.exists());

        let content = fs::read_to_string(&genesis_path)?;
        let genesis: Genesis = serde_json::from_str(&content)?;

        assert_eq!(genesis.chain_id, "bitinfinity-testnet");
        assert_eq!(genesis.protocol_version, 88);
        assert_eq!(genesis.genesis_height, 0);
        assert_eq!(genesis.epoch_length, 500);
        assert_eq!(genesis.validators.len(), 1);
        assert_eq!(genesis.validators[0].account_id, "validator.bitinfinity");

        // validator account + validator access key + treasury + 2 BTC accounts = 5 records
        assert_eq!(genesis.records.len(), 5);

        // Verify total_supply matches sum of all account (amount + locked)
        let mut computed_total: u128 = 0;
        for record in &genesis.records {
            if let StateRecord::Account { account, .. } = record {
                computed_total += account.amount.parse::<u128>().unwrap();
                computed_total += account.locked.parse::<u128>().unwrap();
            }
        }
        assert_eq!(genesis.total_supply, computed_total.to_string());

        // Verify validator locked matches validators[].amount
        let validator_record = genesis.records.iter().find(|r| {
            matches!(r, StateRecord::Account { account_id, .. } if account_id == "validator.bitinfinity")
        });
        if let Some(StateRecord::Account { account, .. }) = validator_record {
            assert_eq!(account.locked, genesis.validators[0].amount);
        } else {
            panic!("Validator account record not found");
        }

        // No AccessKey records for Bitcoin addresses
        let btc_access_keys: Vec<_> = genesis.records.iter().filter(|r| {
            matches!(r, StateRecord::AccessKey { account_id, .. }
                if account_id.starts_with('1') || account_id.starts_with('3') || account_id.starts_with("bc1"))
        }).collect();
        assert_eq!(btc_access_keys.len(), 0);

        fs::remove_dir_all(&temp_dir)?;
        Ok(())
    }

    #[test]
    fn test_total_supply_consistency() -> Result<(), Box<dyn std::error::Error>> {
        let temp_dir = std::path::PathBuf::from("/tmp/test_genesis_supply");
        let _ = fs::remove_dir_all(&temp_dir);

        let builder = GenesisBuilder::new("test-supply".to_string(), temp_dir.clone());

        let mut utxos = BTreeMap::new();
        utxos.insert(
            "1addr1xxxxxxxxxxxxxxxxxxxxxxx9Cjx9".to_string(),
            100_000_000,
        );
        utxos.insert(
            "1addr2xxxxxxxxxxxxxxxxxxxxxxx9Cjx9".to_string(),
            200_000_000,
        );
        utxos.insert("1addr3xxxxxxxxxxxxxxxxxxxxxxx9Cjx9".to_string(), 50_000_000);

        let validator = test_validator();
        builder.build(&utxos, &validator, &HashSet::new())?;

        let content = fs::read_to_string(temp_dir.join("genesis.json"))?;
        let genesis: Genesis = serde_json::from_str(&content)?;

        let validator_total = validator.balance_yocto + validator.stake_yocto;
        let treasury: u128 = 1_000_000_000_000_000_000_000_000;
        let utxo_total: u128 = (100_000_000u128 + 200_000_000 + 50_000_000) * 10u128.pow(16);
        let expected = validator_total + treasury + utxo_total;

        assert_eq!(genesis.total_supply, expected.to_string());

        fs::remove_dir_all(&temp_dir)?;
        Ok(())
    }

    #[test]
    fn test_patoshi_registry_written_as_data_record() -> Result<(), Box<dyn std::error::Error>> {
        let temp_dir = std::path::PathBuf::from("/tmp/test_genesis_patoshi_data");
        let _ = fs::remove_dir_all(&temp_dir);

        let builder = GenesisBuilder::new("test-patoshi".to_string(), temp_dir.clone());
        let mut utxos = BTreeMap::new();
        let patoshi_addr = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa".to_string();
        let sats = 42u64;
        utxos.insert(patoshi_addr.clone(), sats);

        let expected_floor = u128::from(sats) * YOCTO_PER_SATOSHI;
        let patoshi_addresses = HashSet::from([patoshi_addr.clone()]);

        builder.build(&utxos, &test_validator(), &patoshi_addresses)?;

        let content = fs::read_to_string(temp_dir.join("genesis.json"))?;
        let genesis: Genesis = serde_json::from_str(&content)?;

        let expected_key_b64 = BASE64_STANDARD.encode(PATOSHI_RECORD_DATA_KEY);
        let expected_index_key_b64 = BASE64_STANDARD.encode(PATOSHI_INDEX_DATA_KEY);
        let data_record = genesis.records.iter().find_map(|record| {
            if let StateRecord::Data {
                account_id,
                data_key,
                value,
            } = record
            {
                if account_id == &patoshi_addr && data_key == &expected_key_b64 {
                    return Some(value.clone());
                }
            }
            None
        });
        let index_record = genesis.records.iter().find_map(|record| {
            if let StateRecord::Data {
                account_id,
                data_key,
                value,
            } = record
            {
                if account_id == "near" && data_key == &expected_index_key_b64 {
                    return Some(value.clone());
                }
            }
            None
        });
        let value_b64 = data_record.expect("missing Patoshi data record");
        let value_bytes = BASE64_STANDARD.decode(value_b64)?;
        let parsed = PatoshiRecord::try_from_slice(&value_bytes)?;
        let index_value_b64 = index_record.expect("missing Patoshi index data record");
        let index_bytes = BASE64_STANDARD.decode(index_value_b64)?;
        let parsed_index: Vec<String> = BorshDeserialize::try_from_slice(&index_bytes)?;

        assert_eq!(parsed.genesis_balance, expected_floor);
        assert_eq!(genesis.protocol_version, 89);
        assert_ne!(parsed.domain, [0; 32]);
        assert_eq!(parsed.unlock_at_ns, 0);
        assert_eq!(parsed.next_nonce, 0);
        assert_eq!(parsed_index, vec![patoshi_addr]);

        fs::remove_dir_all(&temp_dir)?;
        Ok(())
    }
}
