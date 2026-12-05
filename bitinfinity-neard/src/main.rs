use clap::{Parser, Subcommand};
use near_account_id::AccountId;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

mod keys;

#[derive(Parser)]
#[command(name = "bitinfinity-neard")]
#[command(version)]
#[command(about = "Bitcoin Infinity Node - NEAR with Bitcoin addresses", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new Bitcoin Infinity node
    Init {
        /// Home directory for node data
        #[arg(long, default_value = "~/.bitinfinity")]
        home: PathBuf,

        /// Chain ID
        #[arg(long, default_value = "bitinfinity-testnet")]
        chain_id: String,

        /// Validator account ID
        #[arg(long, default_value = "validator.bitinfinity")]
        account_id: String,

        /// Path to a pre-built genesis.json (from bitinfinity-tools)
        #[arg(long = "genesis-config", alias = "genesis")]
        genesis_config: Option<PathBuf>,

        /// Path to a JSON array/object containing genesis records to merge
        #[arg(long = "genesis-records")]
        genesis_records: Option<PathBuf>,

        /// Path to the neard binary (from nearcore fork)
        #[arg(long, default_value = "neard")]
        neard_bin: String,
    },

    /// Run a Bitcoin Infinity node
    Run {
        /// Home directory for node data
        #[arg(long, default_value = "~/.bitinfinity")]
        home: PathBuf,

        /// Path to the neard binary (from nearcore fork)
        #[arg(long, default_value = "neard")]
        neard_bin: String,
    },

    /// Show node configuration
    Config {
        /// Home directory for node data
        #[arg(long, default_value = "~/.bitinfinity")]
        home: PathBuf,
    },

    /// Create a new hybrid validator key file for a scheduled rotation
    GenerateHybridValidatorKey {
        /// Validator account ID
        #[arg(long)]
        account_id: near_account_id::AccountId,
        /// New key file path (must not already exist)
        #[arg(long)]
        output: PathBuf,
    },

    /// Generate ed25519 key files for the node
    Keygen {
        /// Home directory for node data
        #[arg(long, default_value = "~/.bitinfinity")]
        home: PathBuf,

        /// Validator account ID
        #[arg(long, default_value = "validator.bitinfinity")]
        account_id: String,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Init {
            home,
            chain_id,
            account_id,
            genesis_config,
            genesis_records,
            neard_bin,
        } => {
            cmd_init(
                &expand_home(&home),
                &chain_id,
                &account_id,
                genesis_config.as_deref(),
                genesis_records.as_deref(),
                &neard_bin,
            )?;
        }

        Commands::Run { home, neard_bin } => {
            cmd_run(&expand_home(&home), &neard_bin)?;
        }

        Commands::Config { home } => {
            cmd_config(&expand_home(&home))?;
        }

        Commands::GenerateHybridValidatorKey { account_id, output } => {
            let key = keys::generate_hybrid_validator_key_file(account_id.as_ref());
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options.open(expand_home(&output))?;
            serde_json::to_writer_pretty(file, &key)?;
            println!("{}", key.public_key);
        }

        Commands::Keygen { home, account_id } => {
            cmd_keygen(&expand_home(&home), &account_id)?;
        }
    }

    Ok(())
}

// ============================================================================
// Init command
// ============================================================================

fn cmd_init(
    home: &Path,
    chain_id: &str,
    account_id: &str,
    genesis_config_path: Option<&Path>,
    genesis_records_path: Option<&Path>,
    neard_bin: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Bitcoin Infinity Node Initialization");
    println!("====================================");
    println!();

    std::fs::create_dir_all(home)?;

    ensure_neard_initialized(home, chain_id, account_id, neard_bin)?;
    sync_key_files(home, account_id)?;
    patch_config_paths(home)?;

    if let Some(src) = genesis_config_path {
        println!("Copying genesis config from {}...", src.display());
        if !src.exists() {
            return Err(format!("Genesis config not found: {}", src.display()).into());
        }
        std::fs::copy(src, home.join("genesis.json"))?;
        println!("  Wrote {}", home.join("genesis.json").display());
    }

    if let Some(records_path) = genesis_records_path {
        merge_genesis_records(home, records_path)?;
    }

    // Keep data directory explicit for parity with previous behavior.
    std::fs::create_dir_all(home.join("data"))?;

    println!();
    println!("Node initialized at {}", home.display());
    println!();
    println!("To start the node:");
    println!("  bitinfinity-neard run --home {}", home.display());
    println!();
    println!("To use custom genesis files:");
    println!(
        "  bitinfinity-neard init --home {} --genesis-config /path/to/genesis.json --genesis-records /path/to/records.json",
        home.display()
    );

    Ok(())
}

fn ensure_neard_initialized(
    home: &Path,
    chain_id: &str,
    account_id: &str,
    neard_bin: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let config_path = home.join("config.json");
    let genesis_path = home.join("genesis.json");

    if config_path.exists() && genesis_path.exists() {
        println!("  Existing config/genesis found; skipping neard init.");
        return Ok(());
    }

    println!("Running neard init to generate base config...");
    let status = Command::new(neard_bin)
        .args([
            "--home",
            home.to_str().ok_or("Invalid home path")?,
            "init",
            "--chain-id",
            chain_id,
            "--account-id",
            account_id,
        ])
        .status()?;

    if !status.success() {
        return Err(format!("neard init failed with status {status}").into());
    }

    println!("  neard init completed");
    Ok(())
}

fn sync_key_files(home: &Path, account_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let keys_dir = home.join("keys");
    std::fs::create_dir_all(&keys_dir)?;

    let root_node = home.join("node_key.json");
    let root_validator = home.join("validator_key.json");
    let key_node = keys_dir.join("node_key.json");
    let key_validator = keys_dir.join("validator_key.json");

    ensure_key_file(&root_node, &key_node, "node")?;
    ensure_key_file(&root_validator, &key_validator, account_id)?;

    Ok(())
}

fn ensure_key_file(
    root_path: &Path,
    key_path: &Path,
    account_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let write_secure = |path: &Path, data: &[u8]| -> Result<(), Box<dyn std::error::Error>> {
        #[cfg(unix)]
        {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(data)?;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            Ok(())
        }
        #[cfg(not(unix))]
        {
            std::fs::write(path, data)?;
            Ok(())
        }
    };

    if !key_path.exists() {
        if root_path.exists() {
            let data = std::fs::read(root_path)?;
            write_secure(key_path, &data)?;
        } else {
            let generated = keys::generate_key_file(account_id);
            let json = serde_json::to_string_pretty(&generated)?;
            write_secure(key_path, json.as_bytes())?;
        }
    } else {
        #[cfg(unix)]
        {
            let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
        }
    }

    // Keep root-level copies for compatibility with existing tooling.
    if !root_path.exists() {
        let data = std::fs::read(key_path)?;
        write_secure(root_path, &data)?;
    } else {
        #[cfg(unix)]
        {
            let _ = std::fs::set_permissions(root_path, std::fs::Permissions::from_mode(0o600));
        }
    }

    Ok(())
}

fn patch_config_paths(home: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let config_path = home.join("config.json");
    let mut config: Value = serde_json::from_str(&std::fs::read_to_string(&config_path)?)?;
    let Some(obj) = config.as_object_mut() else {
        return Err(format!("Invalid config format: {}", config_path.display()).into());
    };

    obj.insert(
        "validator_key_file".to_string(),
        Value::String("keys/validator_key.json".to_string()),
    );
    obj.insert(
        "node_key_file".to_string(),
        Value::String("keys/node_key.json".to_string()),
    );
    obj.insert(
        "genesis_file".to_string(),
        Value::String("genesis.json".to_string()),
    );

    // Single-validator local bootstrap must not wait for external peers.
    if let Some(consensus) = obj.get_mut("consensus").and_then(Value::as_object_mut) {
        consensus.insert("min_num_peers".to_string(), Value::from(0u64));
    }

    std::fs::write(config_path, serde_json::to_string_pretty(&config)?)?;
    Ok(())
}

fn merge_genesis_records(
    home: &Path,
    records_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("Merging genesis records from {}...", records_path.display());

    if !records_path.exists() {
        return Err(format!("Genesis records file not found: {}", records_path.display()).into());
    }

    let mut genesis: Value =
        serde_json::from_str(&std::fs::read_to_string(home.join("genesis.json"))?)?;
    let Some(genesis_obj) = genesis.as_object_mut() else {
        return Err("Invalid genesis.json: expected object".into());
    };

    let mut incoming = load_records_payload(records_path)?;
    validate_record_account_ids(&incoming)?;
    let added_supply = incoming.iter().try_fold(0u128, |acc, record| {
        let delta = account_record_supply(record)?;
        acc.checked_add(delta)
            .ok_or_else(|| "total supply overflow while merging records".to_string())
    })?;

    let final_count = {
        let records_value = genesis_obj
            .entry("records".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(records_array) = records_value.as_array_mut() else {
            return Err("Invalid genesis.json: records must be an array".into());
        };

        let added = incoming.len();
        records_array.append(&mut incoming);
        println!("  Added {} record(s)", added);
        records_array.len()
    };

    if added_supply > 0 {
        let current_total = genesis_obj
            .get("total_supply")
            .and_then(Value::as_str)
            .ok_or("Invalid genesis.json: total_supply must be a string")?
            .parse::<u128>()
            .map_err(|e| format!("Invalid genesis.json total_supply value: {e}"))?;
        let new_total = current_total
            .checked_add(added_supply)
            .ok_or("total_supply overflow while merging records")?;
        genesis_obj.insert(
            "total_supply".to_string(),
            Value::String(new_total.to_string()),
        );
        println!("  Updated total_supply: {} -> {}", current_total, new_total);
    }

    std::fs::write(
        home.join("genesis.json"),
        serde_json::to_string_pretty(&genesis)?,
    )?;

    println!("  Total records: {}", final_count);

    Ok(())
}

fn load_records_payload(path: &Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let value: Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    match value {
        Value::Array(records) => Ok(records),
        Value::Object(mut obj) => {
            let Some(records) = obj.remove("records") else {
                return Err(
                    "Invalid genesis records payload: expected array or object with records".into(),
                );
            };
            let Some(records_array) = records.as_array() else {
                return Err("Invalid genesis records payload: records must be an array".into());
            };
            Ok(records_array.clone())
        }
        _ => Err("Invalid genesis records payload: expected JSON array/object".into()),
    }
}

fn validate_record_account_ids(records: &[Value]) -> Result<(), Box<dyn std::error::Error>> {
    for (idx, record) in records.iter().enumerate() {
        match extract_record_account_id(record) {
            Some(account_id) => {
                AccountId::validate(account_id).map_err(|e| {
                    format!("Invalid account_id at record {idx}: {account_id} ({e})")
                })?;
            }
            None => {
                // SECURITY: fail closed on unknown record shapes instead of silently skipping
                return Err(format!(
                    "Unknown record shape at index {}: missing account_id (failing closed)",
                    idx
                )
                .into());
            }
        }
    }
    Ok(())
}

fn extract_record_account_id(record: &Value) -> Option<&str> {
    let obj = record.as_object()?;

    for variant in [
        "Account",
        "AccessKey",
        "Data",
        "Contract",
        "ReceivedData",
        "GasKeyNonce",
    ] {
        if let Some(id) = obj
            .get(variant)
            .and_then(|v| v.get("account_id"))
            .and_then(Value::as_str)
        {
            return Some(id);
        }
    }

    None
}

fn account_record_supply(record: &Value) -> Result<u128, String> {
    let Some(account) = record
        .get("Account")
        .and_then(|v| v.get("account"))
        .and_then(Value::as_object)
    else {
        return Ok(0);
    };

    let amount_str = account
        .get("amount")
        .and_then(Value::as_str)
        .ok_or("Account record missing amount string")?;
    let locked_str = account
        .get("locked")
        .and_then(Value::as_str)
        .ok_or("Account record missing locked string")?;

    let amount = amount_str
        .parse::<u128>()
        .map_err(|e| format!("Invalid Account amount {amount_str}: {e}"))?;
    let locked = locked_str
        .parse::<u128>()
        .map_err(|e| format!("Invalid Account locked {locked_str}: {e}"))?;

    amount
        .checked_add(locked)
        .ok_or_else(|| "overflow computing Account amount + locked".to_string())
}

// ============================================================================
// Run command
// ============================================================================

fn cmd_run(home: &Path, neard_bin: &str) -> Result<(), Box<dyn std::error::Error>> {
    let config_path = home.join("config.json");
    if !config_path.exists() {
        return Err(format!("Missing required file: {}", config_path.display()).into());
    }

    let config: Value = serde_json::from_str(&std::fs::read_to_string(&config_path)?)?;

    let genesis_path = resolve_config_path(home, &config, "genesis_file", "genesis.json");
    let validator_key_path = resolve_config_path(
        home,
        &config,
        "validator_key_file",
        "keys/validator_key.json",
    );
    let node_key_path = resolve_config_path(home, &config, "node_key_file", "keys/node_key.json");

    for path in [&genesis_path, &validator_key_path, &node_key_path] {
        if !path.exists() {
            return Err(format!("Missing required file: {}", path.display()).into());
        }
    }

    let vk: keys::KeyFile = serde_json::from_str(&std::fs::read_to_string(&validator_key_path)?)?;

    println!("Starting Bitcoin Infinity Node");
    println!("=============================");
    println!();
    println!("  Home: {}", home.display());
    println!("  Validator: {} ({})", vk.account_id, vk.public_key);
    println!(
        "  RPC: {}",
        get_nested_str(&config, &["rpc", "addr"]).unwrap_or("disabled")
    );
    println!(
        "  Network: {}",
        get_nested_str(&config, &["network", "addr"]).unwrap_or("unknown")
    );
    println!();

    // Exec neard run, replacing this process
    let err = exec_neard(neard_bin, home);
    Err(format!("Failed to exec neard: {err}").into())
}

/// On Unix, replace the current process with neard. On other platforms, spawn.
fn exec_neard(neard_bin: &str, home: &Path) -> std::io::Error {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Command::new(neard_bin)
            .args(["--home", home.to_str().unwrap_or_default(), "run"])
            .exec()
    }
    #[cfg(not(unix))]
    {
        match Command::new(neard_bin)
            .args(["--home", home.to_str().unwrap_or_default(), "run"])
            .status()
        {
            Ok(status) => std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("neard exited with: {status}"),
            ),
            Err(e) => e,
        }
    }
}

// ============================================================================
// Config command
// ============================================================================

fn cmd_config(home: &Path) -> Result<(), Box<dyn std::error::Error>> {
    println!("Bitcoin Infinity Node Configuration");
    println!("===================================");
    println!();
    println!("Home: {}", home.display());
    println!();

    let config_path = home.join("config.json");
    if !config_path.exists() {
        println!("config.json: not found");
        return Ok(());
    }

    let config: Value = serde_json::from_str(&std::fs::read_to_string(&config_path)?)?;
    println!(
        "Network address: {}",
        get_nested_str(&config, &["network", "addr"]).unwrap_or("unknown")
    );
    println!(
        "RPC address: {}",
        get_nested_str(&config, &["rpc", "addr"]).unwrap_or("disabled")
    );

    let genesis_path = resolve_config_path(home, &config, "genesis_file", "genesis.json");
    if genesis_path.exists() {
        let genesis: Value = serde_json::from_str(&std::fs::read_to_string(&genesis_path)?)?;
        if let Some(chain_id) = genesis.get("chain_id").and_then(Value::as_str) {
            println!("Chain ID: {}", chain_id);
        }
        if let Some(validators) = genesis.get("validators").and_then(Value::as_array) {
            println!("Validators: {}", validators.len());
            for v in validators {
                if let Some(id) = v.get("account_id").and_then(Value::as_str) {
                    println!("  - {}", id);
                }
            }
        }
        if let Some(total) = genesis.get("total_supply").and_then(Value::as_str) {
            println!("Total supply: {} yoctoBIT", total);
        }
        if let Some(records) = genesis.get("records").and_then(Value::as_array) {
            println!("Genesis records: {}", records.len());
        }
    } else {
        println!("genesis.json: not found ({})", genesis_path.display());
    }

    let validator_key_path = resolve_config_path(
        home,
        &config,
        "validator_key_file",
        "keys/validator_key.json",
    );
    if validator_key_path.exists() {
        let vk: keys::KeyFile =
            serde_json::from_str(&std::fs::read_to_string(&validator_key_path)?)?;
        println!("Validator account: {}", vk.account_id);
        println!("Validator key: {}", vk.public_key);
    }

    let node_key_path = resolve_config_path(home, &config, "node_key_file", "keys/node_key.json");
    if node_key_path.exists() {
        let nk: keys::KeyFile = serde_json::from_str(&std::fs::read_to_string(&node_key_path)?)?;
        println!("Node key: {}", nk.public_key);
    }

    Ok(())
}

// ============================================================================
// Keygen command
// ============================================================================

fn cmd_keygen(home: &Path, account_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let keys_dir = home.join("keys");
    std::fs::create_dir_all(&keys_dir)?;

    println!("Generating keys for Bitcoin Infinity node");
    println!();

    let node_key = keys::generate_key_file("node");
    let node_key_path = keys_dir.join("node_key.json");
    std::fs::write(&node_key_path, serde_json::to_string_pretty(&node_key)?)?;
    // Compatibility copy for tools expecting root-level key files.
    std::fs::write(
        home.join("node_key.json"),
        serde_json::to_string_pretty(&node_key)?,
    )?;
    println!("Node key: {}", node_key.public_key);
    println!("  Wrote {}", node_key_path.display());

    let validator_key = keys::generate_key_file(account_id);
    let vk_path = keys_dir.join("validator_key.json");
    std::fs::write(&vk_path, serde_json::to_string_pretty(&validator_key)?)?;
    std::fs::write(
        home.join("validator_key.json"),
        serde_json::to_string_pretty(&validator_key)?,
    )?;
    println!("Validator key: {}", validator_key.public_key);
    println!("  Account: {}", account_id);
    println!("  Wrote {}", vk_path.display());

    Ok(())
}

fn resolve_config_path(home: &Path, config: &Value, key: &str, default_rel: &str) -> PathBuf {
    let configured = config
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or(default_rel);
    let configured_path = PathBuf::from(configured);
    if configured_path.is_absolute() {
        configured_path
    } else {
        home.join(configured_path)
    }
}

fn get_nested_str<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut current = value;
    for key in path {
        current = current.get(*key)?;
    }
    current.as_str()
}

/// Expand ~ to home directory
fn expand_home(path: &Path) -> PathBuf {
    if path.starts_with("~") {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let path_str = path.to_string_lossy();
        let expanded = path_str.replacen('~', &home, 1);
        PathBuf::from(expanded)
    } else {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_record_account_id() {
        let account = serde_json::json!({
            "Account": {
                "account_id": "validator.bitinfinity",
                "account": {
                    "amount": "1",
                    "locked": "0",
                    "code_hash": "11111111111111111111111111111111",
                    "storage_usage": 0
                }
            }
        });
        let access_key = serde_json::json!({
            "AccessKey": {
                "account_id": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                "public_key": "ed25519:11111111111111111111111111111111",
                "access_key": { "nonce": 0, "permission": "FullAccess" }
            }
        });

        assert_eq!(
            extract_record_account_id(&account),
            Some("validator.bitinfinity")
        );
        assert_eq!(
            extract_record_account_id(&access_key),
            Some("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        );
    }

    #[test]
    fn test_load_records_payload_from_array_and_object() {
        let records = vec![serde_json::json!({
            "Account": {
                "account_id": "near",
                "account": {
                    "amount": "1",
                    "locked": "0",
                    "code_hash": "11111111111111111111111111111111",
                    "storage_usage": 0
                }
            }
        })];

        let arr = Value::Array(records.clone());
        let obj = serde_json::json!({"records": records});

        let arr_path = std::path::PathBuf::from(format!(
            "/tmp/bitinfinity-records-array-{}.json",
            std::process::id()
        ));
        let obj_path = std::path::PathBuf::from(format!(
            "/tmp/bitinfinity-records-obj-{}.json",
            std::process::id()
        ));

        std::fs::write(&arr_path, serde_json::to_string(&arr).unwrap()).unwrap();
        std::fs::write(&obj_path, serde_json::to_string(&obj).unwrap()).unwrap();

        let from_arr = load_records_payload(&arr_path).unwrap();
        let from_obj = load_records_payload(&obj_path).unwrap();

        assert_eq!(from_arr.len(), 1);
        assert_eq!(from_obj.len(), 1);

        let _ = std::fs::remove_file(arr_path);
        let _ = std::fs::remove_file(obj_path);
    }

    #[test]
    fn test_validate_record_account_ids_accepts_bitcoin_and_near() {
        let records = vec![
            serde_json::json!({
                "Account": {
                    "account_id": "near",
                    "account": {
                        "amount": "1",
                        "locked": "0",
                        "code_hash": "11111111111111111111111111111111",
                        "storage_usage": 0
                    }
                }
            }),
            serde_json::json!({
                "Account": {
                    "account_id": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                    "account": {
                        "amount": "1",
                        "locked": "0",
                        "code_hash": "11111111111111111111111111111111",
                        "storage_usage": 0
                    }
                }
            }),
        ];

        validate_record_account_ids(&records).unwrap();
    }

    fn tmp_dir(suffix: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "bitinfinity-test-{}-{}-{}",
            std::process::id(),
            suffix,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn account_record(account_id: &str, amount: &str, locked: &str) -> Value {
        serde_json::json!({
            "Account": {
                "account_id": account_id,
                "account": {
                    "amount": amount,
                    "locked": locked,
                    "code_hash": "11111111111111111111111111111111",
                    "storage_usage": 0
                }
            }
        })
    }

    #[test]
    fn test_extract_record_account_id_all_variants() {
        let cases: Vec<(Value, &str)> = vec![
            (
                serde_json::json!({"Account": {"account_id": "a.near"}}),
                "a.near",
            ),
            (
                serde_json::json!({"AccessKey": {"account_id": "b.near"}}),
                "b.near",
            ),
            (
                serde_json::json!({"Data": {"account_id": "c.near"}}),
                "c.near",
            ),
            (
                serde_json::json!({"Contract": {"account_id": "d.near"}}),
                "d.near",
            ),
            (
                serde_json::json!({"ReceivedData": {"account_id": "e.near"}}),
                "e.near",
            ),
            (
                serde_json::json!({"GasKeyNonce": {"account_id": "f.near"}}),
                "f.near",
            ),
        ];
        for (record, expected) in &cases {
            assert_eq!(
                extract_record_account_id(record),
                Some(*expected),
                "record: {record}"
            );
        }
        // Unknown variant, missing field, non-object shapes -> None (fail-closed upstream).
        assert_eq!(
            extract_record_account_id(&serde_json::json!({"Foo": {"account_id": "x.near"}})),
            None
        );
        assert_eq!(
            extract_record_account_id(&serde_json::json!({"Account": {"other": 1}})),
            None
        );
        assert_eq!(extract_record_account_id(&serde_json::json!({})), None);
        assert_eq!(extract_record_account_id(&serde_json::json!([])), None);
        assert_eq!(
            extract_record_account_id(&serde_json::json!("not-an-object")),
            None
        );
        assert_eq!(
            extract_record_account_id(&serde_json::json!({"Account": {"account_id": 123}})),
            None,
            "non-string account_id yields None"
        );
    }

    #[test]
    fn test_validate_record_account_ids_fail_closed() {
        // Unknown shape must error, not be silently skipped.
        let unknown = vec![serde_json::json!({"FutureVariant": {"account_id": "x.near"}})];
        let err = validate_record_account_ids(&unknown).unwrap_err();
        assert!(
            err.to_string().contains("Unknown record shape"),
            "got: {err}"
        );

        let empty_obj = vec![serde_json::json!({})];
        assert!(validate_record_account_ids(&empty_obj)
            .unwrap_err()
            .to_string()
            .contains("Unknown record shape"));

        let non_obj = vec![serde_json::json!(42)];
        assert!(validate_record_account_ids(&non_obj).is_err());

        // Invalid account ID surfaces the validation error.
        let invalid = vec![account_record("INVALID ID WITH SPACES!", "1", "0")];
        let err = validate_record_account_ids(&invalid).unwrap_err();
        assert!(err.to_string().contains("Invalid account_id"), "got: {err}");

        // Empty input is valid (nothing to validate).
        assert!(validate_record_account_ids(&[]).is_ok());

        // One bad record among good ones still fails closed.
        let mixed = vec![
            account_record("good.near", "1", "0"),
            serde_json::json!({"Nope": {}}),
        ];
        assert!(validate_record_account_ids(&mixed).is_err());
    }

    #[test]
    fn test_account_record_supply_success_and_zero() {
        // Account: amount + locked.
        assert_eq!(
            account_record_supply(&account_record("x.near", "100", "23")).unwrap(),
            123
        );
        assert_eq!(
            account_record_supply(&account_record("x.near", "0", "0")).unwrap(),
            0
        );

        // Non-Account records contribute zero supply.
        assert_eq!(
            account_record_supply(&serde_json::json!({"AccessKey": {"account_id": "x.near"}}))
                .unwrap(),
            0
        );
        assert_eq!(
            account_record_supply(&serde_json::json!({"Data": {"account_id": "x.near"}})).unwrap(),
            0
        );
        assert_eq!(account_record_supply(&serde_json::json!({})).unwrap(), 0);
    }

    #[test]
    fn test_account_record_supply_errors_and_overflow() {
        let missing_amount = serde_json::json!({
            "Account": {"account": {"locked": "0"}}
        });
        assert_eq!(
            account_record_supply(&missing_amount).unwrap_err(),
            "Account record missing amount string"
        );
        let missing_locked = serde_json::json!({
            "Account": {"account": {"amount": "5"}}
        });
        assert_eq!(
            account_record_supply(&missing_locked).unwrap_err(),
            "Account record missing locked string"
        );
        let non_string_amount = serde_json::json!({
            "Account": {"account": {"amount": 5, "locked": "0"}}
        });
        assert_eq!(
            account_record_supply(&non_string_amount).unwrap_err(),
            "Account record missing amount string"
        );
        let bad_amount = account_record("x.near", "not-a-number", "0");
        assert!(account_record_supply(&bad_amount)
            .unwrap_err()
            .contains("Invalid Account amount"));
        let bad_locked = account_record("x.near", "10", "oops");
        assert!(account_record_supply(&bad_locked)
            .unwrap_err()
            .contains("Invalid Account locked"));
        // amount + locked overflow.
        let overflow = account_record("x.near", &u128::MAX.to_string(), "1");
        assert_eq!(
            account_record_supply(&overflow).unwrap_err(),
            "overflow computing Account amount + locked"
        );
        // Non-object Account payloads are treated as non-Account (zero).
        let weird = serde_json::json!({"Account": "oops"});
        assert_eq!(account_record_supply(&weird).unwrap(), 0);
    }

    #[test]
    fn test_load_records_payload_error_paths() {
        let dir = tmp_dir("badpayload");
        let path = dir.join("records.json");
        // Invalid JSON.
        std::fs::write(&path, "{ not json").unwrap();
        assert!(load_records_payload(&path).is_err());
        // Top-level string.
        std::fs::write(&path, "\"hello\"").unwrap();
        assert!(load_records_payload(&path)
            .unwrap_err()
            .to_string()
            .contains("expected JSON array/object"));
        // Object without records key.
        std::fs::write(&path, r#"{"other": []}"#).unwrap();
        assert!(load_records_payload(&path)
            .unwrap_err()
            .to_string()
            .contains("expected array or object"));
        // Object with non-array records.
        std::fs::write(&path, r#"{"records": 42}"#).unwrap();
        assert!(load_records_payload(&path)
            .unwrap_err()
            .to_string()
            .contains("records must be an array"));
        // Missing file.
        assert!(load_records_payload(&dir.join("absent.json")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_genesis(home: &Path, total_supply: &str, records: Vec<Value>) {
        let genesis = serde_json::json!({
            "chain_id": "bitinfinity-testnet",
            "total_supply": total_supply,
            "records": records,
            "validators": []
        });
        std::fs::write(
            home.join("genesis.json"),
            serde_json::to_string_pretty(&genesis).unwrap(),
        )
        .unwrap();
    }

    fn read_genesis(home: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(home.join("genesis.json")).unwrap()).unwrap()
    }

    #[test]
    fn test_merge_genesis_records_success_updates_supply() {
        let home = tmp_dir("merge-ok");
        let records_path = home.join("incoming.json");
        write_genesis(
            &home,
            "1000",
            vec![account_record("existing.near", "1000", "0")],
        );
        std::fs::write(
            &records_path,
            serde_json::to_string(&[account_record("new.near", "300", "50")]).unwrap(),
        )
        .unwrap();
        merge_genesis_records(&home, &records_path).unwrap();
        let merged = read_genesis(&home);
        assert_eq!(merged["records"].as_array().unwrap().len(), 2);
        assert_eq!(merged["total_supply"].as_str().unwrap(), "1350");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_merge_genesis_records_object_payload_and_zero_supply() {
        let home = tmp_dir("merge-obj");
        let records_path = home.join("incoming.json");
        write_genesis(&home, "500", vec![]);
        // Object payload with non-Account record (zero supply -> total unchanged).
        let payload = serde_json::json!({"records": [
            serde_json::json!({"Data": {"account_id": "d.near", "data": "aGk="}})
        ]});
        std::fs::write(&records_path, serde_json::to_string(&payload).unwrap()).unwrap();
        merge_genesis_records(&home, &records_path).unwrap();
        let merged = read_genesis(&home);
        assert_eq!(merged["records"].as_array().unwrap().len(), 1);
        assert_eq!(merged["total_supply"].as_str().unwrap(), "500");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_merge_genesis_records_checked_add_overflow_total_supply() {
        let home = tmp_dir("merge-overflow-total");
        let records_path = home.join("incoming.json");
        // Existing total near MAX + incoming 1 would overflow.
        write_genesis(&home, &u128::MAX.to_string(), vec![]);
        std::fs::write(
            &records_path,
            serde_json::to_string(&[account_record("new.near", "1", "0")]).unwrap(),
        )
        .unwrap();
        let err = merge_genesis_records(&home, &records_path).unwrap_err();
        assert!(err.to_string().contains("overflow"), "got: {err}");
        // Genesis file must not have been overwritten with a wrapped value.
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_merge_genesis_records_checked_add_overflow_added_supply() {
        let home = tmp_dir("merge-overflow-fold");
        let records_path = home.join("incoming.json");
        write_genesis(&home, "0", vec![]);
        let max = u128::MAX.to_string();
        std::fs::write(
            &records_path,
            serde_json::to_string(&[
                account_record("a.near", &max, "0"),
                account_record("b.near", "1", "0"),
            ])
            .unwrap(),
        )
        .unwrap();
        let err = merge_genesis_records(&home, &records_path).unwrap_err();
        assert!(err.to_string().contains("overflow"), "got: {err}");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_merge_genesis_records_rejects_missing_file_and_bad_genesis() {
        let home = tmp_dir("merge-err");
        // Missing records file.
        assert!(merge_genesis_records(&home, &home.join("absent.json"))
            .unwrap_err()
            .to_string()
            .contains("not found"));
        // Missing genesis.json.
        let records_path = home.join("r.json");
        std::fs::write(
            &records_path,
            serde_json::to_string(&[account_record("x.near", "1", "0")]).unwrap(),
        )
        .unwrap();
        assert!(merge_genesis_records(&home, &records_path).is_err());
        // Genesis that is not an object.
        std::fs::write(home.join("genesis.json"), "[]").unwrap();
        assert!(merge_genesis_records(&home, &records_path)
            .unwrap_err()
            .to_string()
            .contains("expected object"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    fn file_mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn test_ensure_key_file_creates_secure_0600_files() {
        let home = tmp_dir("ensure-secure");
        let root_node = home.join("node_key.json");
        let root_validator = home.join("validator_key.json");
        let keys_dir = home.join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        let key_node = keys_dir.join("node_key.json");
        let key_validator = keys_dir.join("validator_key.json");

        ensure_key_file(&root_node, &key_node, "node").unwrap();
        ensure_key_file(&root_validator, &key_validator, "validator.bitinfinity").unwrap();

        for p in [&root_node, &root_validator, &key_node, &key_validator] {
            assert!(p.exists(), "missing {}", p.display());
            assert_eq!(file_mode(p), 0o600, "mode of {}", p.display());
        }
        // Contents parse as KeyFile with the requested account IDs.
        let node: keys::KeyFile =
            serde_json::from_str(&std::fs::read_to_string(&key_node).unwrap()).unwrap();
        assert_eq!(node.account_id, "node");
        assert!(node.public_key.starts_with("ed25519:"));
        let vk: keys::KeyFile =
            serde_json::from_str(&std::fs::read_to_string(&key_validator).unwrap()).unwrap();
        assert_eq!(vk.account_id, "validator.bitinfinity");
        // Root copies mirror the keys-dir copies.
        assert_eq!(
            std::fs::read(&root_node).unwrap(),
            std::fs::read(&key_node).unwrap()
        );
        assert_eq!(
            std::fs::read(&root_validator).unwrap(),
            std::fs::read(&key_validator).unwrap()
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn test_ensure_key_file_repairs_perms_and_does_not_overwrite() {
        let home = tmp_dir("ensure-repair");
        let root_node = home.join("node_key.json");
        let key_node = home.join("keys").join("node_key.json");
        ensure_key_file(&root_node, &key_node, "node").unwrap();
        let original = std::fs::read(&key_node).unwrap();

        // Loosen permissions and confirm a second ensure call fixes them without
        // rotating the key.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_node, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&root_node, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(file_mode(&key_node), 0o644);

        ensure_key_file(&root_node, &key_node, "node").unwrap();
        assert_eq!(file_mode(&key_node), 0o600);
        assert_eq!(file_mode(&root_node), 0o600);
        assert_eq!(
            std::fs::read(&key_node).unwrap(),
            original,
            "existing key must not rotate"
        );

        // Root-only key is copied into keys/ on the next ensure call.
        let home2 = tmp_dir("ensure-root-copy");
        let root2 = home2.join("node_key.json");
        let key2 = home2.join("keys").join("node_key.json");
        let kf = keys::generate_key_file("node");
        let json = serde_json::to_string_pretty(&kf).unwrap();
        std::fs::create_dir_all(home2.join("keys")).unwrap();
        std::fs::write(&root2, &json).unwrap();
        ensure_key_file(&root2, &key2, "node").unwrap();
        assert_eq!(std::fs::read(&key2).unwrap(), json.as_bytes());
        assert_eq!(file_mode(&key2), 0o600);
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&home2);
    }

    #[test]
    fn test_expand_home_and_resolve_config_path_and_nested_str() {
        // Absolute paths are returned as-is; relative paths join to home.
        let home = Path::new("/tmp/bhome");
        let cfg =
            serde_json::json!({"genesis_file": "custom.json", "rpc": {"addr": "127.0.0.1:3030"}});
        assert_eq!(
            resolve_config_path(home, &cfg, "genesis_file", "genesis.json"),
            PathBuf::from("/tmp/bhome/custom.json")
        );
        let cfg_abs = serde_json::json!({"genesis_file": "/etc/genesis.json"});
        assert_eq!(
            resolve_config_path(home, &cfg_abs, "genesis_file", "genesis.json"),
            PathBuf::from("/etc/genesis.json")
        );
        let cfg_missing = serde_json::json!({});
        assert_eq!(
            resolve_config_path(home, &cfg_missing, "genesis_file", "genesis.json"),
            PathBuf::from("/tmp/bhome/genesis.json")
        );
        // Nested lookup.
        assert_eq!(
            get_nested_str(&cfg, &["rpc", "addr"]),
            Some("127.0.0.1:3030")
        );
        assert_eq!(get_nested_str(&cfg, &["rpc", "missing"]), None);
        assert_eq!(get_nested_str(&cfg, &["network", "addr"]), None);
        // expand_home only rewrites "~"-prefixed paths.
        assert_eq!(
            expand_home(Path::new("/abs/path")),
            PathBuf::from("/abs/path")
        );
        assert_eq!(
            expand_home(Path::new("relative/path")),
            PathBuf::from("relative/path")
        );
        let expanded = expand_home(Path::new("~/.bitinfinity"));
        assert!(
            !expanded.to_string_lossy().starts_with('~'),
            "got: {expanded:?}"
        );
        assert!(expanded.ends_with(".bitinfinity"));
    }

    #[test]
    fn test_patch_config_paths_and_sync_key_files() {
        let home = tmp_dir("patch-cfg");
        std::fs::write(
            home.join("config.json"),
            r#"{"consensus": {"min_num_peers": 10}, "network": {}}"#,
        )
        .unwrap();
        patch_config_paths(&home).unwrap();
        let cfg: Value =
            serde_json::from_str(&std::fs::read_to_string(home.join("config.json")).unwrap())
                .unwrap();
        assert_eq!(
            cfg["validator_key_file"].as_str().unwrap(),
            "keys/validator_key.json"
        );
        assert_eq!(cfg["node_key_file"].as_str().unwrap(), "keys/node_key.json");
        assert_eq!(cfg["genesis_file"].as_str().unwrap(), "genesis.json");
        assert_eq!(cfg["consensus"]["min_num_peers"].as_u64().unwrap(), 0);
        // Non-object config is rejected.
        std::fs::write(home.join("config.json"), "[]").unwrap();
        assert!(patch_config_paths(&home).is_err());

        // sync_key_files creates both key pairs under keys/.
        let home2 = tmp_dir("sync-keys");
        sync_key_files(&home2, "validator.bitinfinity").unwrap();
        for f in ["node_key.json", "validator_key.json"] {
            assert!(home2.join("keys").join(f).exists(), "missing keys/{f}");
            assert!(home2.join(f).exists(), "missing {f}");
        }
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&home2);
    }

    #[test]
    fn test_cmd_keygen_writes_keypair_files() {
        let home = tmp_dir("keygen");
        cmd_keygen(&home, "validator.bitinfinity").unwrap();
        let vk: keys::KeyFile = serde_json::from_str(
            &std::fs::read_to_string(home.join("keys/validator_key.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(vk.account_id, "validator.bitinfinity");
        assert!(home.join("keys/node_key.json").exists());
        assert!(home.join("node_key.json").exists());
        assert!(home.join("validator_key.json").exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_ensure_neard_initialized_skips_when_config_present() {
        let home = tmp_dir("ensure-neard-skip");
        std::fs::write(home.join("config.json"), "{}").unwrap();
        std::fs::write(home.join("genesis.json"), "{}").unwrap();
        ensure_neard_initialized(
            &home,
            "bitinfinity-testnet",
            "validator.bitinfinity",
            "/definitely/not/a/binary",
        )
        .unwrap();
        let home2 = tmp_dir("ensure-neard-missing");
        std::fs::write(home2.join("config.json"), "{}").unwrap();
        assert!(ensure_neard_initialized(
            &home2,
            "bitinfinity-testnet",
            "validator.bitinfinity",
            "/definitely/not/a/binary"
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&home2);
    }

    #[test]
    fn test_cmd_run_requires_config_and_files() {
        let home = tmp_dir("run-missing");
        assert!(cmd_run(&home, "/definitely/not/a/binary")
            .unwrap_err()
            .to_string()
            .contains("Missing required file"));
        std::fs::write(home.join("config.json"), "{}").unwrap();
        assert!(cmd_run(&home, "/definitely/not/a/binary").is_err());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_cmd_run_exec_failure_is_reported() {
        let home = tmp_dir("run-exec-fail");
        std::fs::write(home.join("config.json"), "{}").unwrap();
        std::fs::write(home.join("genesis.json"), "{}").unwrap();
        let vk = keys::generate_key_file("validator.bitinfinity");
        let json = serde_json::to_string_pretty(&vk).unwrap();
        std::fs::create_dir_all(home.join("keys")).unwrap();
        std::fs::write(home.join("keys/validator_key.json"), &json).unwrap();
        std::fs::write(home.join("keys/node_key.json"), &json).unwrap();
        let err = cmd_run(&home, "/definitely/not/a/binary").unwrap_err();
        assert!(
            err.to_string().contains("Failed to exec neard"),
            "got: {err}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_cmd_config_reports_missing_and_present() {
        let home = tmp_dir("config-cmd");
        cmd_config(&home).unwrap();
        std::fs::write(
            home.join("config.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "network": {"addr": "127.0.0.1:3030"},
                "rpc": {"addr": "127.0.0.1:3030"}
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            home.join("genesis.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "chain_id": "bitinfinity-testnet",
                "validators": [{"account_id": "validator.bitinfinity"}],
                "total_supply": "12345",
                "records": []
            }))
            .unwrap(),
        )
        .unwrap();
        let vk = keys::generate_key_file("validator.bitinfinity");
        let json = serde_json::to_string_pretty(&vk).unwrap();
        std::fs::create_dir_all(home.join("keys")).unwrap();
        std::fs::write(home.join("keys/validator_key.json"), &json).unwrap();
        std::fs::write(home.join("keys/node_key.json"), &json).unwrap();
        cmd_config(&home).unwrap();
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn test_cmd_init_reuses_existing_config_without_neard() {
        let home = tmp_dir("init-reuse");
        std::fs::write(
            home.join("config.json"),
            r#"{"consensus": {"min_num_peers": 5}}"#,
        )
        .unwrap();
        std::fs::write(
            home.join("genesis.json"),
            r#"{"total_supply": "0", "records": []}"#,
        )
        .unwrap();
        cmd_init(
            &home,
            "bitinfinity-testnet",
            "validator.bitinfinity",
            None,
            None,
            "/definitely/not/a/binary",
        )
        .unwrap();
        assert!(home.join("keys/validator_key.json").exists());
        let cfg: Value =
            serde_json::from_str(&std::fs::read_to_string(home.join("config.json")).unwrap())
                .unwrap();
        assert_eq!(cfg["consensus"]["min_num_peers"].as_u64().unwrap(), 0);
        assert!(home.join("data").exists());
        let src = home.join("src-genesis.json");
        std::fs::write(
            &src,
            r#"{"custom": true, "total_supply": "0", "records": []}"#,
        )
        .unwrap();
        cmd_init(
            &home,
            "bitinfinity-testnet",
            "validator.bitinfinity",
            Some(&src),
            None,
            "/definitely/not/a/binary",
        )
        .unwrap();
        let g: Value =
            serde_json::from_str(&std::fs::read_to_string(home.join("genesis.json")).unwrap())
                .unwrap();
        assert!(g["custom"].as_bool().unwrap());
        let missing = home.join("absent-genesis.json");
        assert!(cmd_init(
            &home,
            "bitinfinity-testnet",
            "validator.bitinfinity",
            Some(&missing),
            None,
            "/definitely/not/a/binary"
        )
        .unwrap_err()
        .to_string()
        .contains("not found"));
        let _ = std::fs::remove_dir_all(&home);
    }
}
