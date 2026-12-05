use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::consensus::Encodable;
use bitcoin::hashes::Hash;
use bitcoin::{Address, BlockHash, Network, OutPoint, PubkeyHash, PublicKey, Txid};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr;

const GENESIS_TIME: &str = "2026-01-01T00:00:00Z";
const YOCTO_PER_SATOSHI: u128 = 10_000_000_000_000_000;
const UNCOMPRESSED_ADDRESS: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("patoshi-genesis-{}", rand::random::<u64>()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn generate(output: &Path, args: &[&str]) -> Output {
    // Provide a valid ed25519 validator key for genesis generation (required after
    // placeholder validator key fix that now fails closed).
    const VALIDATOR_KEY: &str = "ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp";
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bitinfinity-tools"));
    cmd.args(["generate-genesis", "--output-dir"])
        .arg(output)
        .args(["--genesis-time", GENESIS_TIME])
        .args(["--validator-key", VALIDATOR_KEY]);
    // Only append args that are not already validator-key
    for a in args {
        if *a != "--validator-key" {
            cmd.arg(a);
        }
    }
    cmd.output().unwrap()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_snapshot(path: &Path, public_key: PublicKey, unlisted_sats: u8) {
    let compressed = public_key.inner.serialize();
    let uncompressed_tag = compressed[0] + 2;
    let p2pkh = public_key.pubkey_hash();
    let coins = [
        (uncompressed_tag, &compressed[1..], 2u8),
        (compressed[0], &compressed[1..], 3),
        (0, p2pkh.as_byte_array().as_slice(), 5),
        (0, &[0x22; 20], unlisted_sats),
        (0, &[0x33; 20], 0),
    ];
    write_utxos(path, &coins);
}

fn write_utxos(path: &Path, coins: &[(u8, &[u8], u8)]) {
    let mut file = File::create(path).unwrap();
    BlockHash::all_zeros().consensus_encode(&mut file).unwrap();
    (coins.len() as u64).consensus_encode(&mut file).unwrap();
    for (index, (script_tag, script_data, sats)) in coins.iter().copied().enumerate() {
        OutPoint::new(Txid::from_byte_array([7; 32]), index as u32)
            .consensus_encode(&mut file)
            .unwrap();
        let compressed_amount = if sats == 0 { 0 } else { 1 + (sats - 1) * 10 };
        file.write_all(&[2, compressed_amount, script_tag]).unwrap();
        file.write_all(script_data).unwrap();
    }
}

fn genesis_domain(genesis: &Value) -> [u8; 32] {
    let key = STANDARD.encode(b"bitinfinity:patoshi:v2");
    let lock = genesis["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["Data"]["data_key"] == key)
        .unwrap();
    let value = STANDARD
        .decode(lock["Data"]["value"].as_str().unwrap())
        .unwrap();
    value[16..48].try_into().unwrap()
}

#[test]
#[ignore = "requires the migrated neard executable in NEARD_BIN"]
fn migrated_node_validates_stock_and_funded_genesis() {
    let neard = std::env::var_os("NEARD_BIN").expect("set NEARD_BIN to the migrated neard binary");
    let temp = TestDir::new();
    let home = temp.0.join("node");
    let node = |args: &[&str]| {
        Command::new(&neard)
            .arg("--home")
            .arg(&home)
            .args(args)
            .output()
            .unwrap()
    };
    assert_success(&node(&[
        "init",
        "--chain-id",
        "bitinfinity-genesis-check",
        "--account-id",
        "validator.bitinfinity",
    ]));
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../genesis-testnet");
    fs::copy(fixture.join("config.json"), home.join("config.json")).unwrap();
    let active = home.join("genesis.json");
    fs::copy(fixture.join("genesis.json"), &active).unwrap();
    let stock: Value = serde_json::from_slice(&fs::read(&active).unwrap()).unwrap();
    assert_eq!(stock["protocol_version"], 88);
    assert_success(&node(&["validate-config"]));

    let hash = PubkeyHash::from_byte_array([0x22; 20]);
    let address = Address::p2pkh(hash, Network::Bitcoin);
    let snapshot = temp.0.join("utxos.dat");
    write_utxos(&snapshot, &[(0, hash.as_byte_array(), 7)]);
    let csv = temp.0.join("patoshi.csv");
    fs::write(&csv, format!("address\n{address}\n")).unwrap();
    let output = temp.0.join("funded");
    assert_success(&generate(
        &output,
        &[
            "--utxo-snapshot",
            snapshot.to_str().unwrap(),
            "--patoshi-csv",
            csv.to_str().unwrap(),
        ],
    ));
    fs::copy(output.join("genesis.json"), &active).unwrap();
    let mut funded: Value = serde_json::from_slice(&fs::read(&active).unwrap()).unwrap();
    assert_eq!(funded["protocol_version"], 89);
    assert_ne!(genesis_domain(&funded), [0; 32]);
    assert_success(&node(&["validate-config"]));

    funded["total_supply"] = Value::String("0".into());
    fs::write(&active, serde_json::to_vec(&funded).unwrap()).unwrap();
    assert!(
        !node(&["validate-config"]).status.success(),
        "invalid supply passed full validation"
    );
}

#[test]
fn locks_original_snapshot_accounts_with_exact_v2_records_and_no_keys() {
    let temp = TestDir::new();
    let snapshot = temp.0.join("utxos.dat");
    let csv = temp.0.join("patoshi.csv");
    let output_path = temp.0.join("genesis");
    let public_key: PublicKey = concat!(
        "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb",
        "649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
    )
    .parse()
    .unwrap();
    assert_eq!(
        Address::p2pkh(public_key, Network::Bitcoin).to_string(),
        UNCOMPRESSED_ADDRESS
    );

    let compressed = Address::p2pkh(PublicKey::new(public_key.inner), Network::Bitcoin).to_string();
    let unlisted =
        Address::p2pkh(PubkeyHash::from_byte_array([0x22; 20]), Network::Bitcoin).to_string();
    let zero =
        Address::p2pkh(PubkeyHash::from_byte_array([0x33; 20]), Network::Bitcoin).to_string();
    let absent = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
    write_snapshot(&snapshot, public_key, 7);
    fs::write(
        &csv,
        format!("address\n{UNCOMPRESSED_ADDRESS}\n{compressed}\n{zero}\n{absent}\n{compressed}\n"),
    )
    .unwrap();

    let args = [
        "--utxo-snapshot",
        snapshot.to_str().unwrap(),
        "--patoshi-csv",
        csv.to_str().unwrap(),
    ];
    let output = generate(&output_path, &args);
    assert_success(&output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("private_key_wif"));
    assert!(!stdout.contains("patoshi-keypair"));
    let files: Vec<_> = fs::read_dir(&output_path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(files, ["genesis.json"]);
    let genesis_bytes = fs::read(output_path.join("genesis.json")).unwrap();
    let genesis: Value = serde_json::from_slice(&genesis_bytes).unwrap();
    assert_eq!(genesis["protocol_version"], 89);
    let domain = genesis_domain(&genesis);
    assert_ne!(domain, [0; 32]);

    let mut account_balances = BTreeMap::new();
    let mut supply = 0;
    let mut locked_accounts = BTreeMap::new();
    let mut index = None;
    let lock_key = STANDARD.encode(b"bitinfinity:patoshi:v2");
    let index_key = STANDARD.encode(b"bitinfinity:patoshi:index:v1");
    let mut access_key_count = 0;
    for record in genesis["records"].as_array().unwrap() {
        if let Some(account) = record.get("Account") {
            let id = account["account_id"].as_str().unwrap();
            let amount: u128 = account["account"]["amount"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let locked: u128 = account["account"]["locked"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(account_balances.insert(id, (amount, locked)), None);
            supply += amount + locked;
        } else if let Some(access) = record.get("AccessKey") {
            access_key_count += 1;
            assert_eq!(access["account_id"], "validator.bitinfinity");
        } else {
            let data = &record["Data"];
            let id = data["account_id"].as_str().unwrap();
            let value = STANDARD.decode(data["value"].as_str().unwrap()).unwrap();
            if data["data_key"] == index_key {
                assert_eq!(id, "near");
                assert!(index.is_none());
                index = Some(borsh::from_slice::<Vec<String>>(&value).unwrap());
            } else {
                assert_eq!(data["data_key"], lock_key);
                assert_eq!(value.len(), 64);
                assert_eq!(&value[16..48], &domain);
                assert_eq!(&value[48..], &[0; 16]);
                let floor = u128::from_le_bytes(value[..16].try_into().unwrap());
                assert_eq!(locked_accounts.insert(id, floor), None);
            }
        }
    }
    let uncompressed_balance = 7 * YOCTO_PER_SATOSHI;
    let compressed_balance = 3 * YOCTO_PER_SATOSHI;
    let expected_locks = BTreeMap::from([
        (UNCOMPRESSED_ADDRESS, uncompressed_balance),
        (compressed.as_str(), compressed_balance),
    ]);
    assert_eq!(locked_accounts, expected_locks);
    assert_eq!(
        index.unwrap(),
        expected_locks.keys().copied().collect::<Vec<_>>()
    );
    assert_eq!(access_key_count, 1);
    assert_eq!(
        account_balances.remove(UNCOMPRESSED_ADDRESS),
        Some((uncompressed_balance, 0))
    );
    assert_eq!(
        account_balances.remove(compressed.as_str()),
        Some((compressed_balance, 0))
    );
    assert_eq!(
        account_balances.remove(unlisted.as_str()),
        Some((7 * YOCTO_PER_SATOSHI, 0))
    );
    assert_eq!(account_balances.remove(zero.as_str()), Some((0, 0)));
    let (validator_liquid, validator_stake) =
        account_balances.remove("validator.bitinfinity").unwrap();
    let (treasury, 0) = account_balances.remove("near").unwrap() else {
        panic!("Unexpected locked treasury balance");
    };
    assert!(account_balances.is_empty());
    assert_eq!(
        supply,
        17 * YOCTO_PER_SATOSHI + validator_liquid + validator_stake + treasury
    );
    assert_eq!(genesis["total_supply"], supply.to_string());

    fs::write(
        &csv,
        format!("{absent}\n{zero}\n{compressed}\n{UNCOMPRESSED_ADDRESS}\n"),
    )
    .unwrap();
    assert_success(&generate(&output_path, &args));
    assert_eq!(
        fs::read(output_path.join("genesis.json")).unwrap(),
        genesis_bytes
    );

    let another_chain = [args.as_slice(), &["--chain-id", "bitinfinity-another"]].concat();
    assert_success(&generate(&output_path, &another_chain));
    let another: Value =
        serde_json::from_slice(&fs::read(output_path.join("genesis.json")).unwrap()).unwrap();
    assert_ne!(genesis_domain(&another), domain);

    let colliding_validator = [
        args.as_slice(),
        &["--validator-account", UNCOMPRESSED_ADDRESS],
    ]
    .concat();
    let collision_path = temp.0.join("collision");
    let invalid = generate(&collision_path, &colliding_validator);
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr)
        .contains("collides with a Bitcoin snapshot address"));
    assert!(!collision_path.exists());

    write_snapshot(&snapshot, public_key, 8);
    assert_success(&generate(&output_path, &args));
    let updated: Value =
        serde_json::from_slice(&fs::read(output_path.join("genesis.json")).unwrap()).unwrap();
    assert_ne!(genesis_domain(&updated), domain);

    fs::write(&csv, format!("{zero}\n{absent}\n")).unwrap();
    assert_success(&generate(&output_path, &args));
    let no_funded_locks: Value =
        serde_json::from_slice(&fs::read(output_path.join("genesis.json")).unwrap()).unwrap();
    assert_eq!(no_funded_locks["protocol_version"], 88);
    assert!(no_funded_locks["records"]
        .as_array()
        .unwrap()
        .iter()
        .all(|record| record.get("Data").is_none()));
}

#[test]
fn only_funded_addresses_with_v89_owner_proof_support_can_be_locked() {
    let temp = TestDir::new();
    let snapshot = temp.0.join("utxos.dat");
    let csv = temp.0.join("patoshi.csv");
    let output_path = temp.0.join("genesis");
    let addresses = [
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
        "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    ];
    let scripts = addresses.map(|address| {
        Address::from_str(address)
            .unwrap()
            .require_network(Network::Bitcoin)
            .unwrap()
            .script_pubkey()
    });
    let utxos = scripts.each_ref().map(|script| {
        // Bitcoin Core stores non-special scripts with a length offset of six.
        (
            u8::try_from(script.len() + 6).unwrap(),
            script.as_bytes(),
            1,
        )
    });
    write_utxos(&snapshot, &utxos);

    let args = [
        "--utxo-snapshot",
        snapshot.to_str().unwrap(),
        "--patoshi-csv",
        csv.to_str().unwrap(),
    ];
    for address in &addresses[..2] {
        fs::write(&csv, format!("address\n{address}\n")).unwrap();
        let output = generate(&output_path, &args);
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(address));
        assert!(error.contains("must be canonical mainnet P2PKH or P2WPKH"));
        assert!(!output_path.exists());
    }

    let mut utxos = utxos;
    utxos[0].2 = 0;
    write_utxos(&snapshot, &utxos);
    let [unfunded_p2sh, _, p2wpkh] = addresses;
    fs::write(
        &csv,
        format!("address\n{unfunded_p2sh}\n{}\n", p2wpkh.to_uppercase()),
    )
    .unwrap();
    assert_success(&generate(&output_path, &args));

    let genesis: Value =
        serde_json::from_slice(&fs::read(output_path.join("genesis.json")).unwrap()).unwrap();
    assert_eq!(genesis["protocol_version"], 89);
    let key = STANDARD.encode(b"bitinfinity:patoshi:v2");
    let locked_addresses: Vec<_> = genesis["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|record| record["Data"]["data_key"] == key)
        .map(|record| record["Data"]["account_id"].as_str().unwrap())
        .collect();
    assert_eq!(locked_addresses, [p2wpkh]);
}

#[test]
fn obsolete_option_fails_before_writing_genesis() {
    let temp = TestDir::new();
    let output_path = temp.0.join("genesis");
    let output = generate(&output_path, &["--satoshi-address", UNCOMPRESSED_ADDRESS]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--satoshi-address is obsolete"));
    assert!(!output_path.exists());
}

#[test]
fn stock_testnet_genesis_uses_v88_and_its_pinned_hash() {
    let temp = TestDir::new();
    assert_success(&generate(&temp.0, &["--testnet"]));
    let bytes = fs::read(temp.0.join("genesis.json")).unwrap();
    let genesis: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(genesis["protocol_version"], 88);
    assert_eq!(
        hex::encode(Sha256::digest(bytes)),
        "1580e0384c29822594b43348dac5c2aa9d3f5074adf1785f4e842202c7a077d1"
    );
}
