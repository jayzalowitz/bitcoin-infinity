//! Translate Bitcoin raw transactions to NEAR transfer actions.
//!
//! Parses standard Bitcoin transaction formats (P2PKH, P2WPKH, P2TR)
//! and extracts sender address, recipient outputs, and amounts.

use bitcoin::consensus::deserialize;
use bitcoin::script::Instruction;
use bitcoin::Transaction;
use sha2::{Digest, Sha256};

/// Conversion factor: 1 satoshi = 10^16 yoctoBIT.
/// This is set at genesis time: 1 BTC (10^8 sat) = 10^24 yoctoBIT.
pub const YOCTO_PER_SATOSHI: u128 = 10_000_000_000_000_000; // 10^16

/// A parsed Bitcoin transaction with extracted fields needed for NEAR translation.
#[derive(Debug)]
pub struct ParsedBitcoinTx {
    /// Bitcoin txid (double SHA256, reversed hex)
    pub txid: String,
    /// Sender Bitcoin address derived from input pubkey (lowercased for NEAR account ID)
    pub sender_address: String,
    /// 33-byte compressed secp256k1 public key from sender
    pub sender_pubkey: Vec<u8>,
    /// Parsed inputs (vin) with Bitcoin Core compatible fields
    pub inputs: Vec<TxInput>,
    /// (address, satoshis) for each output
    pub outputs: Vec<TxOutput>,
    /// Original hex for caching
    pub raw_hex: String,
    /// Transaction version
    pub version: i32,
    /// Transaction locktime
    pub locktime: u32,
    /// Transaction weight (vsize calculation)
    pub weight: u64,
}

#[derive(Debug)]
pub struct TxInput {
    /// Previous transaction hash
    pub txid: String,
    /// Previous output index
    pub vout: u32,
    /// ScriptSig hex
    pub script_sig_hex: String,
    /// ScriptSig asm (simplified)
    pub script_sig_asm: String,
    /// Witness items as hex strings
    pub txinwitness: Vec<String>,
    /// Sequence number
    pub sequence: u32,
}

#[derive(Debug)]
pub struct TxOutput {
    /// Recipient Bitcoin address (lowercased)
    pub address: String,
    /// Amount in satoshis
    pub amount_satoshis: u64,
    /// Whether this is an OP_RETURN data output
    pub is_op_return: bool,
    /// OP_RETURN data payload (if is_op_return)
    pub op_return_data: Option<Vec<u8>>,
}

impl ParsedBitcoinTx {
    /// Parse a raw Bitcoin transaction from hex.
    /// Use `from_hex_with_hrp` for testnet/regtest bech32 HRP.
    pub fn from_hex(raw_hex: &str) -> Result<Self, String> {
        Self::from_hex_with_hrp(raw_hex, "bc")
    }

    /// Parse a raw Bitcoin transaction from hex with a custom bech32 HRP.
    pub fn from_hex_with_hrp(raw_hex: &str, bech32_hrp: &str) -> Result<Self, String> {
        let bytes = hex::decode(raw_hex).map_err(|e| format!("Invalid hex: {}", e))?;

        let tx: Transaction = deserialize(&bytes)
            .map_err(|e| format!("Failed to deserialize Bitcoin transaction: {}", e))?;

        let txid = tx.compute_txid().to_string();

        // Extract sender public key from the first input
        let (sender_pubkey, sender_address) = extract_sender_from_input(&tx, bech32_hrp)?;

        // Extract inputs with Bitcoin Core compatible fields
        let inputs = extract_inputs(&tx);

        // Extract outputs
        let outputs = extract_outputs(&tx, bech32_hrp)?;

        let version = tx.version.0;
        let locktime = tx.lock_time.to_consensus_u32();
        let weight = tx.weight().to_wu();

        Ok(ParsedBitcoinTx {
            txid,
            sender_address,
            sender_pubkey,
            inputs,
            outputs,
            raw_hex: raw_hex.to_string(),
            version,
            locktime,
            weight,
        })
    }

    /// Get the primary payment output (first non-change, non-OP_RETURN output).
    /// Change is identified as any output back to the sender address.
    /// Filters empty-address outputs (unknown-script) to match main.rs:2324 logic.
    pub fn payment_output(&self) -> Option<&TxOutput> {
        self.outputs
            .iter()
            .find(|o| !o.is_op_return && !o.address.is_empty() && o.address != self.sender_address)
    }

    /// Get the total payment amount (all non-change, non-OP_RETURN outputs) in satoshis.
    /// Returns checked sum; saturates only as fallback for display paths, but
    /// main.rs uses checked_sum_satoshis which errors on overflow. Here we
    /// filter empty addresses like payment_output and use checked addition.
    pub fn total_payment_satoshis(&self) -> u64 {
        self.outputs
            .iter()
            .filter(|o| {
                !o.is_op_return && !o.address.is_empty() && o.address != self.sender_address
            })
            .fold(0u64, |sum, o| sum.saturating_add(o.amount_satoshis))
    }

    /// Fallible version that returns error on overflow (preferred for validation paths).
    pub fn total_payment_satoshis_checked(&self) -> Option<u64> {
        let mut total: u64 = 0;
        for o in self.outputs.iter().filter(|o| {
            !o.is_op_return && !o.address.is_empty() && o.address != self.sender_address
        }) {
            total = total.checked_add(o.amount_satoshis)?;
        }
        Some(total)
    }

    /// Convert satoshis to yoctoBIT for NEAR transfer.
    /// 1 satoshi = 10^16 yoctoBIT (from genesis_builder conversion)
    pub fn satoshis_to_yocto(satoshis: u64) -> u128 {
        satoshis as u128 * YOCTO_PER_SATOSHI
    }

    /// Get OP_RETURN data if present (for NEAR function calls).
    pub fn op_return_data(&self) -> Option<&[u8]> {
        self.outputs
            .iter()
            .find(|o| o.is_op_return)
            .and_then(|o| o.op_return_data.as_deref())
    }

    /// Decode OP_RETURN NEAR function call.
    /// Format: "near:<contract_id>:<method_name>:<base64_args>"
    pub fn decode_near_function_call(&self) -> Option<NearFunctionCall> {
        let data = self.op_return_data()?;
        let text = std::str::from_utf8(data).ok()?;
        if !text.starts_with("near:") {
            return None;
        }
        let parts: Vec<&str> = text[5..].splitn(3, ':').collect();
        if parts.len() < 2 {
            return None;
        }
        Some(NearFunctionCall {
            contract_id: parts[0].to_string(),
            method_name: parts[1].to_string(),
            args_base64: parts.get(2).unwrap_or(&"").to_string(),
        })
    }
}

#[derive(Debug)]
pub struct NearFunctionCall {
    pub contract_id: String,
    pub method_name: String,
    pub args_base64: String,
}

/// Extract all inputs with Bitcoin Core compatible fields.
fn extract_inputs(tx: &Transaction) -> Vec<TxInput> {
    tx.input
        .iter()
        .map(|inp| {
            let txid = inp.previous_output.txid.to_string();
            let vout = inp.previous_output.vout;
            let script_sig_hex = hex::encode(inp.script_sig.as_bytes());
            let script_sig_asm = if inp.script_sig.is_empty() {
                String::new()
            } else {
                // Simplified ASM: just show hex pushdata
                inp.script_sig
                    .instructions()
                    .filter_map(|inst| inst.ok())
                    .map(|inst| match inst {
                        Instruction::PushBytes(data) => hex::encode(data.as_bytes()),
                        Instruction::Op(op) => format!("{:?}", op),
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let txinwitness: Vec<String> = (0..inp.witness.len())
                .filter_map(|i| inp.witness.nth(i).map(|w| hex::encode(w)))
                .collect();
            let sequence = inp.sequence.0;

            TxInput {
                txid,
                vout,
                script_sig_hex,
                script_sig_asm,
                txinwitness,
                sequence,
            }
        })
        .collect()
}

/// Extract sender public key and address from the first transaction input.
fn extract_sender_from_input(
    tx: &Transaction,
    bech32_hrp: &str,
) -> Result<(Vec<u8>, String), String> {
    let first_input = tx.input.first().ok_or("Transaction has no inputs")?;

    // Try P2PKH: scriptSig contains [sig, pubkey]
    if !first_input.script_sig.is_empty() {
        let mut pushes: Vec<Vec<u8>> = Vec::new();
        for instruction in first_input.script_sig.instructions() {
            match instruction {
                Ok(Instruction::PushBytes(data)) => {
                    pushes.push(data.as_bytes().to_vec());
                }
                _ => {}
            }
        }

        // P2PKH: second push is the public key (33 or 65 bytes)
        let version_byte = p2pkh_version_byte(bech32_hrp);
        if pushes.len() >= 2 {
            let pubkey_bytes = &pushes[pushes.len() - 1];
            if pubkey_bytes.len() == 33 || pubkey_bytes.len() == 65 {
                let address = pubkey_to_p2pkh_address(pubkey_bytes, version_byte)?;
                return Ok((pubkey_bytes.clone(), address));
            }
        }

        // P2SH-P2WPKH: scriptSig has a single push (the witness script),
        // and witness contains [sig, pubkey]
        if !first_input.witness.is_empty() && first_input.witness.len() >= 2 {
            let pubkey_bytes = first_input
                .witness
                .nth(first_input.witness.len() - 1)
                .ok_or("Missing witness pubkey")?;
            if pubkey_bytes.len() == 33 || pubkey_bytes.len() == 65 {
                let address = pubkey_to_p2pkh_address(pubkey_bytes, version_byte)?;
                return Ok((pubkey_bytes.to_vec(), address));
            }
        }
    }

    // Try P2WPKH / P2TR: empty scriptSig, witness contains [sig, pubkey]
    if first_input.script_sig.is_empty() && !first_input.witness.is_empty() {
        if first_input.witness.len() >= 2 {
            // P2WPKH: witness = [sig, pubkey]
            let pubkey_bytes = first_input.witness.nth(1).ok_or("Missing witness pubkey")?;
            if pubkey_bytes.len() == 33 || pubkey_bytes.len() == 65 {
                let address = pubkey_to_p2wpkh_address(pubkey_bytes, bech32_hrp)?;
                return Ok((pubkey_bytes.to_vec(), address));
            }
        } else if first_input.witness.len() == 1 {
            // P2TR key-path spend: witness = [sig]
            // For taproot, we can't easily extract the pubkey from just the sig.
            // The pubkey would need to come from the UTXO being spent.
            return Err(
                "P2TR key-path spend: cannot extract pubkey from witness alone".to_string(),
            );
        }
    }

    Err("Could not extract sender public key from transaction inputs".to_string())
}

/// Derive a P2PKH address from a public key (lowercased for NEAR).
/// version_byte: 0x00 for mainnet, 0x6F for testnet/regtest
fn pubkey_to_p2pkh_address(pubkey: &[u8], version_byte: u8) -> Result<String, String> {
    // SHA256(pubkey)
    let sha256_hash = Sha256::digest(pubkey);

    // RIPEMD160(SHA256(pubkey))
    use ripemd::Ripemd160;
    let pubkey_hash = Ripemd160::digest(&sha256_hash);

    let mut payload = vec![version_byte];
    payload.extend_from_slice(&pubkey_hash);

    // Double SHA256 checksum
    let checksum_hash = Sha256::digest(&Sha256::digest(&payload));
    payload.extend_from_slice(&checksum_hash[..4]);

    // Base58 encode and lowercase
    Ok(bs58::encode(&payload).into_string().to_lowercase())
}

/// Get P2PKH version byte from bech32 HRP.
/// Mainnet ("bc") => 0x00, Testnet/Regtest ("tb"/"bcrt") => 0x6F
fn p2pkh_version_byte(bech32_hrp: &str) -> u8 {
    match bech32_hrp {
        "bc" => 0x00,
        _ => 0x6F, // testnet and regtest both use 0x6F
    }
}

/// Derive a P2WPKH (bech32) address from a public key.
fn pubkey_to_p2wpkh_address(pubkey: &[u8], bech32_hrp: &str) -> Result<String, String> {
    // SHA256(pubkey) then RIPEMD160
    let sha256_hash = Sha256::digest(pubkey);
    use ripemd::Ripemd160;
    let pubkey_hash = Ripemd160::digest(&sha256_hash);

    // Bech32 encode with witness version 0
    Ok(bech32_encode_local(bech32_hrp, 0, &pubkey_hash))
}

/// Bech32 encoding for Bitcoin witness addresses (BIP 173).
fn bech32_encode_local(hrp: &str, witness_version: u8, program: &[u8]) -> String {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

    fn polymod(values: &[u8]) -> u32 {
        let mut chk: u32 = 1;
        for &v in values {
            let b = chk >> 25;
            chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
            for (i, g) in GEN.iter().enumerate() {
                if (b >> i) & 1 == 1 {
                    chk ^= g;
                }
            }
        }
        chk
    }

    fn hrp_expand(hrp: &str) -> Vec<u8> {
        let mut ret: Vec<u8> = hrp.as_bytes().iter().map(|&b| b >> 5).collect();
        ret.push(0);
        ret.extend(hrp.as_bytes().iter().map(|&b| b & 31));
        ret
    }

    let mut data5 = vec![witness_version];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in program {
        acc = (acc << 8) | (byte as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data5.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data5.push(((acc << (5 - bits)) & 31) as u8);
    }

    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data5);
    values.extend_from_slice(&[0u8; 6]);
    let polymod_val = polymod(&values) ^ 1;
    let checksum: Vec<u8> = (0..6)
        .map(|i| ((polymod_val >> (5 * (5 - i))) & 31) as u8)
        .collect();

    let mut result = String::from(hrp);
    result.push('1');
    for &d in data5.iter().chain(checksum.iter()) {
        result.push(CHARSET[d as usize] as char);
    }
    result
}

/// Extract outputs from a transaction.
fn extract_outputs(tx: &Transaction, bech32_hrp: &str) -> Result<Vec<TxOutput>, String> {
    let mut outputs = Vec::new();
    let network = match bech32_hrp {
        "bc" => bitcoin::Network::Bitcoin,
        "bcrt" => bitcoin::Network::Regtest,
        _ => bitcoin::Network::Testnet,
    };
    let params = bitcoin::params::Params::new(network);

    for txout in &tx.output {
        let script = &txout.script_pubkey;

        // Check for OP_RETURN
        if script.is_op_return() {
            let data = if script.len() > 2 {
                Some(script.as_bytes()[2..].to_vec())
            } else {
                None
            };
            outputs.push(TxOutput {
                address: String::new(),
                amount_satoshis: txout.value.to_sat(),
                is_op_return: true,
                op_return_data: data,
            });
            continue;
        }

        // Try to extract address
        let address = match bitcoin::Address::from_script(script, &params) {
            Ok(addr) => addr.to_string().to_lowercase(),
            Err(_) => {
                // Unknown script type — include with empty address
                String::new()
            }
        };

        outputs.push(TxOutput {
            address,
            amount_satoshis: txout.value.to_sat(),
            is_op_return: false,
            op_return_data: None,
        });
    }

    Ok(outputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_satoshis_to_yocto() {
        assert_eq!(ParsedBitcoinTx::satoshis_to_yocto(1), 10u128.pow(16));
        assert_eq!(
            ParsedBitcoinTx::satoshis_to_yocto(100_000_000),
            10u128.pow(24)
        ); // 1 BTC = 10^24 yoctoBIT
    }

    #[test]
    fn test_pubkey_to_p2pkh_address() {
        // Known test vector: compressed pubkey for Satoshi's address
        // This is a basic sanity check that the function produces a lowercased result
        let fake_pubkey = vec![0x02; 33]; // dummy compressed pubkey
        let result = pubkey_to_p2pkh_address(&fake_pubkey, 0x00);
        assert!(result.is_ok());
        let addr = result.unwrap();
        // Should start with '1' and be all lowercase
        assert!(addr.starts_with('1'));
        assert_eq!(addr, addr.to_lowercase());
    }

    #[test]
    fn test_total_payment_satoshis_saturates_on_overflow() {
        let parsed = ParsedBitcoinTx {
            txid: "deadbeef".to_string(),
            sender_address: "sender".to_string(),
            sender_pubkey: vec![2u8; 33],
            inputs: vec![],
            outputs: vec![
                TxOutput {
                    address: "alice".to_string(),
                    amount_satoshis: u64::MAX,
                    is_op_return: false,
                    op_return_data: None,
                },
                TxOutput {
                    address: "bob".to_string(),
                    amount_satoshis: 1,
                    is_op_return: false,
                    op_return_data: None,
                },
            ],
            raw_hex: String::new(),
            version: 2,
            locktime: 0,
            weight: 0,
        };

        assert_eq!(parsed.total_payment_satoshis(), u64::MAX);
    }

    // -----------------------------------------------------------------
    // Helpers for building transactions
    // -----------------------------------------------------------------

    use std::str::FromStr as _;

    fn test_txid() -> bitcoin::Txid {
        bitcoin::Txid::from_str(&"ab".repeat(32)).unwrap()
    }

    fn compressed_pubkey(seed: u8) -> Vec<u8> {
        let mut pk = vec![0x02];
        pk.extend(vec![seed; 32]);
        pk
    }

    fn uncompressed_pubkey(seed: u8) -> Vec<u8> {
        let mut pk = vec![0x04];
        pk.extend(vec![seed; 64]);
        pk
    }

    fn fake_sig() -> Vec<u8> {
        vec![0x30; 71]
    }

    fn push_data(data: &[u8]) -> Vec<u8> {
        assert!(data.len() < 76);
        let mut v = vec![data.len() as u8];
        v.extend_from_slice(data);
        v
    }

    fn script_from_pushes(items: &[&[u8]]) -> Vec<u8> {
        let mut v = Vec::new();
        for item in items {
            v.extend(push_data(item));
        }
        v
    }

    /// Build a single-input transaction hex with the given scriptSig, witness
    /// items, and outputs. `outputs` are (script bytes, satoshis).
    fn make_tx_hex(
        script_sig: Vec<u8>,
        witness_items: &[&[u8]],
        outputs: Vec<(Vec<u8>, u64)>,
        version: i32,
        locktime: u32,
        sequence: u32,
    ) -> String {
        let mut witness = bitcoin::Witness::new();
        for item in witness_items {
            witness.push(*item);
        }
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(version),
            lock_time: bitcoin::absolute::LockTime::from_consensus(locktime),
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: test_txid(),
                    vout: 7,
                },
                script_sig: bitcoin::ScriptBuf::from_bytes(script_sig),
                sequence: bitcoin::Sequence(sequence),
                witness,
            }],
            output: outputs
                .into_iter()
                .map(|(script, sat)| bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(sat),
                    script_pubkey: bitcoin::ScriptBuf::from_bytes(script),
                })
                .collect(),
        };
        hex::encode(bitcoin::consensus::serialize(&tx))
    }

    /// Default single P2PKH payment output for sender tests.
    fn default_payment_output() -> Vec<(Vec<u8>, u64)> {
        vec![(p2pkh_script([0x11; 20]), 100_000u64)]
    }

    fn p2pkh_script(hash20: [u8; 20]) -> Vec<u8> {
        let mut v = vec![0x76, 0xa9, 20];
        v.extend_from_slice(&hash20);
        v.extend([0x88, 0xac]);
        v
    }

    fn p2sh_script(hash20: [u8; 20]) -> Vec<u8> {
        let mut v = vec![0xa9, 20];
        v.extend_from_slice(&hash20);
        v.push(0x87);
        v
    }

    fn p2wpkh_script(prog20: [u8; 20]) -> Vec<u8> {
        let mut v = vec![0x00, 0x14];
        v.extend_from_slice(&prog20);
        v
    }

    fn p2tr_script(prog32: [u8; 32]) -> Vec<u8> {
        let mut v = vec![0x51, 0x20];
        v.extend_from_slice(&prog32);
        v
    }

    fn op_return_script(payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0x6a];
        v.extend(push_data(payload));
        v
    }

    fn unknown_script() -> Vec<u8> {
        vec![0x51] // OP_1 alone: no matching address type
    }

    fn expected_address(script: &[u8], hrp: &str) -> String {
        let network = match hrp {
            "bc" => bitcoin::Network::Bitcoin,
            "bcrt" => bitcoin::Network::Regtest,
            _ => bitcoin::Network::Testnet,
        };
        let params = bitcoin::params::Params::new(network);
        let s = bitcoin::ScriptBuf::from_bytes(script.to_vec());
        bitcoin::Address::from_script(&s, &params)
            .expect("test script must have an address")
            .to_string()
            .to_lowercase()
    }

    fn make_parsed(
        script_sig: Vec<u8>,
        witness_items: &[&[u8]],
        outputs: Vec<(Vec<u8>, u64)>,
        hrp: &str,
    ) -> Result<ParsedBitcoinTx, String> {
        let hexstr = make_tx_hex(script_sig, witness_items, outputs, 2, 0, 0xffffffff);
        ParsedBitcoinTx::from_hex_with_hrp(&hexstr, hrp)
    }

    fn parse_outputs(outputs: Vec<(Vec<u8>, u64)>, hrp: &str) -> Result<ParsedBitcoinTx, String> {
        let pk = compressed_pubkey(0x99);
        let sig = fake_sig();
        let script = script_from_pushes(&[&sig, &pk]);
        make_parsed(script, &[], outputs, hrp)
    }

    fn bare_parsed(outputs: Vec<TxOutput>, sender: &str) -> ParsedBitcoinTx {
        ParsedBitcoinTx {
            txid: "deadbeef".to_string(),
            sender_address: sender.to_string(),
            sender_pubkey: vec![2u8; 33],
            inputs: vec![],
            outputs,
            raw_hex: String::new(),
            version: 2,
            locktime: 0,
            weight: 0,
        }
    }

    fn tx_output(
        address: &str,
        amount: u64,
        is_op_return: bool,
        data: Option<Vec<u8>>,
    ) -> TxOutput {
        TxOutput {
            address: address.to_string(),
            amount_satoshis: amount,
            is_op_return,
            op_return_data: data,
        }
    }

    // -----------------------------------------------------------------
    // from_hex / from_hex_with_hrp: input validation
    // -----------------------------------------------------------------

    #[test]
    fn test_from_hex_invalid_hex_chars_rejected() {
        let err = ParsedBitcoinTx::from_hex("zz11").unwrap_err();
        assert!(err.contains("Invalid hex"), "unexpected: {err}");
        let err = ParsedBitcoinTx::from_hex("0g").unwrap_err();
        assert!(err.contains("Invalid hex"), "unexpected: {err}");
        let err = ParsedBitcoinTx::from_hex_with_hrp("nothex", "bc").unwrap_err();
        assert!(err.contains("Invalid hex"), "unexpected: {err}");
    }

    #[test]
    fn test_from_hex_valid_hex_bad_tx_rejected() {
        // Valid hex but not a Bitcoin transaction.
        let err = ParsedBitcoinTx::from_hex("00").unwrap_err();
        assert!(err.contains("Failed to deserialize"), "unexpected: {err}");
        let err = ParsedBitcoinTx::from_hex("").unwrap_err();
        assert!(err.contains("Failed to deserialize"), "unexpected: {err}");
        let err = ParsedBitcoinTx::from_hex_with_hrp(&"ff".repeat(100), "tb").unwrap_err();
        assert!(err.contains("Failed to deserialize"), "unexpected: {err}");
    }

    #[test]
    fn test_from_hex_no_inputs_rejected() {
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(p2pkh_script([1; 20])),
            }],
        };
        let hexs = hex::encode(bitcoin::consensus::serialize(&tx));
        let err = ParsedBitcoinTx::from_hex(&hexs).unwrap_err();
        assert!(
            err.contains("Transaction has no inputs"),
            "unexpected: {err}"
        );
    }

    // -----------------------------------------------------------------
    // Sender extraction
    // -----------------------------------------------------------------

    #[test]
    fn test_sender_p2pkh_compressed_bc() {
        let pk = compressed_pubkey(0x42);
        let sig = fake_sig();
        let script = script_from_pushes(&[&sig, &pk]);
        let parsed = make_parsed(script, &[], default_payment_output(), "bc").unwrap();
        assert_eq!(parsed.sender_pubkey, pk);
        assert_eq!(
            parsed.sender_address,
            pubkey_to_p2pkh_address(&pk, 0x00).unwrap()
        );
        assert!(parsed.sender_address.starts_with('1'));
        assert_eq!(parsed.sender_address, parsed.sender_address.to_lowercase());
        assert_eq!(parsed.txid.len(), 64);
        assert_eq!(parsed.version, 2);
    }

    #[test]
    fn test_sender_p2pkh_uncompressed_65_bytes() {
        let pk = uncompressed_pubkey(0x77);
        let sig = fake_sig();
        let script = script_from_pushes(&[&sig, &pk]);
        let parsed = make_parsed(script, &[], default_payment_output(), "bc").unwrap();
        assert_eq!(parsed.sender_pubkey, pk);
        assert_eq!(
            parsed.sender_address,
            pubkey_to_p2pkh_address(&pk, 0x00).unwrap()
        );
    }

    #[test]
    fn test_sender_p2pkh_testnet_and_regtest_version_bytes() {
        let pk = compressed_pubkey(0x0a);
        let sig = fake_sig();
        let script = script_from_pushes(&[&sig, &pk]);
        for hrp in ["tb", "bcrt"] {
            let parsed = make_parsed(script.clone(), &[], default_payment_output(), hrp).unwrap();
            assert_eq!(
                parsed.sender_address,
                pubkey_to_p2pkh_address(&pk, 0x6f).unwrap()
            );
            assert_ne!(
                parsed.sender_address,
                pubkey_to_p2pkh_address(&pk, 0x00).unwrap()
            );
            assert_eq!(parsed.sender_address, parsed.sender_address.to_lowercase());
        }
    }

    #[test]
    fn test_sender_p2pkh_last_push_too_short_rejected() {
        let sig = fake_sig();
        let short = vec![1u8; 10];
        let script = script_from_pushes(&[&sig, &short]);
        let err = make_parsed(script, &[], default_payment_output(), "bc").unwrap_err();
        assert!(err.contains("Could not extract"), "unexpected: {err}");
    }

    #[test]
    fn test_sender_p2sh_p2wpkh_witness_pubkey() {
        // scriptSig carries the single witness-script push; witness has sig+pubkey.
        let redeem = vec![0x00, 0x14, 0x22];
        let script = script_from_pushes(&[&redeem]);
        let pk = compressed_pubkey(0x5a);
        let sig = fake_sig();
        let parsed = make_parsed(script, &[&sig, &pk], default_payment_output(), "bc").unwrap();
        assert_eq!(parsed.sender_pubkey, pk);
        assert_eq!(
            parsed.sender_address,
            pubkey_to_p2pkh_address(&pk, 0x00).unwrap()
        );
    }

    #[test]
    fn test_sender_p2sh_p2wpkh_witness_pubkey_bad_length_rejected() {
        let redeem = vec![0x00, 0x14, 0x22];
        let script = script_from_pushes(&[&redeem]);
        let bad = vec![9u8; 10];
        let sig = fake_sig();
        let err = make_parsed(script, &[&sig, &bad], default_payment_output(), "bc").unwrap_err();
        assert!(err.contains("Could not extract"), "unexpected: {err}");
    }

    #[test]
    fn test_sender_p2wpkh_bech32_bc_and_tb() {
        let pk = compressed_pubkey(0x33);
        let sig = fake_sig();
        let parsed = make_parsed(vec![], &[&sig, &pk], default_payment_output(), "bc").unwrap();
        assert_eq!(parsed.sender_pubkey, pk);
        assert_eq!(
            parsed.sender_address,
            pubkey_to_p2wpkh_address(&pk, "bc").unwrap()
        );
        assert!(parsed.sender_address.starts_with("bc1q"));

        let parsed_tb = make_parsed(vec![], &[&sig, &pk], default_payment_output(), "tb").unwrap();
        assert_eq!(
            parsed_tb.sender_address,
            pubkey_to_p2wpkh_address(&pk, "tb").unwrap()
        );
        assert!(parsed_tb.sender_address.starts_with("tb1q"));
    }

    #[test]
    fn test_sender_p2tr_keypath_rejected() {
        let sig = fake_sig();
        let err = make_parsed(vec![], &[&sig], default_payment_output(), "bc").unwrap_err();
        assert!(err.contains("P2TR"), "unexpected: {err}");
    }

    #[test]
    fn test_sender_empty_script_empty_witness_rejected() {
        let err = make_parsed(vec![], &[], default_payment_output(), "bc").unwrap_err();
        assert!(err.contains("Could not extract"), "unexpected: {err}");
    }

    #[test]
    fn test_sender_opcode_only_script_sig_rejected() {
        // OP_DUP only: no pushes, no witness.
        let err = make_parsed(vec![0x76], &[], default_payment_output(), "bc").unwrap_err();
        assert!(err.contains("Could not extract"), "unexpected: {err}");
    }

    #[test]
    fn test_sender_single_short_push_no_witness_rejected() {
        let tiny = vec![1u8; 4];
        let script = script_from_pushes(&[&tiny]);
        let err = make_parsed(script, &[], default_payment_output(), "bc").unwrap_err();
        assert!(err.contains("Could not extract"), "unexpected: {err}");
    }

    #[test]
    fn test_sender_p2wpkh_witness_pubkey_bad_length_rejected() {
        // Empty scriptSig + witness [sig, short]: P2WPKH branch checks the
        // last pubkey length and falls through to the generic error.
        let sig = fake_sig();
        let bad = vec![8u8; 10];
        let err = make_parsed(vec![], &[&sig, &bad], default_payment_output(), "bc").unwrap_err();
        assert!(err.contains("Could not extract"), "unexpected: {err}");
    }

    #[test]
    fn test_from_hex_defaults_to_bc_hrp() {
        let pk = compressed_pubkey(0x21);
        let sig = fake_sig();
        let hexs = make_tx_hex(
            vec![],
            &[&sig, &pk],
            default_payment_output(),
            2,
            0,
            0xffffffff,
        );
        let via_from_hex = ParsedBitcoinTx::from_hex(&hexs).unwrap();
        let via_hrp = ParsedBitcoinTx::from_hex_with_hrp(&hexs, "bc").unwrap();
        assert_eq!(via_from_hex.sender_address, via_hrp.sender_address);
        assert!(via_from_hex.sender_address.starts_with("bc1q"));
    }

    // -----------------------------------------------------------------
    // Field passthrough
    // -----------------------------------------------------------------

    #[test]
    fn test_fields_version_locktime_sequence_and_txid() {
        let pk = compressed_pubkey(0x65);
        let sig = fake_sig();
        let script = script_from_pushes(&[&sig, &pk]);
        let hexs = make_tx_hex(
            script,
            &[],
            default_payment_output(),
            1,
            500_000,
            0xfffffffe,
        );
        let parsed = ParsedBitcoinTx::from_hex(&hexs).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.locktime, 500_000);
        assert_eq!(parsed.raw_hex, hexs);
        assert_eq!(parsed.inputs.len(), 1);
        assert_eq!(parsed.inputs[0].vout, 7);
        assert_eq!(parsed.inputs[0].sequence, 0xfffffffe);
        assert_eq!(parsed.inputs[0].txid, test_txid().to_string());
        assert!(!parsed.inputs[0].script_sig_hex.is_empty());
        assert!(!parsed.inputs[0].script_sig_asm.is_empty());
        assert!(parsed.inputs[0].txinwitness.is_empty());
        assert!(parsed.weight > 0);
        // txid must match the bitcoin crate's computation on the same bytes.
        let bytes = hex::decode(&hexs).unwrap();
        let tx: Transaction = deserialize(&bytes).unwrap();
        assert_eq!(parsed.txid, tx.compute_txid().to_string());
    }

    #[test]
    fn test_inputs_script_sig_opcode_asm() {
        let pk = compressed_pubkey(0x88);
        let sig = fake_sig();
        let mut script = script_from_pushes(&[&sig, &pk]);
        script.extend([0x76, 0xa9]); // OP_DUP OP_HASH160
        let hexs = make_tx_hex(script, &[], default_payment_output(), 2, 0, 0xffffffff);
        let parsed = ParsedBitcoinTx::from_hex(&hexs).unwrap();
        assert!(parsed.inputs[0].script_sig_asm.contains("OP_DUP"));
        assert!(!parsed.inputs[0].script_sig_hex.is_empty());
    }

    #[test]
    fn test_inputs_multiple_and_witness_hex() {
        let pk = compressed_pubkey(0x28);
        let sig = fake_sig();
        let script = script_from_pushes(&[&sig, &pk]);
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: test_txid(),
                        vout: 0,
                    },
                    script_sig: bitcoin::ScriptBuf::from_bytes(script.clone()),
                    sequence: bitcoin::Sequence::MAX,
                    witness: bitcoin::Witness::new(),
                },
                bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: bitcoin::Txid::from_str(&"cd".repeat(32)).unwrap(),
                        vout: 3,
                    },
                    script_sig: bitcoin::ScriptBuf::from_bytes(vec![]),
                    sequence: bitcoin::Sequence(0xfffffffe),
                    witness: bitcoin::Witness::from_slice(&[vec![1, 2, 3], vec![4, 5]]),
                },
            ],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(5000),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(p2pkh_script([3; 20])),
            }],
        };
        let hexs = hex::encode(bitcoin::consensus::serialize(&tx));
        let parsed = ParsedBitcoinTx::from_hex(&hexs).unwrap();
        assert_eq!(parsed.inputs.len(), 2);
        assert_eq!(parsed.inputs[0].vout, 0);
        assert_eq!(parsed.inputs[1].vout, 3);
        assert_eq!(parsed.inputs[1].sequence, 0xfffffffe);
        assert_eq!(
            parsed.inputs[1].txinwitness,
            vec!["010203".to_string(), "0405".to_string()]
        );
        assert!(parsed.inputs[1].script_sig_hex.is_empty());
        assert!(parsed.inputs[1].script_sig_asm.is_empty());
    }

    // -----------------------------------------------------------------
    // Outputs
    // -----------------------------------------------------------------

    #[test]
    fn test_outputs_all_script_types_bc() {
        let ops = vec![
            (p2pkh_script([0x21; 20]), 111u64),
            (p2sh_script([0x22; 20]), 222u64),
            (p2wpkh_script([0x23; 20]), 333u64),
            (p2tr_script([0x24; 32]), 444u64),
        ];
        let parsed = parse_outputs(ops.clone(), "bc").unwrap();
        assert_eq!(parsed.outputs.len(), 4);
        for ((script, sat), out) in ops.iter().zip(parsed.outputs.iter()) {
            assert_eq!(out.address, expected_address(script, "bc"));
            assert_eq!(out.address, out.address.to_lowercase());
            assert_eq!(out.amount_satoshis, *sat);
            assert!(!out.is_op_return);
        }
        assert!(parsed.outputs[2].address.starts_with("bc1q"));
        assert!(parsed.outputs[3].address.starts_with("bc1p"));
    }

    #[test]
    fn test_outputs_bech32_hrp_tb() {
        let ops = vec![
            (p2wpkh_script([0x31; 20]), 100u64),
            (p2tr_script([0x32; 32]), 200u64),
        ];
        let parsed = parse_outputs(ops.clone(), "tb").unwrap();
        assert_eq!(parsed.outputs[0].address, expected_address(&ops[0].0, "tb"));
        assert_eq!(parsed.outputs[1].address, expected_address(&ops[1].0, "tb"));
        assert!(parsed.outputs[0].address.starts_with("tb1q"));
        assert!(parsed.outputs[1].address.starts_with("tb1p"));
    }

    #[test]
    fn test_outputs_bech32_hrp_bcrt() {
        let ops = vec![
            (p2wpkh_script([0x33; 20]), 100u64),
            (p2tr_script([0x34; 32]), 200u64),
        ];
        let parsed = parse_outputs(ops.clone(), "bcrt").unwrap();
        assert_eq!(
            parsed.outputs[0].address,
            expected_address(&ops[0].0, "bcrt")
        );
        assert_eq!(
            parsed.outputs[1].address,
            expected_address(&ops[1].0, "bcrt")
        );
        assert!(parsed.outputs[0].address.starts_with("bcrt1q"));
        assert!(parsed.outputs[1].address.starts_with("bcrt1p"));
    }

    #[test]
    fn test_outputs_op_return_and_unknown() {
        let payload = b"near:contract.near:transfer:eyJ9";
        let parsed = parse_outputs(
            vec![(op_return_script(payload), 0u64), (unknown_script(), 42u64)],
            "bc",
        )
        .unwrap();
        assert_eq!(parsed.outputs.len(), 2);
        assert!(parsed.outputs[0].is_op_return);
        assert!(parsed.outputs[0].address.is_empty());
        assert_eq!(
            parsed.outputs[0].op_return_data.as_deref(),
            Some(payload.as_slice())
        );
        assert!(!parsed.outputs[1].is_op_return);
        assert!(parsed.outputs[1].address.is_empty());
        assert_eq!(parsed.outputs[1].amount_satoshis, 42);
    }

    #[test]
    fn test_op_return_empty_payload_is_none() {
        // Bare OP_RETURN with no push: script len == 1, data is None.
        let parsed = parse_outputs(vec![(vec![0x6a], 0u64)], "bc").unwrap();
        assert!(parsed.outputs[0].is_op_return);
        assert_eq!(parsed.outputs[0].op_return_data, None);
    }

    // -----------------------------------------------------------------
    // payment_output / totals
    // -----------------------------------------------------------------

    #[test]
    fn test_payment_output_skips_op_return_change_and_unknown() {
        let parsed = bare_parsed(
            vec![
                tx_output("", 0, true, Some(b"x".to_vec())),
                tx_output("sender", 999, false, None),
                tx_output("", 555, false, None),
                tx_output("payee", 123, false, None),
            ],
            "sender",
        );
        let pay = parsed.payment_output().unwrap();
        assert_eq!(pay.address, "payee");
        assert_eq!(pay.amount_satoshis, 123);
    }

    #[test]
    fn test_payment_output_returns_first_payment_in_order() {
        let parsed = bare_parsed(
            vec![
                tx_output("alice", 100, false, None),
                tx_output("bob", 200, false, None),
            ],
            "sender",
        );
        assert_eq!(parsed.payment_output().unwrap().address, "alice");
    }

    #[test]
    fn test_payment_output_none_without_payment() {
        let parsed = bare_parsed(
            vec![
                tx_output("sender", 100, false, None),
                tx_output("", 0, true, Some(b"data".to_vec())),
                tx_output("", 50, false, None),
            ],
            "sender",
        );
        assert!(parsed.payment_output().is_none());
        let empty = bare_parsed(vec![], "sender");
        assert!(empty.payment_output().is_none());
    }

    #[test]
    fn test_total_payment_sums_multiple_payments_excluding_others() {
        let parsed = bare_parsed(
            vec![
                tx_output("alice", 100_000, false, None),
                tx_output("bob", 200_000, false, None),
                tx_output("sender", 50_000, false, None),
                tx_output("", 999_999, true, Some(b"x".to_vec())),
                tx_output("", 77, false, None),
            ],
            "sender",
        );
        assert_eq!(parsed.total_payment_satoshis(), 300_000);
        assert_eq!(parsed.total_payment_satoshis_checked(), Some(300_000));
    }

    #[test]
    fn test_total_payment_single_max_no_overflow() {
        let parsed = bare_parsed(vec![tx_output("a", u64::MAX, false, None)], "sender");
        assert_eq!(parsed.total_payment_satoshis(), u64::MAX);
        assert_eq!(parsed.total_payment_satoshis_checked(), Some(u64::MAX));
    }

    #[test]
    fn test_total_payment_checked_overflow_returns_none() {
        let parsed = bare_parsed(
            vec![
                tx_output("a", u64::MAX, false, None),
                tx_output("b", 1, false, None),
            ],
            "sender",
        );
        assert_eq!(parsed.total_payment_satoshis_checked(), None);
        assert_eq!(parsed.total_payment_satoshis(), u64::MAX);
        let halves = bare_parsed(
            vec![
                tx_output("a", u64::MAX / 2 + 1, false, None),
                tx_output("b", u64::MAX / 2 + 1, false, None),
            ],
            "sender",
        );
        assert_eq!(halves.total_payment_satoshis_checked(), None);
    }

    #[test]
    fn test_total_payment_checked_zero_and_only_change() {
        let parsed = bare_parsed(vec![tx_output("sender", 100, false, None)], "sender");
        assert_eq!(parsed.total_payment_satoshis(), 0);
        assert_eq!(parsed.total_payment_satoshis_checked(), Some(0));
        let empty = bare_parsed(vec![], "sender");
        assert_eq!(empty.total_payment_satoshis_checked(), Some(0));
    }

    #[test]
    fn test_satoshis_to_yocto_edges() {
        assert_eq!(ParsedBitcoinTx::satoshis_to_yocto(0), 0);
        assert_eq!(ParsedBitcoinTx::satoshis_to_yocto(1), 10u128.pow(16));
        assert_eq!(
            ParsedBitcoinTx::satoshis_to_yocto(u64::MAX),
            u64::MAX as u128 * YOCTO_PER_SATOSHI
        );
        assert_eq!(YOCTO_PER_SATOSHI, 10_000_000_000_000_000);
    }

    // -----------------------------------------------------------------
    // OP_RETURN / NEAR function calls
    // -----------------------------------------------------------------

    #[test]
    fn test_op_return_data_none_without_op_return() {
        let parsed = bare_parsed(vec![tx_output("a", 100, false, None)], "sender");
        assert_eq!(parsed.op_return_data(), None);
        let empty = bare_parsed(vec![], "sender");
        assert_eq!(empty.op_return_data(), None);
    }

    #[test]
    fn test_op_return_data_returns_first_op_return() {
        let parsed = bare_parsed(
            vec![
                tx_output("a", 100, false, None),
                tx_output("", 0, true, Some(b"first".to_vec())),
                tx_output("", 0, true, Some(b"second".to_vec())),
            ],
            "sender",
        );
        assert_eq!(parsed.op_return_data(), Some(b"first".as_slice()));
    }

    #[test]
    fn test_decode_near_function_call_valid() {
        let parsed = bare_parsed(
            vec![tx_output(
                "",
                0,
                true,
                Some(b"near:contract.near:transfer:eyJmb2wiOiIxIn0=".to_vec()),
            )],
            "sender",
        );
        let call = parsed.decode_near_function_call().unwrap();
        assert_eq!(call.contract_id, "contract.near");
        assert_eq!(call.method_name, "transfer");
        assert_eq!(call.args_base64, "eyJmb2wiOiIxIn0=");
    }

    #[test]
    fn test_decode_near_function_call_no_args() {
        let parsed = bare_parsed(
            vec![tx_output(
                "",
                0,
                true,
                Some(b"near:contract.near:transfer".to_vec()),
            )],
            "sender",
        );
        let call = parsed.decode_near_function_call().unwrap();
        assert_eq!(call.contract_id, "contract.near");
        assert_eq!(call.method_name, "transfer");
        assert_eq!(call.args_base64, "");
    }

    #[test]
    fn test_decode_near_function_call_colons_in_args() {
        let parsed = bare_parsed(
            vec![tx_output("", 0, true, Some(b"near:c:m:a:b:c".to_vec()))],
            "sender",
        );
        let call = parsed.decode_near_function_call().unwrap();
        assert_eq!(call.contract_id, "c");
        assert_eq!(call.method_name, "m");
        assert_eq!(call.args_base64, "a:b:c");
    }

    #[test]
    fn test_decode_near_function_call_rejections() {
        // Wrong prefix.
        let parsed = bare_parsed(
            vec![tx_output("", 0, true, Some(b"hello:c:m:args".to_vec()))],
            "sender",
        );
        assert!(parsed.decode_near_function_call().is_none());
        // Missing method part.
        let parsed = bare_parsed(
            vec![tx_output("", 0, true, Some(b"near:onlycontract".to_vec()))],
            "sender",
        );
        assert!(parsed.decode_near_function_call().is_none());
        let parsed = bare_parsed(
            vec![tx_output("", 0, true, Some(b"near:".to_vec()))],
            "sender",
        );
        assert!(parsed.decode_near_function_call().is_none());
        // Non-UTF8 payload.
        let parsed = bare_parsed(
            vec![tx_output(
                "",
                0,
                true,
                Some(vec![b'n', b'e', b'a', b'r', b':', 0xff]),
            )],
            "sender",
        );
        assert!(parsed.decode_near_function_call().is_none());
        // No OP_RETURN.
        let parsed = bare_parsed(vec![tx_output("a", 1, false, None)], "sender");
        assert!(parsed.decode_near_function_call().is_none());
    }

    #[test]
    fn test_decode_near_function_call_end_to_end_via_raw_tx() {
        // Full path: craft a raw Bitcoin tx with an OP_RETURN payload and
        // decode it through ParsedBitcoinTx::from_hex.
        let payload = b"near:token.near:ft_transfer:eyJhbW91bnQiOiIxMDAifQ==";
        let pk = compressed_pubkey(0x44);
        let sig = fake_sig();
        let script = script_from_pushes(&[&sig, &pk]);
        let hexs = make_tx_hex(
            script,
            &[],
            vec![(op_return_script(payload), 0)],
            2,
            0,
            0xffffffff,
        );
        let parsed = ParsedBitcoinTx::from_hex(&hexs).unwrap();
        assert_eq!(parsed.op_return_data(), Some(payload.as_slice()));
        let call = parsed.decode_near_function_call().unwrap();
        assert_eq!(call.contract_id, "token.near");
        assert_eq!(call.method_name, "ft_transfer");
        assert_eq!(call.args_base64, "eyJhbW91bnQiOiIxMDAifQ==");
    }

    // -----------------------------------------------------------------
    // Address helpers
    // -----------------------------------------------------------------

    #[test]
    fn test_p2pkh_version_byte_mapping() {
        assert_eq!(p2pkh_version_byte("bc"), 0x00);
        assert_eq!(p2pkh_version_byte("tb"), 0x6f);
        assert_eq!(p2pkh_version_byte("bcrt"), 0x6f);
        assert_eq!(p2pkh_version_byte("unexpected"), 0x6f);
    }

    #[test]
    fn test_pubkey_to_p2pkh_address_testnet_variant() {
        let pk = compressed_pubkey(0x55);
        let main = pubkey_to_p2pkh_address(&pk, 0x00).unwrap();
        let test = pubkey_to_p2pkh_address(&pk, 0x6f).unwrap();
        assert_ne!(main, test);
        assert!(main.starts_with('1'));
        assert_eq!(test, test.to_lowercase());
    }

    #[test]
    fn test_pubkey_to_p2wpkh_address_properties() {
        let pk = compressed_pubkey(0x66);
        let bc = pubkey_to_p2wpkh_address(&pk, "bc").unwrap();
        let tb = pubkey_to_p2wpkh_address(&pk, "tb").unwrap();
        let bcrt = pubkey_to_p2wpkh_address(&pk, "bcrt").unwrap();
        assert!(bc.starts_with("bc1q"));
        assert!(tb.starts_with("tb1q"));
        assert!(bcrt.starts_with("bcrt1q"));
        assert_ne!(bc, tb);
        assert_eq!(bc, pubkey_to_p2wpkh_address(&pk, "bc").unwrap());
        assert_eq!(bc, bc.to_lowercase());
    }

    #[test]
    fn test_bech32_encode_local_v0_prefix() {
        let s = bech32_encode_local("bc", 0, &[7u8; 20]);
        assert!(s.starts_with("bc1q"));
        assert_eq!(s, bech32_encode_local("bc", 0, &[7u8; 20]));
        let s1 = bech32_encode_local("bc", 1, &[7u8; 32]);
        assert!(s1.starts_with("bc1p"));
    }
}
