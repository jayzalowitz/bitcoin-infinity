//! Synthesize UTXOs from NEAR account balances for Bitcoin wallet compatibility.
//!
//! Since Bitcoin Infinity is account-based (NEAR), we synthesize a single
//! UTXO per address from the account balance. This allows Bitcoin wallets
//! to see spendable coins via the `listunspent` RPC method.

use sha2::{Digest, Sha256};

/// A synthetic UTXO generated from an account balance.
#[derive(Debug)]
pub struct SyntheticUtxo {
    /// Deterministic txid derived from account_id.
    ///
    /// This must remain stable across blocks so wallet coin-control locks
    /// (`lockunspent`) remain effective.
    pub txid: String,
    /// Always 0 (single output per synthetic tx)
    pub vout: u32,
    /// The account/address this UTXO belongs to
    pub address: String,
    /// Amount in BTC
    pub amount_btc: f64,
    /// Amount in satoshis
    pub amount_satoshis: u64,
    /// Always 6 (account-based = always confirmed)
    pub confirmations: u64,
    /// Whether this UTXO is spendable
    pub spendable: bool,
    /// The scriptPubKey hex (synthetic P2PKH)
    pub script_pub_key: String,
}

impl SyntheticUtxo {
    /// Get the deterministic synthetic txid for an account/address.
    pub fn txid_for_account(account_id: &str) -> String {
        Self::deterministic_txid(account_id)
    }

    /// Create a synthetic UTXO from an account balance.
    ///
    /// The txid is deterministic based on account ID only, so wallets can
    /// reliably reference and lock individual synthetic outputs.
    pub fn from_account(account_id: &str, balance_satoshis: u64) -> Self {
        let txid = Self::txid_for_account(account_id);
        let amount_btc = balance_satoshis as f64 / 100_000_000.0;

        // Derive scriptPubKey from address format
        let script_pub_key = Self::derive_script_pub_key(account_id);

        SyntheticUtxo {
            txid,
            vout: 0,
            address: account_id.to_string(),
            amount_btc,
            amount_satoshis: balance_satoshis,
            confirmations: 6,
            spendable: true,
            script_pub_key,
        }
    }

    /// Generate a deterministic txid from account_id.
    fn deterministic_txid(account_id: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"bitinfinity-utxo:");
        hasher.update(account_id.as_bytes());
        let hash1 = hasher.finalize();
        // Double SHA256 like Bitcoin
        let hash2 = Sha256::digest(&hash1);
        hex::encode(hash2)
    }

    /// Derive a synthetic 20-byte pubkey hash from account_id.
    fn account_to_pubkey_hash(account_id: &str) -> [u8; 20] {
        let hash = Sha256::digest(account_id.as_bytes());
        let mut result = [0u8; 20];
        result.copy_from_slice(&hash[..20]);
        result
    }

    /// Derive scriptPubKey from address format.
    /// For bech32 addresses: decode witness program from bech32 encoding.
    /// For base58 addresses: decode pubkey/script hash from base58check.
    /// SECURITY: previously fell back to synthetic P2PKH from hash of account_id
    /// for unrecognized formats, breaking coin-control checks. Now returns
    /// empty (caller treats as unknown script) – caller should reject unknown.
    fn derive_script_pub_key(account_id: &str) -> String {
        // Bech32 SegWit (P2WPKH): bc1q... or tb1q...
        if account_id.starts_with("bc1q")
            || account_id.starts_with("tb1q")
            || account_id.starts_with("bcrt1q")
        {
            if let Some(program) = Self::decode_bech32_program(account_id) {
                if program.len() == 20 {
                    return format!("0014{}", hex::encode(&program));
                }
            }
        }
        // Bech32m Taproot (P2TR): bc1p... or tb1p...
        if account_id.starts_with("bc1p")
            || account_id.starts_with("tb1p")
            || account_id.starts_with("bcrt1p")
        {
            if let Some(program) = Self::decode_bech32_program(account_id) {
                if program.len() == 32 {
                    return format!("5120{}", hex::encode(&program));
                }
            }
        }
        // P2SH: starts with 3 (mainnet) or 2 (testnet)
        if account_id.starts_with('3') || account_id.starts_with('2') {
            if let Ok(decoded) = bs58::decode(account_id).into_vec() {
                if decoded.len() >= 25 {
                    return format!("a914{}87", hex::encode(&decoded[1..21]));
                }
            }
        }
        // P2PKH: starts with 1 (mainnet), m/n (testnet)
        if account_id.starts_with('1') || account_id.starts_with('m') || account_id.starts_with('n')
        {
            if let Ok(decoded) = bs58::decode(account_id).into_vec() {
                if decoded.len() >= 25 {
                    return format!("76a914{}88ac", hex::encode(&decoded[1..21]));
                }
            }
        }
        // SECURITY: reject unrecognized formats (return empty, caller must reject)
        // Previously returned synthetic P2PKH from hash, which broke coin-control.
        String::new()
    }

    /// Decode bech32/bech32m address to extract the witness program bytes.
    fn decode_bech32_program(addr: &str) -> Option<Vec<u8>> {
        // Find the separator '1' (last occurrence)
        let sep_pos = addr.rfind('1')?;
        let data_part = &addr[sep_pos + 1..];
        // Skip first char (witness version), decode 5-bit to 8-bit
        const BECH32_CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let data5: Vec<u8> = data_part
            .chars()
            .filter_map(|c| BECH32_CHARSET.find(c).map(|i| i as u8))
            .collect();
        if data5.len() <= 7 {
            return None;
        } // too short (version + min data + 6 checksum)
          // Skip version byte (index 0), remove 6 checksum bytes
        let payload5 = &data5[1..data5.len() - 6];
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        let mut program = Vec::new();
        for &val in payload5 {
            acc = (acc << 5) | (val as u32);
            bits += 5;
            while bits >= 8 {
                bits -= 8;
                program.push(((acc >> bits) & 0xff) as u8);
            }
        }
        Some(program)
    }

    /// Derive a P2WPKH bech32 address from a 20-byte pubkey hash.
    /// Used by importpubkey to derive watch-only address from a public key.
    pub fn derive_script_pub_key_address(pubkey_hash: &[u8], bech32_hrp: &str) -> String {
        if pubkey_hash.len() != 20 {
            return String::new();
        }
        // Bech32 encode witness version 0 + 20-byte program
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

        let mut data5 = vec![0u8]; // witness version 0
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for &byte in pubkey_hash {
            acc = (acc << 8) | (byte as u32);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                data5.push(((acc >> bits) & 31) as u8);
            }
        }
        // Padding for residual bits is unreachable for 20-byte programs (160 % 5 == 0).
        // Kept assert for future 32-byte support; branch removed for coverage.
        debug_assert_eq!(bits, 0);

        let mut values = hrp_expand(bech32_hrp);
        values.extend_from_slice(&data5);
        values.extend_from_slice(&[0u8; 6]);
        let polymod_val = polymod(&values) ^ 1;
        let checksum: Vec<u8> = (0..6)
            .map(|i| ((polymod_val >> (5 * (5 - i))) & 31) as u8)
            .collect();

        let mut result = String::from(bech32_hrp);
        result.push('1');
        for &d in data5.iter().chain(checksum.iter()) {
            result.push(CHARSET[d as usize] as char);
        }
        result
    }

    /// Convert to JSON for the listunspent response.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "txid": self.txid,
            "vout": self.vout,
            "address": self.address,
            "scriptPubKey": self.script_pub_key,
            "amount": self.amount_btc,
            "confirmations": self.confirmations,
            "spendable": self.spendable,
            "solvable": true,
            "safe": true
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deterministic_txid() {
        let txid1 = SyntheticUtxo::deterministic_txid("1abc123");
        let txid2 = SyntheticUtxo::deterministic_txid("1abc123");
        let txid3 = SyntheticUtxo::deterministic_txid("1def456");

        // Same inputs = same txid
        assert_eq!(txid1, txid2);
        // Different addresses = different txid
        assert_ne!(txid1, txid3);
        // Should be 64 hex chars (32 bytes)
        assert_eq!(txid1.len(), 64);
    }

    #[test]
    fn test_from_account() {
        // Valid P2PKH address should produce scriptPubKey
        let utxo = SyntheticUtxo::from_account("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 50_000_000);
        assert_eq!(utxo.vout, 0);
        assert_eq!(utxo.amount_btc, 0.5);
        assert_eq!(utxo.amount_satoshis, 50_000_000);
        assert_eq!(utxo.confirmations, 6);
        assert!(utxo.spendable);
        assert!(utxo.script_pub_key.starts_with("76a914"));
        assert!(utxo.script_pub_key.ends_with("88ac"));
        assert_eq!(
            utxo.txid,
            SyntheticUtxo::txid_for_account("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        );

        // Unrecognized formats now return empty script (rejected by caller)
        let unknown_utxo = SyntheticUtxo::from_account("not-a-bitcoin-address", 10_000_000);
        assert!(
            unknown_utxo.script_pub_key.is_empty(),
            "unknown script format should return empty, not synthetic P2PKH"
        );
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    fn expected_txid(account_id: &str) -> String {
        let mut hasher = sha2::Sha256::new();
        hasher.update(b"bitinfinity-utxo:");
        hasher.update(account_id.as_bytes());
        hex::encode(sha2::Sha256::digest(&hasher.finalize()))
    }

    fn b58_addr(version_byte: u8, hash20: [u8; 20]) -> String {
        let mut payload = vec![version_byte];
        payload.extend_from_slice(&hash20);
        let checksum = sha2::Sha256::digest(&sha2::Sha256::digest(&payload));
        payload.extend_from_slice(&checksum[..4]);
        bs58::encode(&payload).into_string()
    }

    /// Craft a fake bech32 address decoding to `payload5_len` zero 5-bit
    /// groups (witness-version + payload + 6 checksum chars, all 'q').
    /// `prefix` includes the separator '1' (e.g. "bc1q").
    fn fake_bech32(prefix: &str, payload5_len: usize) -> String {
        let mut s = prefix.to_string();
        s.push_str(&"q".repeat(payload5_len));
        s
    }

    // -----------------------------------------------------------------
    // deterministic txid
    // -----------------------------------------------------------------

    #[test]
    fn test_deterministic_txid_matches_double_sha256() {
        for id in [
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "",
            "bc1qexample",
            "not-a-bitcoin-address",
        ] {
            assert_eq!(SyntheticUtxo::deterministic_txid(id), expected_txid(id));
            assert_eq!(SyntheticUtxo::txid_for_account(id), expected_txid(id));
        }
    }

    #[test]
    fn test_deterministic_txid_is_lowercase_hex() {
        let txid = SyntheticUtxo::deterministic_txid("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
        assert_eq!(txid.len(), 64);
        assert!(txid
            .chars()
            .all(|c| c.is_ascii_hexdigit() && c == c.to_ascii_lowercase()));
        assert_eq!(hex::decode(&txid).unwrap().len(), 32);
    }

    #[test]
    fn test_txid_stable_across_balance() {
        let a = SyntheticUtxo::from_account("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 0);
        let b = SyntheticUtxo::from_account("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 999_000_000);
        assert_eq!(a.txid, b.txid);
    }

    // -----------------------------------------------------------------
    // account_to_pubkey_hash
    // -----------------------------------------------------------------

    #[test]
    fn test_account_to_pubkey_hash_matches_sha256() {
        for id in [
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        ] {
            let got = SyntheticUtxo::account_to_pubkey_hash(id);
            let hash = sha2::Sha256::digest(id.as_bytes());
            assert_eq!(&got[..], &hash[..20]);
            assert_eq!(got.len(), 20);
        }
    }

    #[test]
    fn test_account_to_pubkey_hash_deterministic_and_sensitive() {
        assert_eq!(
            SyntheticUtxo::account_to_pubkey_hash("x"),
            SyntheticUtxo::account_to_pubkey_hash("x")
        );
        assert_ne!(
            SyntheticUtxo::account_to_pubkey_hash("x"),
            SyntheticUtxo::account_to_pubkey_hash("y")
        );
    }

    // -----------------------------------------------------------------
    // from_account: amounts and metadata
    // -----------------------------------------------------------------

    #[test]
    fn test_from_account_amounts_and_metadata() {
        let u = SyntheticUtxo::from_account("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 0);
        assert_eq!(u.amount_satoshis, 0);
        assert_eq!(u.amount_btc, 0.0);
        assert_eq!(u.address, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");

        let u = SyntheticUtxo::from_account("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 1);
        assert!((u.amount_btc - 1e-8).abs() < 1e-18);

        let u = SyntheticUtxo::from_account("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 100_000_000);
        assert_eq!(u.amount_btc, 1.0);

        let u = SyntheticUtxo::from_account("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", u64::MAX);
        assert_eq!(u.amount_satoshis, u64::MAX);
        assert!(u.amount_btc.is_finite() && u.amount_btc > 0.0);
    }

    #[test]
    fn test_from_account_unknown_and_empty_addresses() {
        for id in ["", "alice.near", "0xabc", "not-a-bitcoin-address", "1"] {
            let u = SyntheticUtxo::from_account(id, 10_000_000);
            assert!(u.script_pub_key.is_empty(), "id: {id}");
            assert_eq!(u.address, id);
            assert_eq!(u.txid, expected_txid(id));
        }
    }

    #[test]
    fn test_from_account_p2pkh_main_and_test() {
        let hash = [0x7e; 20];
        let main_addr = b58_addr(0x00, hash);
        assert!(main_addr.starts_with('1'), "addr: {main_addr}");
        let u = SyntheticUtxo::from_account(&main_addr, 5_000_000);
        assert_eq!(u.script_pub_key, format!("76a914{}88ac", hex::encode(hash)));

        // Testnet version 0x6f addresses start with 'm' or 'n'.
        let test_addr = b58_addr(0x6f, hash);
        assert!(
            test_addr.starts_with('m') || test_addr.starts_with('n'),
            "addr: {test_addr}"
        );
        let u = SyntheticUtxo::from_account(&test_addr, 5_000_000);
        assert_eq!(u.script_pub_key, format!("76a914{}88ac", hex::encode(hash)));
    }

    #[test]
    fn test_from_account_bech32_short_fallthrough() {
        // Prefixed like bech32 but too short to decode a program: empty script.
        for id in [
            "bc1qshort",
            "tb1qshort",
            "bcrt1qshort",
            "bc1pshort",
            "tb1pshort",
        ] {
            let u = SyntheticUtxo::from_account(id, 1_000_000);
            assert!(u.script_pub_key.is_empty(), "id: {id}");
        }
    }

    #[test]
    fn test_from_account_p2sh_main_and_test() {
        let hash = [0x9a; 20];
        let main = b58_addr(0x05, hash);
        assert!(main.starts_with('3'), "addr: {main}");
        let u = SyntheticUtxo::from_account(&main, 5_000_000);
        assert_eq!(u.script_pub_key, format!("a914{}87", hex::encode(hash)));

        let testnet = b58_addr(0xc4, hash);
        assert!(testnet.starts_with('2'), "addr: {testnet}");
        let u = SyntheticUtxo::from_account(&testnet, 5_000_000);
        assert_eq!(u.script_pub_key, format!("a914{}87", hex::encode(hash)));
    }

    #[test]
    fn test_from_account_p2wpkh_bech32_roundtrip() {
        let hash = [0xab; 20];
        for hrp in ["bc", "tb", "bcrt"] {
            let addr = SyntheticUtxo::derive_script_pub_key_address(&hash, hrp);
            assert!(addr.starts_with(&format!("{hrp}1q")), "addr: {addr}");
            let u = SyntheticUtxo::from_account(&addr, 5_000_000);
            assert_eq!(u.script_pub_key, format!("0014{}", hex::encode(hash)));
        }
    }

    #[test]
    fn test_from_account_p2tr_fake_bech32() {
        // 32-byte program = 52 five-bit groups; total after prefix '1':
        // version(1) + payload(52) + checksum(6) = 59 chars, all 'q' -> 32 zero bytes.
        for prefix in ["bc1p", "tb1p", "bcrt1p"] {
            let addr = fake_bech32(prefix, 58);
            let u = SyntheticUtxo::from_account(&addr, 5_000_000);
            assert_eq!(u.script_pub_key, format!("5120{}", "00".repeat(32)));
        }
        // Wrong length (20-byte program in a p-variant) falls through to empty.
        let addr = fake_bech32("bc1p", 38);
        let u = SyntheticUtxo::from_account(&addr, 5_000_000);
        assert!(u.script_pub_key.is_empty());
        // Wrong length (32-byte program in a q-variant) is rejected too.
        let addr = fake_bech32("bc1q", 58);
        let u = SyntheticUtxo::from_account(&addr, 5_000_000);
        assert!(u.script_pub_key.is_empty());
    }

    #[test]
    fn test_from_account_p2sh_short_decode_fallthrough() {
        // Starts with '3'/'2' but decodes to <25 bytes (valid base58, short payload)
        // Covers line 115: inner `if len >=25` false branch -> falls through to next checks.
        for addr in ["3111", "2111", "3llllllll", "2llllllll"] {
            let u = SyntheticUtxo::from_account(addr, 1_000_000);
            // Short payloads must not return P2SH script; fall through to empty (no valid version)
            // Even if decode succeeds with short len, from_account returns empty because no branch matches.
            assert!(
                u.script_pub_key.is_empty() || !u.script_pub_key.starts_with("a914"),
                "short P2SH-like {addr} must not produce P2SH script"
            );
        }
    }

    #[test]
    fn test_from_account_base58_short_and_invalid() {
        // Starts with '1' but decodes too short.
        let u = SyntheticUtxo::from_account("111", 1_000_000);
        assert!(u.script_pub_key.is_empty());
        // Contains '0' which is not in the base58 alphabet.
        let u = SyntheticUtxo::from_account("1a1zp1ep5qgefi2dmptftl5slmv7divfn0", 1_000_000);
        assert!(u.script_pub_key.is_empty());
        // Starts with '3' but invalid base58.
        let u = SyntheticUtxo::from_account("3000", 1_000_000);
        assert!(u.script_pub_key.is_empty());
    }

    // -----------------------------------------------------------------
    // decode_bech32_program
    // -----------------------------------------------------------------

    #[test]
    fn test_decode_bech32_program_roundtrip() {
        let hash = [0xcd; 20];
        for hrp in ["bc", "tb", "bcrt"] {
            let addr = SyntheticUtxo::derive_script_pub_key_address(&hash, hrp);
            let program = SyntheticUtxo::decode_bech32_program(&addr).unwrap();
            assert_eq!(program, hash.to_vec());
        }
    }

    #[test]
    fn test_decode_bech32_program_p2tr_32_bytes() {
        let addr = fake_bech32("bc1p", 58);
        let program = SyntheticUtxo::decode_bech32_program(&addr).unwrap();
        assert_eq!(program, vec![0u8; 32]);
    }

    #[test]
    fn test_decode_bech32_program_rejections() {
        assert_eq!(SyntheticUtxo::decode_bech32_program(""), None);
        assert_eq!(SyntheticUtxo::decode_bech32_program("abc"), None);
        assert_eq!(SyntheticUtxo::decode_bech32_program("1"), None);
        assert_eq!(SyntheticUtxo::decode_bech32_program("a1qz"), None);
        assert_eq!(SyntheticUtxo::decode_bech32_program("bc1qshort"), None);
        // No separator at all.
        assert_eq!(SyntheticUtxo::decode_bech32_program("qqqqqqqq"), None);
    }

    // -----------------------------------------------------------------
    // derive_script_pub_key_address / to_json
    // -----------------------------------------------------------------

    #[test]
    fn test_derive_script_pub_key_address_properties() {
        let hash = [0x11; 20];
        let addr = SyntheticUtxo::derive_script_pub_key_address(&hash, "bc");
        assert!(addr.starts_with("bc1q"));
        assert_eq!(addr.len(), 42);
        assert_eq!(
            addr,
            SyntheticUtxo::derive_script_pub_key_address(&hash, "bc")
        );
        let other = SyntheticUtxo::derive_script_pub_key_address(&[0x12; 20], "bc");
        assert_ne!(addr, other);
        for hrp in ["tb", "bcrt"] {
            let a = SyntheticUtxo::derive_script_pub_key_address(&hash, hrp);
            assert!(a.starts_with(&format!("{hrp}1q")));
        }
    }

    #[test]
    fn test_derive_script_pub_key_address_rejects_bad_length() {
        assert_eq!(SyntheticUtxo::derive_script_pub_key_address(&[], "bc"), "");
        assert_eq!(
            SyntheticUtxo::derive_script_pub_key_address(&[1u8; 19], "bc"),
            ""
        );
        assert_eq!(
            SyntheticUtxo::derive_script_pub_key_address(&[1u8; 21], "bc"),
            ""
        );
        assert_eq!(
            SyntheticUtxo::derive_script_pub_key_address(&[1u8; 32], "bc"),
            ""
        );
    }

    #[test]
    fn test_to_json_fields() {
        let u = SyntheticUtxo::from_account("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 50_000_000);
        let j = u.to_json();
        assert_eq!(j["txid"], u.txid);
        assert_eq!(j["vout"], 0);
        assert_eq!(j["address"], u.address);
        assert_eq!(j["scriptPubKey"], u.script_pub_key);
        assert_eq!(j["amount"], 0.5);
        assert_eq!(j["confirmations"], 6);
        assert_eq!(j["spendable"], true);
        assert_eq!(j["solvable"], true);
        assert_eq!(j["safe"], true);
    }
}
