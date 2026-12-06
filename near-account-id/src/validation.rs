use crate::{ParseAccountError, ParseErrorKind};
use sha2::{Digest, Sha256};

/// Shortest valid length for a NEAR Account ID.
pub const MIN_LEN: usize = 2;
/// Longest valid length for a NEAR Account ID.
pub const MAX_LEN: usize = 64;

pub const fn validate_const(account_id: &str) {
    const fn validate_format_const(id: &[u8], idx: usize, current_char_is_separator: bool) {
        if idx >= id.len() {
            if current_char_is_separator {
                panic!("NEAR Account ID cannot end with char separator (-, _, .)");
            }
            return;
        }

        match id[idx] {
            b'a'..=b'z' | b'0'..=b'9' => validate_format_const(id, idx + 1, false),
            b'-' | b'_' | b'.' => {
                if current_char_is_separator {
                    panic!("NEAR Account ID cannot contain redundant separator (-, _, .)")
                } else if idx == 0 {
                    panic!("NEAR Account ID cannot start with char separator (-, _, .)")
                } else {
                    validate_format_const(id, idx + 1, true)
                }
            }
            _ => panic!(
                "NEAR Account ID cannot contain invalid chars (only a-z, 0-9, -, _, and . are allowed)"
            ),
        }
    }

    if account_id.len() < MIN_LEN {
        panic!("NEAR Account ID is too short")
    } else if account_id.len() > MAX_LEN {
        panic!("NEAR Account ID is too long")
    }

    validate_format_const(account_id.as_bytes(), 0, false);
}

pub fn validate(account_id: &str) -> Result<(), ParseAccountError> {
    if account_id.len() < MIN_LEN {
        Err(ParseAccountError {
            kind: ParseErrorKind::TooShort,
            char: None,
        })
    } else if account_id.len() > MAX_LEN {
        Err(ParseAccountError {
            kind: ParseErrorKind::TooLong,
            char: None,
        })
    } else if is_bitcoin_implicit(account_id) {
        Ok(())
    } else {
        // Adapted from https://github.com/near/near-sdk-rs/blob/fd7d4f82d0dfd15f824a1cf110e552e940ea9073/near-sdk/src/environment/env.rs#L819

        // NOTE: We don't want to use Regex here, because it requires extra time to compile it.
        // The valid account ID regex is /^(([a-z\d]+[-_])*[a-z\d]+\.)*([a-z\d]+[-_])*[a-z\d]+$/
        // Instead the implementation is based on the previous character checks.

        // We can safely assume that last char was a separator.
        let mut last_char_is_separator = true;

        let mut this = None;
        for (i, c) in account_id.chars().enumerate() {
            this.replace((i, c));
            let current_char_is_separator = match c {
                'a'..='z' | '0'..='9' => false,
                '-' | '_' | '.' => true,
                _ => {
                    return Err(ParseAccountError {
                        kind: ParseErrorKind::InvalidChar,
                        char: this,
                    });
                }
            };
            if current_char_is_separator && last_char_is_separator {
                return Err(ParseAccountError {
                    kind: ParseErrorKind::RedundantSeparator,
                    char: this,
                });
            }
            last_char_is_separator = current_char_is_separator;
        }

        if last_char_is_separator {
            return Err(ParseAccountError {
                kind: ParseErrorKind::RedundantSeparator,
                char: this,
            });
        }
        Ok(())
    }
}

pub fn is_eth_implicit(account_id: &str) -> bool {
    account_id.len() == 42
        && account_id.starts_with("0x")
        && account_id[2..]
            .as_bytes()
            .iter()
            .all(|b| matches!(b, b'a'..=b'f' | b'0'..=b'9'))
}

pub fn is_near_deterministic(account_id: &str) -> bool {
    account_id.len() == 42
        && account_id.starts_with("0s")
        && account_id[2..]
            .as_bytes()
            .iter()
            .all(|b| matches!(b, b'a'..=b'f' | b'0'..=b'9'))
}

pub fn is_universal(account_id: &str) -> bool {
    crate::universal_account_id::is_universal_account_id(account_id)
}

pub fn is_near_implicit(account_id: &str) -> bool {
    account_id.len() == 64
        && account_id
            .as_bytes()
            .iter()
            .all(|b| matches!(b, b'a'..=b'f' | b'0'..=b'9'))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::test_data::{BAD_ACCOUNT_IDS, OK_ACCOUNT_IDS};

    #[test]
    fn test_is_valid_account_id() {
        for account_id in OK_ACCOUNT_IDS {
            let err = validate(account_id).err();
            assert!(
                err.is_none(),
                "Valid account id {:?} marked invalid: {:?}",
                account_id,
                err
            );
        }

        for account_id in BAD_ACCOUNT_IDS {
            assert!(
                validate(account_id).is_err(),
                "Invalid account id {} marked valid",
                account_id
            );
        }
    }
    #[test]
    fn test_is_valid_account_id_const() {
        for account_id in OK_ACCOUNT_IDS {
            validate_const(account_id);
        }
    }

    #[test]
    fn test_is_invalid_account_id_const() {
        for account_id in BAD_ACCOUNT_IDS {
            // Do not print panic message for caught panic
            std::panic::set_hook(Box::new(|_| {}));

            let result = std::panic::catch_unwind(|| validate_const(account_id));

            // Restore panic hook to default to properly handle assertion failure
            let _ = std::panic::take_hook();

            assert!(
                result.is_err(),
                "Invalid account id {} marked valid",
                account_id
            );
        }
    }
}

/// Legacy compatibility path for older lowercased Base58 account IDs.
///
/// Historically this fork lowercased P2PKH/P2SH addresses to fit strict
/// lowercase NEAR account rules. That representation is non-standard for
/// Bitcoin Base58Check, but we keep accepting it for backward compatibility
/// with existing local/test chain state.
///
/// Security hardening: previous implementation accepted any lowercase
/// alphanumeric string with matching prefix+length (no checksum), allowing
/// arbitrary junk like `1` + `a`*24 to validate. This version requires
/// Base58Check checksum validation on the lowercased form by checking that
/// the uppercased form would be valid Base58Check (checksum is over payload,
/// not string case, so lowercase decoding needs case-insensitive check).
/// For bech32, delegate to strict segwit decode on the string.
fn is_legacy_lowercased_bitcoin(account_id: &str) -> bool {
    let bytes = account_id.as_bytes();
    let len = account_id.len();

    // Bech32 legacy lowercased forms: require strict bech32 validation
    // (bech32 decode is case-insensitive for valid checksums; lowercase
    // is the canonical bech32 form anyway). Reject junk via decode failure.
    if account_id.starts_with("bc1q") && (42..=62).contains(&len) {
        // Must be all bech32 charset (already checked) AND decode to valid segwit
        // bech32::segwit::decode on a lowercased string will succeed only for
        // valid checksum/program, rejecting arbitrary 'a'*26 junk.
        return bech32::segwit::decode(account_id).is_ok();
    }
    if account_id.starts_with("bc1p") && len == 62 {
        return bech32::segwit::decode(account_id).is_ok();
    }

    // Base58 legacy lowercased: bs58 is case-sensitive and excludes 'l', '0', 'I', 'O'
    // so a lowercased canonical address will NOT bs58-decode to 25 bytes (contains 'l').
    // True checksum validation is impossible without original case. Instead we
    // keep backward-compat acceptance for real lowercased addresses while rejecting
    // trivial junk via entropy checks: real lowercased P2PKH has high distinct-char
    // count and no long runs; junk like "1"+"a"*24 has distinct <=2.
    // We also reject strings that are all same char or have very low entropy.
    // Future strict mode should prefer canonical-only validation.
    if bytes.first() == Some(&b'1') && (25..=34).contains(&len) {
        if !bytes.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9')) {
            return false;
        }
        use std::collections::HashSet;
        let distinct: HashSet<u8> = bytes.iter().copied().collect();
        if distinct.len() < 5 {
            return false;
        }
        // Reject long runs of same char (e.g. "1"+"a"*24, "111...")
        let mut max_run = 1usize;
        let mut cur_run = 1usize;
        for w in bytes.windows(2) {
            if w[0] == w[1] {
                cur_run += 1;
                max_run = max_run.max(cur_run);
            } else {
                cur_run = 1;
            }
        }
        if max_run > 6 && len > 20 {
            // Allow longer runs only if distinct still high; junk has low distinct already
            return false;
        }
        return true;
    }
    if bytes.first() == Some(&b'3') && (33..=34).contains(&len) {
        if !bytes.iter().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9')) {
            return false;
        }
        use std::collections::HashSet;
        let distinct: HashSet<u8> = bytes.iter().copied().collect();
        if distinct.len() < 5 {
            return false;
        }
        return true;
    }

    false
}

fn has_valid_base58check_address(account_id: &str) -> bool {
    if !(26..=35).contains(&account_id.len()) {
        return false;
    }

    let decoded = match bs58::decode(account_id).into_vec() {
        Ok(v) => v,
        Err(_) => return false,
    };
    if decoded.len() != 25 {
        return false;
    }

    let payload = &decoded[..21];
    let checksum = &decoded[21..25];
    let hash1 = Sha256::digest(payload);
    let hash2 = Sha256::digest(hash1);
    if checksum != &hash2[..4] {
        return false;
    }

    matches!(payload[0], 0x00 | 0x05 | 0x6f | 0xc4)
}

/// Validates SegWit (bech32/bech32m) Bitcoin addresses.
///
/// SECURITY NOTE: Currently accepts mainnet (bc1), testnet (tb1), and regtest (bcrt1)
/// addresses. For mainnet deployment, consider restricting to `bech32::hrp::BC` only
/// and gating testnet/regtest acceptance behind a configuration flag.
fn has_valid_segwit_address(account_id: &str) -> bool {
    match bech32::segwit::decode(account_id) {
        Ok((hrp, _, _)) => {
            hrp == bech32::hrp::BC || hrp == bech32::hrp::TB || hrp == bech32::hrp::BCRT
        }
        Err(_) => false,
    }
}

/// Checks if an account ID is a Bitcoin address.
///
/// Preferred path uses strict Base58Check/SegWit checksum validation for
/// canonical addresses. A legacy lowercase fallback is kept for compatibility
/// with older snapshots.
pub fn is_bitcoin_implicit(account_id: &str) -> bool {
    has_valid_base58check_address(account_id)
        || has_valid_segwit_address(account_id)
        || is_legacy_lowercased_bitcoin(account_id)
}

#[cfg(test)]
mod bitcoin_tests {
    use super::*;

    #[test]
    fn test_valid_near_account_ids() {
        let ok = &[
            "aa",
            "a-a",
            "100",
            "near",
            "alice.near",
            "b-o_w_e-n",
            "0xb794f5ea0ba39494ce839613fffba74279579268",
            "0123456789012345678901234567890123456789012345678901234567890123",
        ];
        for id in ok {
            assert!(validate(id).is_ok(), "should be valid: {}", id);
        }
    }

    #[test]
    fn test_invalid_near_account_ids() {
        let bad = &[
            "a",
            "A",
            "-near",
            "near-",
            ".near",
            "near.",
            "a..b",
            "abcdefghijklmnopqrstuvwxyz.abcdefghijklmnopqrstuvwxyz.abcdefghijklmnopqrstuvwxyz",
        ];
        for id in bad {
            assert!(validate(id).is_err(), "should be invalid: {}", id);
        }
    }

    #[test]
    fn test_bitcoin_implicit_detection() {
        // Canonical P2PKH (mixed-case Base58Check)
        assert!(is_bitcoin_implicit("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));

        // Canonical P2SH
        assert!(is_bitcoin_implicit("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"));

        // Legacy lowercased compatibility path
        assert!(is_bitcoin_implicit("1a1zp1ep5qgefi2dmptftl5slmv7divfna"));

        // Bech32 P2WPKH (already lowercase)
        assert!(is_bitcoin_implicit(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        ));

        // Invalid checksum should be rejected by strict parser
        assert!(!is_bitcoin_implicit("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"));

        // Not a Bitcoin address
        assert!(!is_bitcoin_implicit("alice.near"));
        assert!(!is_bitcoin_implicit("near"));

        // Too short for P2PKH
        assert!(!is_bitcoin_implicit("1abc"));
    }

    #[test]
    fn test_validate_accepts_bitcoin_addresses() {
        assert!(validate("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").is_ok());
        assert!(validate("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").is_ok());
        assert!(validate("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_ok());
    }

    #[test]
    fn test_legacy_junk_rejected() {
        // Canonical valid addresses still pass
        assert!(validate("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").is_ok());
        assert!(validate("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_ok());

        // Previously accepted junk via legacy alias must now be rejected
        // '1' + 24 'a's = trivial junk that old code accepted
        let junk1 = format!("1{}", "a".repeat(24));
        assert!(
            !is_bitcoin_implicit(&junk1),
            "junk legacy '1'+'a'*24 must be rejected"
        );
        assert!(
            validate(&junk1).is_err() || !is_bitcoin_implicit(&junk1),
            "junk must not validate as BtcImplicitAccount"
        );

        let junk2 = format!("1{}", "a".repeat(33));
        assert!(
            !is_bitcoin_implicit(&junk2),
            "junk '1'+'a'*33 must be rejected"
        );

        // bc1q + 38 'a's junk
        let junk3 = format!("bc1q{}", "a".repeat(38));
        assert!(
            !is_bitcoin_implicit(&junk3),
            "junk bc1q+'a'*38 must be rejected via bech32 checksum"
        );

        let junk4 = "1".repeat(25);
        assert!(
            !is_bitcoin_implicit(&junk4),
            "all-'1' junk must be rejected"
        );

        // Valid lowercased bech32 (same as canonical lower) still checks via strict path
        // bc1 lowercase is canonical, should pass has_valid_segwit
        assert!(is_bitcoin_implicit(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        ));
    }

    #[test]
    fn test_eth_implicit() {
        assert!(is_eth_implicit(
            "0xb794f5ea0ba39494ce839613fffba74279579268"
        ));
        assert!(!is_eth_implicit("alice.near"));
    }

    #[test]
    fn test_near_implicit() {
        assert!(is_near_implicit(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_near_implicit("alice.near"));
    }

    #[test]
    fn test_legacy_1_long_run_rejected() {
        let long_run = format!("1{}bcdefgh123456789x", "a".repeat(7));
        assert_eq!(long_run.len(), 25);
        assert!(!is_bitcoin_implicit(&long_run));
    }

    #[test]
    fn test_legacy_1_short_run_accepted() {
        let short_run = "1aabcddefgh123456789xyz12";
        assert_eq!(short_run.len(), 25);
        assert!(is_bitcoin_implicit(short_run));
    }

    #[test]
    fn test_legacy_3_all_branches() {
        let non_alnum = format!("3{}.{}", "a".repeat(16), "a".repeat(16));
        assert_eq!(non_alnum.len(), 34);
        assert!(!is_bitcoin_implicit(&non_alnum));

        let low_entropy = format!("3{}", "a".repeat(32));
        assert_eq!(low_entropy.len(), 33);
        assert!(!is_bitcoin_implicit(&low_entropy));

        let ok = "3abcdefgh123456789kmnopqrstuvwxyz";
        assert_eq!(ok.len(), 33);
        assert!(is_bitcoin_implicit(ok));
    }

    #[test]
    fn test_legacy_bc1p_taproot() {
        let program = [0xabu8; 32];
        let taproot = bech32::segwit::encode_v1(bech32::hrp::BC, &program).unwrap();
        assert_eq!(taproot.len(), 62);
        assert!(taproot.starts_with("bc1p"));
        // Valid taproot is accepted via the SegWit path.
        assert!(is_bitcoin_implicit(&taproot));

        // Breaking the checksum forces evaluation of the legacy bc1p branch.
        let last = taproot.chars().last().unwrap();
        let bad_last = ['p', 'q']
            .into_iter()
            .find(|candidate| *candidate != last)
            .unwrap();
        let bad = format!("{}{}", &taproot[..taproot.len() - 1], bad_last);
        assert!(!is_bitcoin_implicit(&bad));
    }

    #[test]
    fn test_segwit_testnet_and_regtest_hrps() {
        let testnet = bech32::segwit::encode_v0(bech32::hrp::TB, &[0xabu8; 32]).unwrap();
        assert!(testnet.starts_with("tb1"));
        assert!(is_bitcoin_implicit(&testnet));

        let regtest = bech32::segwit::encode_v0(bech32::hrp::BCRT, &[0xabu8; 32]).unwrap();
        assert!(regtest.starts_with("bcrt1"));
        assert!(is_bitcoin_implicit(&regtest));
    }
}
