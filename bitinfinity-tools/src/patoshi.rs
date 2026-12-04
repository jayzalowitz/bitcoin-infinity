//! Read the Bitcoin addresses whose snapshot balances receive Patoshi locks.

use bitcoin::{Address, Network};
use std::collections::HashSet;
use std::path::Path;
use std::str::FromStr;

/// Read a CSV with an optional `address` header, or addresses in the first
/// column of a headerless file. Canonicalize and deduplicate mainnet addresses.
pub fn load_patoshi_addresses_from_reader<R: std::io::Read>(
    reader: R,
) -> Result<HashSet<String>, Box<dyn std::error::Error>> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .trim(csv::Trim::All)
        .from_reader(reader);
    let mut records = reader.records();
    let first = records.next().transpose()?.ok_or("Patoshi CSV is empty")?;
    let mut columns = first
        .iter()
        .enumerate()
        .filter(|(_, field)| field.eq_ignore_ascii_case("address"));
    let header = columns.next();
    if columns.next().is_some() {
        return Err("Patoshi CSV has multiple address columns".into());
    }
    let address_column = header.map_or(0, |(index, _)| index);
    let first_data_row = header.is_none().then_some(Ok(first));

    let mut addresses = HashSet::new();
    for result in first_data_row.into_iter().chain(records) {
        let record = result?;
        let line = record.position().map_or(0, csv::Position::line);
        let address = record.get(address_column).unwrap_or_default();
        let canonical = Address::from_str(address)
            .and_then(|address| address.require_network(Network::Bitcoin))
            .map_err(|error| {
                format!("Invalid mainnet Bitcoin address on Patoshi CSV line {line}: {error}")
            })?;
        addresses.insert(canonical.to_string());
    }
    if addresses.is_empty() {
        return Err("Patoshi CSV has no addresses".into());
    }
    Ok(addresses)
}

pub fn load_patoshi_addresses(
    csv_path: &Path,
) -> Result<HashSet<String>, Box<dyn std::error::Error>> {
    let file = std::fs::File::open(csv_path)?;
    let addresses = load_patoshi_addresses_from_reader(file)?;

    println!(
        "✓ Loaded {} Patoshi addresses from {}",
        addresses.len(),
        csv_path.display()
    );
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE58: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    const SEGWIT: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

    #[test]
    fn reads_headerless_rows_and_canonicalizes_without_lowercasing_base58() {
        let csv = format!(
            " {BASE58} \n{BASE58}\n{}\n\n{SEGWIT}\n",
            SEGWIT.to_uppercase()
        );
        let addresses = load_patoshi_addresses_from_reader(csv.as_bytes()).unwrap();
        assert_eq!(
            addresses,
            HashSet::from([BASE58.to_owned(), SEGWIT.to_owned()])
        );
    }

    #[test]
    fn reads_named_address_column() {
        let csv = format!("block, Address \n1,\"{BASE58}\"\n");
        let addresses = load_patoshi_addresses_from_reader(csv.as_bytes()).unwrap();
        assert_eq!(addresses, HashSet::from([BASE58.to_owned()]));
    }

    #[test]
    fn rejects_invalid_or_empty_csv() {
        for input in [
            "",
            "address\n",
            "address,address\n",
            "address\n1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb\n",
            "address\nmipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn\n",
            "block,address\n1,\n",
            "block,address\n1\n",
            "unknown_header\n1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\n",
        ] {
            assert!(
                load_patoshi_addresses_from_reader(input.as_bytes()).is_err(),
                "{input:?}"
            );
        }
    }
}
