# Genesis Determinism Check

This guide documents launch gate #9 verification:

- same genesis input -> same `genesis.json` SHA256 hash across reruns.

It also runs `bitinfinity-tools verify-genesis` on each generated file, providing gate #10 supply reconciliation evidence:

- `declared_total_supply` from genesis metadata
- `computed_total_supply` from `sum(account.amount + account.locked)` using `u128` arithmetic
- reconciliation status (`reconciled=true`)
- record counts (account/access-key/data)

## Run Determinism Check

```bash
# Default deterministic fixture (synthetic testnet input)
./scripts/launch/check_genesis_determinism.sh --testnet

# Default deterministic fixture + pinned expected SHA256
./scripts/launch/check_genesis_determinism.sh --testnet --expected-hash 1580e0384c29822594b43348dac5c2aa9d3f5074adf1785f4e842202c7a077d1

# Explicit deterministic fixture size/time
./scripts/launch/check_genesis_determinism.sh --testnet --num-accounts 100 --genesis-time 2026-01-01T00:00:00Z

# Emit machine-readable summary
./scripts/launch/check_genesis_determinism.sh --testnet --json-out /tmp/genesis-determinism.json
```

## Snapshot Mode (Mainnet Signoff)

```bash
# Real snapshot verification (same snapshot file, same config, same hash)
./scripts/launch/check_genesis_determinism.sh --utxo-snapshot /path/to/utxo.dat --genesis-time 2026-01-01T00:00:00Z

# Snapshot + optional CSV of heuristically attributed Patoshi addresses
./scripts/launch/check_genesis_determinism.sh --utxo-snapshot /path/to/utxo.dat --patoshi-csv /path/to/patoshi.csv --genesis-time 2026-01-01T00:00:00Z
```

Use the same `--patoshi-csv` contents for both runs. Use mainnet Bitcoin addresses in the `address` column, or in the first column for a headerless CSV. Genesis requires each funded snapshot address matched by the CSV to be canonical mainnet P2PKH or P2WPKH. Each tagged account keeps its original address and snapshot-derived BIT allocation.

## Readiness Integration

`run_readiness_gate.sh` runs this checker in smoke/full modes using a deterministic synthetic fixture:

```bash
./scripts/launch/check_genesis_determinism.sh --testnet --num-accounts 100 --chain-id bitinfinity-mainnet --genesis-time 2026-01-01T00:00:00Z --expected-hash 1580e0384c29822594b43348dac5c2aa9d3f5074adf1785f4e842202c7a077d1
```

The pinned fixture hash catches deterministic-but-unintended genesis output drift in CI and local readiness runs.
If the fixture hash is intentionally rotated, override the readiness default with `GENESIS_FIXTURE_EXPECTED_HASH=<new_sha256>`.

For final launch signoff, run snapshot mode explicitly and attach the JSON/text output to go/no-go records.

## Direct Supply Reconciliation

You can verify any existing genesis artifact directly:

```bash
bitinfinity-tools verify-genesis --genesis /path/to/genesis.json --json-out /tmp/genesis-verify.json
```

To reconcile against Bitcoin snapshot metadata (`gettxoutsetinfo`) for launch gate #10 signoff, see `snapshot-supply-reconciliation.md`.
