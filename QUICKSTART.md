# Bitcoin Infinity Quick Start

## Build and run a local testnet

The end-to-end script starts a disposable single-node network, generates a Bitcoin key for a funded test account, and exercises the wallet RPC adapter. It uses the forked `neard` binary and requires Rust, `curl`, `jq`, and `lsof`.

From the repository root, run

```bash
(cd nearcore && cargo build --locked --release -p neard)
NEARD_BIN="$PWD/nearcore/target/release/neard" ./scripts/e2e_testnet.sh
```

The script writes its report under `.context/e2e/` by default and stops its test services on exit. Read the recorded RPC sequence for creating, signing, finalizing, and broadcasting a test transaction. [PSBT walkthrough](docs/sparrow-testnet-walkthrough.md) · [Wallet compatibility](docs/rpc-compatibility-matrix.md)

## Generate and check a genesis file

The following example generates synthetic balances and verifies that account allocations sum to the declared BIT supply.

```bash
cargo run -p bitinfinity-tools -- generate-genesis \
  --testnet --num-accounts 100 --chain-id bitinfinity-testnet \
  --output-dir .context/example-genesis
cargo run -p bitinfinity-tools -- verify-genesis \
  --genesis .context/example-genesis/genesis.json
```

For a snapshot import, supply a Bitcoin UTXO snapshot with `--utxo-snapshot`. A satoshi in a supported output maps to 10¹⁶ yoctoBIT on the new ledger. An optional `--patoshi-csv` tags funded canonical mainnet P2PKH and P2WPKH accounts for the v89 balance floor. [Genesis verification](docs/genesis-determinism-check.md) · [Patoshi floor policy](docs/tokenomics-and-governance.md#patoshi-floor-policy)

## Account and network configuration

Bitcoin Infinity uses an account-based ledger. For supported addresses the runtime can recover a Bitcoin public key and check it against the account ID. Ordinary transfers, Patoshi operations, and post-quantum enrollment each have their own authorization rules. [RPC integration](docs/rpc-integration-playbook.md) · [Account enrollment](docs/wallet-operations-guide.md#post-quantum-bitcoin-address-accounts)

The checked-in testnet genesis starts at protocol 88. A network’s active protocol version determines which features it accepts. The dated launch records identify their release candidate and planned window. [Launch checklist](docs/mainnet-go-no-go-checklist.md)
