# Bitcoin Infinity Architecture Overview

Bitcoin Infinity uses supported Bitcoin addresses as account IDs in a nearcore-based proof-of-stake runtime.

## Design Goals

- Keep Bitcoin address/key UX intact.
- Measure transaction inclusion under defined workloads and document finality separately.
- Target a lifetime supply limit of 21 million BIT.
- Expose Bitcoin Core-compatible RPC surfaces for existing wallet workflows.

## System Components

- `bitinfinity-btcrpc`: JSON-RPC adapter that accepts Bitcoin Core-style methods and translates to chain-native behavior.
- `bitinfinity-neard`: CLI wrapper that initializes and starts the forked node binary.
- `bitinfinity-tools`: genesis generation, UTXO snapshot processing, key tooling, and CSV import of heuristically attributed Patoshi addresses.
- `near-account-id` (fork): account validation layer extended to accept Bitcoin address formats.
- `nearcore` (fork): consensus/runtime base with Bitcoin-compatible account and signature behavior.

## Data Flow

1. Wallet sends Bitcoin-style RPC request to `bitinfinity-btcrpc`.
2. RPC adapter validates parameters and wallet state.
3. Adapter maps request to chain-native transaction or state query.
4. Runtime verifies signatures and address/account ownership.
5. Transaction executes under PoS finality.
6. Adapter returns Bitcoin-compatible response shape to caller.

## Account Model

Bitcoin Infinity supports Bitcoin address formats as account identifiers:

- P2PKH (`1...`)
- P2SH (`3...`)
- P2WPKH (`bc1q...`)
- P2WSH (`bc1q...` script hash variants)
- P2TR (`bc1p...`)

The account-ID parser can recognize script-hash and Taproot addresses. The original-owner proof checks canonical mainnet P2PKH and P2WPKH addresses by deriving them from a public key.

## Signature Model

- Classical Bitcoin-address ownership uses secp256k1. Protocol v90 adds opt-in ML-DSA-65 signatures alongside secp256k1 for eligible accounts.
- Runtime paths recover/verify key material against Bitcoin-form account identifiers.
- Wallet-facing signing flows are exposed through adapted Bitcoin RPC methods.

## Supply and Emission

- Hard cap target remains 21,000,000 BIT equivalent.
- Epoch reward calculations use the configured inflation rate, total supply, and epoch duration.
- The Patoshi genesis fix preserves each tagged address and its snapshot-derived BIT allocation. The runtime design applies a per-account floor while locked.

See [Tokenomics and Governance](tokenomics-and-governance.md) for details.

## Protocol Limits

Parameters for the checked-in protocol 88 testnet fixture include:

- Gas limit per chunk: 1,000 Tgas
- Max transaction size: 1.5 MiB
- Max contract size: 4 MiB
- Max actions per receipt: 100
- Epoch length: 500 blocks (testnet)
- Transaction validity: 100 blocks

Full parameter tables: [Protocol Limits](protocol-limits.md)

## Compatibility Boundaries

Bitcoin Infinity intentionally adapts or stubs some Bitcoin Core semantics due to architecture differences.

- For method status: [RPC Compatibility Matrix](rpc-compatibility-matrix.md)
- For code mapping and operational behavior: [RPC Error Codes](rpc-error-codes.md)

## Operational Observability

Operational confidence is enforced through:

- unit/integration tests
- strict clippy/fmt checks
- fuzzing (CI smoke + nightly long runs)
- benchmark-runner dry-run checks and full methodology profiles

See [Local Development and Testing](local-dev-and-testing.md) and [TPS Benchmark Methodology](benchmark-methodology.md).
