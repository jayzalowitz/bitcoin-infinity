# Bitcoin Infinity

Bitcoin Infinity uses nearcore’s proof-of-stake runtime to execute transfers and WebAssembly contracts on its own ledger. A Bitcoin snapshot can supply the initial BIT allocations. A holder of a supported Bitcoin key can authorize a transaction for the corresponding address on Bitcoin Infinity.

The checked-in testnet configuration uses one validator and one shard. Public network deployment, validator distribution, and measured finality depend on the particular network. [Documentation](https://jayzalowitz.github.io/bitcoin-infinity/) · [Quick start](QUICKSTART.md) · [Architecture](docs/architecture-overview.md)

[Hybrid RPC TLS](docs/rpc-integration-playbook.md#remote-rpc-over-hybrid-tls-13) · [Post-quantum accounts](docs/wallet-operations-guide.md#post-quantum-bitcoin-address-accounts) · [Validator rotation](docs/validator-operations-runbook.md#protocol-90-post-quantum-rotation)

## Repository structure

```
bitinfinity-btcrpc/     Bitcoin Core-style JSON-RPC adapter
bitinfinity-tools/      UTXO snapshot parser, genesis builder, Patoshi address CSV importer
bitinfinity-neard/      CLI wrapper for the forked neard binary
bitinfinity-pq/         Post-quantum (ML-DSA-65 / FIPS 204) cryptography
bitinfinity-token/      BIT token validation
near-account-id/        Forked near-account-id: accepts Bitcoin addresses as account IDs
nearcore/               Forked nearcore: secp256k1 signature verification, BTC accounts
docs/                   GitHub Pages site
genesis-testnet/        Testnet genesis.json and config
deploy/                 Deployment manifests
scripts/                Ops and verification scripts
```

## Quick start

See [QUICKSTART.md](QUICKSTART.md) for step-by-step instructions to:
- Generate a Bitcoin Infinity keypair
- Boot a local testnet node
- Connect Sparrow Wallet
- Send your first transaction

## Connect your Bitcoin wallet

The RPC adapter supports selected Bitcoin Core wallet calls. Check the methods your wallet uses against the [RPC compatibility matrix](docs/rpc-compatibility-matrix.md).

```bash
# Start the RPC proxy (needs a running nearcore node)
cargo run -p bitinfinity-btcrpc

# In Sparrow Wallet: File → Preferences → Server → Bitcoin Core
# Host: 127.0.0.1  Port: 8332  Use SSL: No
```

## Build

```bash
# All three binaries
cargo build --release

# Individual
cargo build --release -p bitinfinity-btcrpc
cargo build --release -p bitinfinity-tools
cargo build --release -p bitinfinity-neard
```

## Test

```bash
cargo test --workspace
cargo test --manifest-path near-account-id/Cargo.toml
```

## Run CI checks locally

```bash
# Lint / format parity with CI
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path near-account-id/Cargo.toml --all-targets -- -D warnings
cargo fmt --all -- --check
cargo fmt --manifest-path near-account-id/Cargo.toml --all -- --check

# Security audit parity with CI
cargo audit
cargo audit --file near-account-id/Cargo.lock

# Extra CI smoke checks
./scripts/check_auth_coverage.sh
bash -n scripts/benchmark/run_tps_profiles.sh
./scripts/benchmark/run_tps_profiles.sh --dry-run --skip-build --profile all --metrics-interval 1
```

## Run launch-readiness gates locally

```bash
# Fast readiness checks
./scripts/launch/run_readiness_gate.sh --smoke

# Full launch gate (build/test/lint/fmt/audit + smoke checks)
./scripts/launch/run_readiness_gate.sh --full

# Add nightly fuzz smoke runs
./scripts/launch/run_readiness_gate.sh --full --include-fuzz

# Enforce 7-day nightly fuzz health gate (launch gate #4)
./scripts/launch/run_readiness_gate.sh --full --check-nightly-fuzz-health

# Enforce nightly fuzz health with explicit workflow/window criteria
./scripts/launch/run_readiness_gate.sh --full --check-nightly-fuzz-health --nightly-fuzz-branch main --nightly-fuzz-workflow "Nightly Fuzz" --nightly-fuzz-window-days 7 --nightly-fuzz-min-runs 1 --nightly-fuzz-max-runs 200

# Strict launch gate (fails unless checklist is fully GO)
./scripts/launch/run_readiness_gate.sh --full --require-go

# Optional for orchestration: run gate without checklist parse
./scripts/launch/run_readiness_gate.sh --full --skip-checklist

# Optional for faster iteration: skip Issue #1 target suites
./scripts/launch/run_readiness_gate.sh --smoke --skip-issue1-goal-checks

# Optional: isolate Cargo outputs from tracked target/ files
./scripts/launch/run_readiness_gate.sh --full --cargo-target-dir /tmp/bitinfinity-cargo-target
```

## Generate launch evidence bundle

```bash
# Full evidence bundle for go/no-go reviews
./scripts/launch/generate_evidence_bundle.sh --mode full

# Faster evidence bundle for iteration
./scripts/launch/generate_evidence_bundle.sh --mode smoke

# Evidence bundle with enforced gate #10 snapshot reconciliation
./scripts/launch/generate_evidence_bundle.sh --mode smoke --check-snapshot-supply --snapshot-genesis /path/to/genesis.json --snapshot-txoutsetinfo /path/to/gettxoutsetinfo.json --snapshot-tolerance-sats 1 --snapshot-json-out /tmp/snapshot-supply-check.json

# Strict signoff bundle (fails unless checklist is fully GO)
./scripts/launch/generate_evidence_bundle.sh --mode full --require-go

# Checklist status summary / strict GO check
./scripts/launch/check_go_no_go_checklist.sh
./scripts/launch/check_go_no_go_checklist.sh --require-go

# Emit machine-readable checklist summary
./scripts/launch/check_go_no_go_checklist.sh --json-out /tmp/go-no-go-summary.json

# Enforce checklist row count (defaults to 16; override for custom templates)
./scripts/launch/check_go_no_go_checklist.sh --expected-gates 16

# Prefill checklist signoff block with format-valid launch metadata
./scripts/launch/prefill_go_no_go_signoff.sh --release-commit <sha> --genesis-hash <sha256> --launch-window-start <YYYY-MM-DDTHH:MM:SSZ> --launch-window-end <YYYY-MM-DDTHH:MM:SSZ> --final-decision NO-GO --approvers "<name1>, <name2>"

# Safety override is required when setting final decision GO
./scripts/launch/prefill_go_no_go_signoff.sh --release-commit <sha> --genesis-hash <sha256> --launch-window-start <YYYY-MM-DDTHH:MM:SSZ> --launch-window-end <YYYY-MM-DDTHH:MM:SSZ> --final-decision GO --allow-go --approvers "<name1>, <name2>"

# Update one checklist gate row with validated owner/evidence/date metadata
./scripts/launch/update_go_no_go_gate.sh --gate 13 --status done --owner "<name>" --evidence "<path-or-url>" --completed-date <YYYY-MM-DD>

# Validate nightly fuzz matrix health directly
./scripts/launch/check_nightly_fuzz_health.sh --branch main

# Direct health check with custom criteria
./scripts/launch/check_nightly_fuzz_health.sh --branch main --workflow "Nightly Fuzz" --window-days 7 --min-runs 1 --max-runs 200

# Explicit Issue #1 core-goal verification suites
./scripts/launch/check_issue1_core_goals.sh

# Genesis determinism verification (launch gate #9)
./scripts/launch/check_genesis_determinism.sh --testnet --expected-hash 1580e0384c29822594b43348dac5c2aa9d3f5074adf1785f4e842202c7a077d1

# Direct genesis supply reconciliation (launch gate #10 evidence primitive)
cargo run -q -p bitinfinity-tools -- verify-genesis --genesis /path/to/genesis.json --json-out /tmp/genesis-verify.json

# Snapshot-vs-genesis supply reconciliation (launch gate #10 signoff check)
./scripts/launch/check_snapshot_supply_reconciliation.sh --genesis /path/to/genesis.json --txoutsetinfo /path/to/gettxoutsetinfo.json --tolerance-sats 1

# Gate #13 helper: prefill launch-window incident communication pack
./scripts/launch/generate_incident_launch_pack.sh --release-version <tag-or-commit> --launch-window-start <YYYY-MM-DDTHH:MM:SSZ> --launch-window-end <YYYY-MM-DDTHH:MM:SSZ> --status-page-url https://status.bitcoininfinity.io --coordination-channel <channel-url-or-name>
```

## Run launch rehearsal

```bash
# Full rehearsal orchestrator (includes release manifest by default)
./scripts/launch/run_launch_rehearsal.sh

# Fast rehearsal
./scripts/launch/run_launch_rehearsal.sh --mode smoke

# Smoke rehearsal + release manifest using existing binaries
./scripts/launch/run_launch_rehearsal.sh --mode smoke --include-release-manifest --release-manifest-skip-build

# Strict signoff rehearsal
./scripts/launch/run_launch_rehearsal.sh --require-go

# Attribute rehearsal to an operator in summary artifacts
./scripts/launch/run_launch_rehearsal.sh --operator "launch-operator"

# Include nightly fuzz health gate in rehearsal readiness execution
./scripts/launch/run_launch_rehearsal.sh --check-nightly-fuzz-health

# Include nightly fuzz health gate with explicit criteria
./scripts/launch/run_launch_rehearsal.sh --check-nightly-fuzz-health --nightly-fuzz-branch main --nightly-fuzz-workflow "Nightly Fuzz" --nightly-fuzz-window-days 7 --nightly-fuzz-min-runs 1 --nightly-fuzz-max-runs 200

# Rehearsal with enforced gate #10 snapshot reconciliation
./scripts/launch/run_launch_rehearsal.sh --mode smoke --check-snapshot-supply --snapshot-genesis /path/to/genesis.json --snapshot-txoutsetinfo /path/to/gettxoutsetinfo.json --snapshot-tolerance-sats 1 --snapshot-json-out /tmp/snapshot-supply-check.json

# Optional for quick local iteration: skip Issue #1 target suites
./scripts/launch/run_launch_rehearsal.sh --skip-issue1-goal-checks
```

## Generate release artifact manifest

```bash
# Build binaries + emit checksummed manifest
./scripts/launch/generate_release_manifest.sh

# Reuse already-built binaries
./scripts/launch/generate_release_manifest.sh --skip-build

# Optional: choose a custom Cargo target dir for release binaries
./scripts/launch/generate_release_manifest.sh --cargo-target-dir /tmp/bitinfinity-cargo-target
```

Launch scripts default to `.context/cargo-target` for local Cargo outputs (CI defaults remain `target/`).

See `docs/technical-whitepaper.md` for the architecture/economic/security baseline, `docs/communications-launch-plan.md` plus the draft posts (`docs/blog-what-is-bitcoin-infinity.md`, `docs/blog-utxo-to-genesis-deep-dive.md`, `docs/blog-patoshi-balance-floor-explainer.md`) for prelaunch messaging assets, `docs/launch-readiness-gates.md` for gate status, `docs/mainnet-go-no-go-checklist.md` plus `docs/go-no-go-gate-update.md` and `docs/go-no-go-signoff-prefill.md` for decision workflow automation, `docs/incident-communication-templates.md` and `docs/incident-launch-pack.md` for incident messaging preparation, `docs/launch-evidence-bundle.md` for evidence packaging details, `docs/nightly-fuzz-health-check.md` for 7-day fuzz health gating, `docs/issue1-core-goal-check.md` for Issue #1 target verification, `docs/genesis-determinism-check.md` for gate #9 hash-stability checks, `docs/snapshot-supply-reconciliation.md` for gate #10 snapshot supply checks, and `docs/release-artifact-manifest.md` for release-binary checksum manifests.

## Fuzzing

```bash
# One-time setup
cargo install cargo-fuzz --locked
rustup toolchain install nightly

# near-account-id parser fuzz smoke
cd near-account-id
cargo +nightly fuzz run fuzz_account_id_parse -- -runs=100

# btcrpc fuzz smoke
cd ../bitinfinity-btcrpc
cargo +nightly fuzz run fuzz_rpc_parse -- -runs=100
cargo +nightly fuzz run fuzz_tx_hex -- -runs=100
cargo +nightly fuzz run fuzz_tx_translator -- -runs=100
```

CI runs short fuzz smoke tests. The repository also defines a scheduled fuzz workflow in `.github/workflows/nightly-fuzz.yml`.
CI also runs a benchmark-runner dry-run smoke check in `.github/workflows/ci.yml`.

## TPS Benchmarking

Use the profile runner to execute methodology-defined benchmarks and capture reproducible artifacts.

```bash
# Dry-run command plan (no workload execution)
./scripts/benchmark/run_tps_profiles.sh --dry-run --skip-build --profile baseline

# Baseline only
./scripts/benchmark/run_tps_profiles.sh --profile baseline

# Full profile set (baseline + stress + peak)
./scripts/benchmark/run_tps_profiles.sh --profile all
```

Artifacts are written under `artifacts/benchmarks/<timestamp>/` with per-profile logs and metrics plus aggregate `summary.json`, `summary.csv`, and `summary.md`.
See `docs/benchmark-methodology.md` for required publication format and reporting rules.
The runner exits non-zero if any profile exits non-zero; add `--allow-nonzero-run-status` for exploratory runs that should keep diagnostics but not fail the command.
The runner uses controller-enabled schedules by default and records both raw `run_status` and normalized `effective_run_status` for benchmark pass/fail accounting.

On March 5, 2026, the single-shard, 20-second baseline targeted 1,000 TPS and reported 621.389 TPS mean and 889.315 TPS peak from the generator’s chunk-inclusion rate samples. The raw summary includes separate stress and peak profiles. [Benchmark results](docs/benchmark-artifacts/release-candidate-20260305T170837Z/summary.json)

## Key design decisions

- **Bitcoin addresses as NEAR account IDs**: `near-account-id` accepts P2PKH, P2SH, P2WPKH, P2WSH, and P2TR addresses natively
- **Bitcoin-address authorization**. The first-use path can recover a secp256k1 public key and check the derived address. Protocol v90 adds hybrid authorization for enrolled accounts.
- **Patoshi balance floor**. Genesis uses an optional CSV of heuristically attributed Bitcoin addresses to tag accounts. Each match keeps its original address and full snapshot allocation in BIT. The CSV supplies address labels only, and the fix applies to newly generated genesis files. Under the v89 design, the original owner signs an unlock request for a v2 lock. A separate funded wallet submits it and pays the fee. Unlock takes at least seven elapsed days, measured by consensus block timestamps. The epoch sweep credits the foundation account with available liquid BIT above the floor. See [Patoshi floor policy](docs/tokenomics-and-governance.md#patoshi-floor-policy).
- **Supply and rewards**. Genesis totals the initial allocations. The epoch reward calculator uses supply, epoch duration, and the configured inflation rate. A lifetime cap of 21 million BIT is a design goal. [Supply calculation](docs/tokenomics-and-governance.md)
- **The finney**. One finney is 10⁸ yoctoBIT. In the genesis conversion, one Bitcoin satoshi maps to 10⁸ finneys (10¹⁶ yoctoBIT).

## Security

Found a vulnerability? Email security@bitcoininfinity.io. Do not open a public GitHub issue for security findings.
Launch and disclosure process tracking is documented in `docs/launch-readiness-gates.md`.

## Related issues

- [#2 — Quantum Resistance](https://github.com/jayzalowitz/bitcoin-infinity/issues/2)
- [#10 — Patoshi Balance Floor](https://github.com/jayzalowitz/bitcoin-infinity/issues/10)
- [#11 — Launch Plan](https://github.com/jayzalowitz/bitcoin-infinity/issues/11)
- [Historical Issue #11 Execution Report](docs/issue-11-execution-report.md)
- [TPS Benchmark Methodology](docs/benchmark-methodology.md)

## License

The root workspace declares MIT. The nearcore workspace declares MIT OR Apache-2.0. See the manifests for individual crates. [Root manifest](Cargo.toml) · [nearcore manifest](nearcore/Cargo.toml)
