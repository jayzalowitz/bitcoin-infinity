# Validator Operations Runbook

This runbook is for operators running Bitcoin Infinity nodes in test or production-like environments.

## Node Lifecycle

### Initialize

```bash
cargo run -p bitinfinity-neard -- init --home ~/.bitinfinity
```

### Run

```bash
cargo run -p bitinfinity-neard -- run --home ~/.bitinfinity
```

### Configuration inspection

```bash
cargo run -p bitinfinity-neard -- config --home ~/.bitinfinity
```

## Health Checks

- process liveness and restart behavior
- RPC reachability
- block production/finality progression
- memory and CPU saturation trends
- error-rate spikes in adapter logs

## Pre-Deployment Checklist

1. build release binaries
2. run local CI parity checks
3. validate RPC smoke (wallet lifecycle + send/query)
4. validate benchmark runner dry-run
5. verify monitoring and log sinks

## Rollout Strategy

- canary node first
- validate chain progress and RPC correctness
- stagger remaining nodes
- avoid synchronized restarts across all validators

## Incident Categories

Use standardized public/internal messaging templates from [Incident Communication Templates](incident-communication-templates.md).

### Backend unavailable

Symptoms: repeated readiness errors (`-28`) from adapter clients.

Actions:

1. verify node process and RPC bindings
2. inspect recent deploy/config changes
3. restart only affected process first

### Wallet operation failures

Symptoms: lock-state and wallet-context errors (`-18`, `-13`, `-14`, `-15`).

Actions:

1. verify wallet context lifecycle in calling services
2. verify secret/passphrase source validity
3. reduce unlock window and retry sequence deterministically

### Throughput or latency degradation

Symptoms: TPS drop, elevated p95/p99 finality delay, queue growth.

Actions:

1. correlate with resource saturation
2. inspect mempool/pending transaction trends
3. compare against baseline profile artifacts
4. run controlled benchmark dry-run before config changes

## Post-Incident Requirements

- write timeline and impact summary
- record root cause and concrete remediation
- add regression tests or runbook checks where possible
- link artifacts and logs for future audits

## Operational Hygiene

- pin runtime/toolchain versions for releases
- keep benchmark artifacts by timestamp and commit
- avoid committing fuzz runtime outputs
- enforce least-privilege access for node hosts and secrets

## Protocol 90 post-quantum rotation

Start with a disposable testnet. Upgrade all validator and RPC binaries before
allowing the network to activate protocol 90. Existing validator keys still
work at protocol 90 until each operator changes their staking key. The checked-in
testnet genesis starts at version 88 so the activation can be rehearsed.

Generate the pending staking key in a new file. The command refuses to overwrite
an existing file and prints the hybrid public key.

```sh
bitinfinity-neard generate-hybrid-validator-key \
  --account-id "$VALIDATOR_ACCOUNT" --output ./validator-key-pending.json
```

Submit a `Stake` action from the validator account or use the staking pool's
operator workflow, with the `ed25519-ml-dsa-65:` public key and the intended stake.
For a compatible Bitcoin-address staking account, `sendneartx` accepts this
public key in `validator_key` on its `stake` action. Keep the node identity file
separate. Use the epoch manager and validator status to time the switch of
`validator_key_file` to the key the network expects at the effective epoch.
Confirm block and chunk production, approvals, finality, and signature
rejection when either component is invalid. Rotate validators in batches that
preserve the stake needed for finality.

Hybrid keys use both Ed25519 and ML-DSA-65 for validator signatures. Migrate the
account and pool authorities that can replace those keys or change stake. A
classical full-access key that can replace a hybrid key remains a migration
blocker. The
randomness beacon retains the existing Ed25519-derived VRF for compatibility.
Track its migration separately when planning full post-quantum consensus.

Before scheduling mainnet activation or a network-wide cutoff, capture testnet
evidence for account enrollment, rotation, and rejection of classical-only
spends. Record upgraded validator stake, enrolled balances, wallet and custody
readiness, and the effect of larger signatures on propagation and finality.
Practice recovery before activation. After a new protocol version is in use,
recover with compatible binaries and coordinated governance rather than
reverting individual nodes to binaries that only understand version 88.
