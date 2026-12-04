# Tokenomics and Governance

This document summarizes supply constraints, emission strategy, and governance-sensitive controls.

## Genesis supply and epoch rewards

BIT uses 10²⁴ yoctoBIT per unit. The genesis builder totals the imported balances, validator allocation and treasury funding. Its generated genesis sets the maximum inflation rate to zero. The checked-in testnet fixture has its own configuration. [Genesis builder](../bitinfinity-tools/src/genesis_builder.rs) · [Testnet genesis](../genesis-testnet/genesis.json)

The epoch reward calculator takes total supply, epoch duration and the configured maximum inflation rate as inputs. A 21 million BIT lifetime cap and a Bitcoin-style halving schedule are design goals that would require additional consensus rules. [Reward calculation](../nearcore/chain/epoch-manager/src/reward_calculator.rs)

## Patoshi Floor Policy

The genesis fix uses an optional CSV of Bitcoin addresses attributed by the Patoshi heuristic. Attribution is tentative. Each matching address keeps its full snapshot allocation in BIT. The generator creates lock metadata at the original address and rejects the retired `--satoshi-address` option. The original address's key authorizes owner operations. This change applies only to newly generated genesis files, so it provides no retroactive redistribution on existing networks. BTC stays on the Bitcoin ledger.

The v89 runtime design uses v2 lock records from new genesis. Until unlock, each account's genesis allocation is the floor for its combined liquid and staked balance. The owner signs an unlock or stake authorization, and a separate funded wallet submits it and pays the fee so the owner's allocation can stay at the floor. Unlock takes at least seven elapsed days from on-chain acceptance, measured by consensus block timestamps. Legacy v1 locks lack owner evidence and fail closed under v89. [Owner operations and RPC signatures](rpc-integration-playbook.md#patoshi-owner-operations)

The generator creates one fixed shard. The sweep reads the foundation shard’s index and lock records, so a custom multishard deployment can sweep only accounts on that shard. At an epoch transition, the runtime sweep takes at most the smaller of the account's liquid balance and the amount by which its combined balance exceeds its floor. Any excess held in stake can be swept once it becomes liquid while the account is still locked. The sweep credits the liquid balance of the runtime foundation account (`near`). [Sweep calculation and foundation account](../nearcore/runtime/runtime/src/bitcoin_tx.rs) · [Runtime debit and credit](../nearcore/runtime/runtime/src/lib.rs)

Validator rewards follow the epoch reward calculation, including stake and production requirements. The runtime adds eligible validator rewards to locked stake. The sweep is a liquid transfer, and any foundation staking requires a separate staking action under the applicable validator rules. [Epoch reward calculation](../nearcore/chain/epoch-manager/src/reward_calculator.rs) · [Runtime reward and sweep handling](../nearcore/runtime/runtime/src/lib.rs)

## Governance Surfaces

Governance-sensitive controls include:

- security posture controls (for example, quantum-readiness activation paths)
- policy transitions requiring validator consensus coordination
- runtime-level toggles that must be documented and auditable

## Operational Recommendations

- tie any governance-sensitive change to a documented proposal and rollout plan
- record expected state transition and rollback path before activation
- publish post-change validation artifacts (tests, metrics, and run logs)

## Related Documents

- [Security and Threat Model](security-and-threat-model.md)
- [Benchmark Methodology](benchmark-methodology.md)
- [Historical Issue #11 Execution Report](issue-11-execution-report.md)
