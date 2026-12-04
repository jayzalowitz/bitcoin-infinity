# Blog Draft: Patoshi Balance Floor, Governance Constraints, and Launch Reality

Status: Draft for technical and policy review

## Context

The Patoshi label comes from a heuristic attribution of early Bitcoin activity. The genesis fix imports a supplied CSV of these address labels. For each matching snapshot address, it records the full snapshot amount as BIT at that same address. The original address's key authorizes owner operations. This applies to new genesis files and provides no retroactive redistribution on existing networks. BTC stays on the Bitcoin ledger.

## Owner authorization and the balance floor

The v89 runtime design starts with v2 lock records in new genesis. Owners can authorize staking or request unlock by signing offline. A separate funded wallet submits the operation and pays the transaction fee, so a balance at the floor can still request unlock. Unlock requires at least seven elapsed days from on-chain acceptance, measured by consensus block timestamps. Legacy v1 locks lack owner evidence and fail closed under v89. [Owner operations and RPC signatures](rpc-integration-playbook.md#patoshi-owner-operations)

At epoch transitions, the runtime can sweep liquid BIT from locked accounts only to the extent their total balance exceeds the genesis floor. It credits the liquid balance of the foundation account (`near`). Staking is a separate action, and validator rewards depend on eligibility and performance. [Patoshi floor policy and payout code](tokenomics-and-governance.md#patoshi-floor-policy)

## Launch approvals

Legal review, foundation governance, and validator coordination are tracked in the launch readiness and go/no-go records. Review evidence against the release candidate and the launch decision it covers. [Launch readiness gates](launch-readiness-gates.md) · [Mainnet go/no-go checklist](mainnet-go-no-go-checklist.md)

## Engineering Requirements for Patoshi-Sensitive Changes

Any Patoshi-sensitive code path should meet:

1. deterministic test coverage for allowed and rejected behavior
2. explicit error semantics for blocked actions
3. no hidden policy toggles without traceable configuration
4. evidence capture in launch bundles where behavior affects go/no-go

## Communications Requirements

Public messaging should avoid claims that imply policy completion before external gates are signed:

1. describe implemented controls as implemented
2. describe legal/governance items as pending when pending
3. publish exact references to status docs and checklists

## Recommended Review Sequence

Before launch signoff, review in this order:

1. `technical-whitepaper.md`
2. `security-and-threat-model.md`
3. `tokenomics-and-governance.md`
4. `launch-readiness-gates.md`
5. `mainnet-go-no-go-checklist.md`
