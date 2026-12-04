# Mainnet Go / No-Go Checklist

Candidate scope: new chain based on nearcore 2.14.1.

This checklist is the decision artifact for mainnet launch. A `GO` decision requires every item below to be explicitly marked complete with owner, evidence, and date.

Decision status: `NO-GO`. The new chain needs its own release commit, final genesis hash, validation evidence, and approvers. The March 2026 signoff covered an earlier candidate and launch window. [Historical checklist](https://github.com/jayzalowitz/bitcoin-infinity/blob/1565751d9a526d13b944ce3fe97d99eebede042f/docs/mainnet-go-no-go-checklist.md)

Tip: use `scripts/launch/prefill_go_no_go_signoff.sh` to prefill the signoff block with format-valid launch metadata.
Tip: use `scripts/launch/update_go_no_go_gate.sh` to update gate rows with validated owner/evidence/date metadata.
Tip: use `scripts/launch/generate_external_gate_packet.sh` to prefill external-gate owner/evidence prompts for gates `1/2/4/11/12/14/15/16`.

## Signoff Block

- Release candidate commit:
- Proposed genesis hash:
- Planned launch window (UTC):
- Final decision: NO-GO
- Decision timestamp (UTC):
- Signoff approvers:

## Gate Checklist (16 Required Items)

| # | Gate | Owner | Status (`todo`/`done`) | Evidence (link/path) | Completed date (UTC) |
|---|---|---|---|---|---|
| 1 | External audit report published with zero open Critical findings | | todo | | |
| 2 | Zero open High findings or written accepted-risk waiver signed by approvers | | todo | | |
| 3 | Local launch gate command (`./scripts/launch/run_readiness_gate.sh --full`) passes on release candidate | | todo | | |
| 4 | Nightly fuzz matrix has no unresolved crashes for previous 7 days | | todo | | |
| 5 | Patoshi guard tests and integration validation complete | | todo | | |
| 6 | Tier 1/Tier 2 RPC compatibility tests pass against release candidate | | todo | | |
| 7 | Sparrow end-to-end send/receive/PSBT walkthrough validated on testnet | | todo | | |
| 8 | Benchmark methodology report and raw artifacts published for release candidate | | todo | | |
| 9 | Genesis determinism validated (same snapshot -> same hash across reruns) | | todo | | |
| 10 | Snapshot block height and supply reconciliation documented | | todo | | |
| 11 | Mainnet validator set confirmed (independent operators + contact matrix) | | todo | | |
| 12 | Monitoring + alerting + status page tested with simulated failure | | todo | | |
| 13 | Incident communication templates pre-filled for launch window | | todo | | |
| 14 | Legal review signoff complete (token classification + Patoshi constraints) | | todo | | |
| 15 | Foundation governance + treasury controls published (multisig, charter, spending policy) | | todo | | |
| 16 | Rollback/abort procedure dry-run completed with validator operators | | todo | | |

## Decision Rules

1. Any unresolved `todo` item forces `NO-GO`.
2. Any newly discovered P0/P1 issue during final rehearsal forces `NO-GO` until remediated and re-verified.
3. Waivers are allowed only for non-security items and require named approver signoff plus public rationale.
4. Any gate marked `done` must include Owner, Evidence, and Completed date (UTC) before signoff.
5. Evidence entries for `done` gates must be resolvable repo paths or `http(s)` links.
6. Signoff block format requirements:
   - Release candidate commit: 7-40 char hex SHA
     - must resolve to an existing commit in this repository
   - Proposed genesis hash: 64-char hex
   - Planned launch window: RFC3339 UTC timestamp or `start to end` RFC3339 UTC range
   - Final decision: `GO` or `NO-GO`
   - Decision timestamp: RFC3339 UTC timestamp
7. A checklist with unresolved gate/signoff requirements cannot declare final decision `GO` (validator-enforced).
8. `check_go_no_go_checklist.sh --require-go` requires final decision field `GO`.


## Protocol 90 activation evidence

The historical March signoff predates this chain. For a release
that includes protocol 90, require a completed testnet rehearsal covering both
Bitcoin-address enrollment and validator rotation. Record finalized positive and
negative transaction outcomes, mixed-version activation, upgraded stake and
wallet readiness, propagation and finality measurements, and recovery evidence.
Use the [validator runbook](validator-operations-runbook.md) and the
[wallet guide](wallet-operations-guide.md) to collect evidence for the new
release candidate before signoff.
