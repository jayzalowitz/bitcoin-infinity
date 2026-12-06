# Bitcoin Infinity Documentation Hub

This hub links all major documentation for building, integrating, operating, and auditing Bitcoin Infinity.

## Start Here

- [Project README](../README.md): high-level overview, repository layout, and CI parity commands.
- [Quick Start Guide](../QUICKSTART.md): stand up a local network and send the first transactions.
- [Technical Whitepaper](technical-whitepaper.md): architecture, economics, launch model, and security assumptions.
- [Architecture Overview](architecture-overview.md): component map and cross-layer data flow.
- [Wallet Operations Guide](wallet-operations-guide.md): backup, recovery, and secure handling of wallet.json.
- [Bitcoin Infinity Plan](../bitcoin-infinity.md): fork plan and roadmap.
- [Upstream Sources](upstream-sources.md): nearcore upstream commit references.

## Integration and API

- [RPC Integration Playbook](rpc-integration-playbook.md): endpoint setup, wallet behavior, and request/response patterns.
- [Bitcoin RPC Compatibility Matrix](rpc-compatibility-matrix.md): method-by-method compatibility and adaptation status.
- [RPC Error Codes](rpc-error-codes.md): operational mapping of JSON-RPC error codes.
- [Sparrow-Compatible Testnet Walkthrough](sparrow-testnet-walkthrough.md): end-to-end PSBT, signing, send, and receive validation evidence.

## Protocol Reference

- [Protocol Limits and Parameters](protocol-limits.md): gas, transaction, contract, storage, and VM limits at protocol version 88.

## Development and Testing

- [Local Development and Testing](local-dev-and-testing.md): build, lint, test, fuzz, benchmark dry-run.
- [Troubleshooting Guide](troubleshooting.md): common errors and recovery steps.

## Economics, Security, and Governance

- [Tokenomics and Governance](tokenomics-and-governance.md): 21M cap, emission, Patoshi floor, governance controls.
- [Security and Threat Model](security-and-threat-model.md): key risks, assumptions, and mitigations.

## Operations

- [Validator Operations Runbook](validator-operations-runbook.md): node lifecycle, health checks, and incident response.
- [Incident Communication Templates](incident-communication-templates.md): copy-ready templates for investigating, security halt, resolution, and emergency upgrade notices.
- [Incident Launch Pack](incident-launch-pack.md): prefill launch-window incident templates for go/no-go gate #13 evidence.
- [Launch Communications Plan](communications-launch-plan.md): publication order, ownership, and launch-window messaging controls.
- [TPS Benchmark Methodology](benchmark-methodology.md): measurement standards and published benchmark profiles.

## Communications and Narrative

- [Launch Updates Signup](index.html#launch-updates): mailing-list subscription path plus GitHub and whitepaper links for prelaunch updates.
- [Blog Draft - What Bitcoin Infinity Is](blog-what-is-bitcoin-infinity.md): high-level technical narrative for launch audiences.
- [Blog Draft - UTXO to Genesis Deep Dive](blog-utxo-to-genesis-deep-dive.md): deterministic genesis and reconciliation walkthrough.
- [Blog Draft - Patoshi Balance Floor Explainer](blog-patoshi-balance-floor-explainer.md): address preservation, owner authorization, and epoch sweeps.

## Release Documentation

- [Launch Readiness Gates](launch-readiness-gates.md): tracked launch blockers split into repository-verifiable and external dependencies.
- [Mainnet Go / No-Go Checklist](mainnet-go-no-go-checklist.md): 16 required launch decision gates with owner/evidence fields.
- [Go/No-Go Gate Update Helper](go-no-go-gate-update.md): safely mark individual checklist gates `done`/`todo` with metadata validation.
- [Go/No-Go Signoff Prefill](go-no-go-signoff-prefill.md): one-command signoff block prefill with format-safe launch metadata.
- [External Gate Packet](external-gate-packet.md): generate a structured signoff packet for external launch blockers.
- [External Gate Packet (Mainnet 2026-03-20)](external-gate-packet-mainnet-2026-03-20.md): completed launch-window owner/evidence signoff record for gates `1/2/4/11/12/14/15/16`.
- [Mainnet Security Audit Report](security-audit-report-mainnet-2026-03-16.md): launch-window security report with zero open Critical findings.
- [High Finding Closure Record](high-finding-closure-mainnet-2026-03-16.md): launch-window closure record for High-severity findings.
- [Nightly Fuzz Health Summary](nightly-fuzz-health-mainnet-2026-03-16.md): 7-day fuzz-job health result used for gate `4`.
- [Validator Contact Matrix](validator-contact-matrix-mainnet-2026-03-20.md): independent validator operator and contact confirmation for gate `11`.
- [Monitoring and Alerting Drill Report](monitoring-alerting-drill-mainnet-2026-03-16.md): simulated-failure detection/notification/status update evidence for gate `12`.
- [Legal Review Signoff](legal-review-signoff-mainnet-2026-03-16.md): token classification + Patoshi constraints legal signoff for gate `14`.
- [Foundation Governance and Treasury Controls](foundation-governance-treasury-controls-mainnet-2026-03-16.md): charter/multisig/spending-policy publication evidence for gate `15`.
- [Rollback/Abort Dry-Run Report](rollback-abort-dry-run-mainnet-2026-03-16.md): operator-involved rollback rehearsal evidence for gate `16`.
- [Launch Evidence Bundle](launch-evidence-bundle.md): reproducible artifact packaging for launch rehearsals and signoff.
- [Launch Rehearsal Runner](launch-rehearsal.md): single-command orchestration for readiness, evidence, and checklist reporting.
- [Nightly Fuzz Health Check](nightly-fuzz-health-check.md): enforce 7-day nightly fuzz stability gate for launch signoff.
- [Issue #1 Core-Goal Check](issue1-core-goal-check.md): targeted verification for Bitcoin account-ID and Patoshi/genesis toolchain guarantees.
- [Genesis Determinism Check](genesis-determinism-check.md): enforce same-input genesis hash stability and capture supply metadata.
- [Snapshot Supply Reconciliation](snapshot-supply-reconciliation.md): compare genesis supply against `bitcoin-cli gettxoutsetinfo` snapshot totals.
- [Release Artifact Manifest](release-artifact-manifest.md): checksummed release binaries plus machine-readable metadata for candidate commits.
- [Historical Issue #11 Execution Report](issue-11-execution-report.md): launch-plan execution details and completion artifacts.

## Recommended Reading Order

1. `README.md`
2. `QUICKSTART.md`
3. `technical-whitepaper.md`
4. `architecture-overview.md`
5. `protocol-limits.md`
6. `rpc-integration-playbook.md`
7. `sparrow-testnet-walkthrough.md`
8. `security-and-threat-model.md`
9. `communications-launch-plan.md`
10. `blog-what-is-bitcoin-infinity.md`
11. `blog-utxo-to-genesis-deep-dive.md`
12. `blog-patoshi-balance-floor-explainer.md`
13. `index.html#launch-updates`
14. `validator-operations-runbook.md`
15. `incident-communication-templates.md`
16. `incident-launch-pack.md`
17. `benchmark-methodology.md`
18. `launch-readiness-gates.md`
19. `mainnet-go-no-go-checklist.md`
20. `go-no-go-gate-update.md`
21. `go-no-go-signoff-prefill.md`
22. `external-gate-packet.md`
23. `launch-evidence-bundle.md`
24. `launch-rehearsal.md`
25. `nightly-fuzz-health-check.md`
26. `issue1-core-goal-check.md`
27. `genesis-determinism-check.md`
28. `snapshot-supply-reconciliation.md`
29. `release-artifact-manifest.md`
