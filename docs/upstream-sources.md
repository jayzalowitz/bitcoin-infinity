# Upstream sources

## Node runtime

Bitcoin Infinity's node uses the nearcore 2.14.1 release tree at `0ad2bdb2630e85bbacecab2a3b77072c78b46bc6`, with local Bitcoin account, transaction, and genesis rules. That release includes upstream security fixes for node crashes and denial of service and pins Rust 1.95.0. The original subtree import came from `96ebb78308111a240865e275da36a945b92c3ed1`. [Nearcore release notes](https://github.com/near/nearcore/releases/tag/2.14.1) · [Pinned upstream source](https://github.com/near/nearcore/tree/0ad2bdb2630e85bbacecab2a3b77072c78b46bc6) · [Original import](https://github.com/jayzalowitz/bitcoin-infinity/commit/fb4bbb5c4372a28d95098c906a9d06ed9edc41f1)

The fork targets a new chain. Nearcore 2.14.1 supports protocol versions 84 through 88 in stable builds. Bitcoin Infinity assigns v89 to Patoshi original-owner authorization and v90 to opt-in hybrid Bitcoin account authorization. Upstream's ML-DSA signatures and the fork's hybrid authorization have separate operation and wire formats. Operators building a new genesis must use the matching Bitcoin Infinity node and genesis tools. [Fork protocol versions](../nearcore/core/primitives-core/src/version.rs) · [Upstream protocol versions](https://github.com/near/nearcore/blob/0ad2bdb2630e85bbacecab2a3b77072c78b46bc6/core/primitives-core/src/version.rs)

## Account IDs and genesis tooling

The local account ID crate integrates near-account-id v3.1.0 at `15cf5f82b74843c07c7af6799215fe802ad91dfa` and supports canonical Bitcoin addresses alongside upstream account forms. The runtime selects this local implementation through its Cargo manifest. The genesis tools use the Bitcoin and txoutset crates from the Rust registry. [Upstream account ID source](https://github.com/near/near-account-id/tree/15cf5f82b74843c07c7af6799215fe802ad91dfa) · [Node dependencies](../nearcore/Cargo.toml) · [Genesis dependencies](../bitinfinity-tools/Cargo.toml)

## Dependency audits

The Security Audit CI job runs Cargo Audit against three lockfiles, covering the application workspace, the standalone account ID crate, and the node workspace. All three commands run from the repository root with no advisory exceptions. Running Cargo Audit from inside `nearcore/` loads the vendored upstream exceptions instead. Each result reflects the advisory database available when the job ran. [Audit workflow](../.github/workflows/ci.yml) · [Upstream audit configuration](../nearcore/.cargo/audit.toml)
