# Bitcoin Infinity dependency patch

The library sources, upstream tests, benchmark, build script, SIMD implementation, README, license and original Cargo manifest come from the published [reed-solomon-erasure 6.0.0 crate](https://crates.io/crates/reed-solomon-erasure/6.0.0). Its crate archive has SHA-256 `7263373d500d4d4f505d43a2a662d475a894aa94503a1ee28e9188b5f3960d4f` and records upstream Git revision `a1ca49de5384445b68ade7d72f31f0379c199943`.

The active `Cargo.toml` selects `lru` 0.18.2 or a compatible patch release. The cache constructor in `src/core.rs` now receives its existing capacity of 254 as a nonzero integer. These changes address the cache dependency advisory. [RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253.html)

The node's `published_parity_and_reconstruction_are_compatible` test checks fixed shard bytes generated with the unpatched release and recovers data with cold and warm decoding caches.
