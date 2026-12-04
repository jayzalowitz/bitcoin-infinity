# RPC Integration Playbook

This playbook is for wallet and service developers integrating with `bitinfinity-btcrpc`.

## Endpoint Model

`bitinfinity-btcrpc` exposes a Bitcoin Core-compatible JSON-RPC endpoint.

Typical local defaults:

- host: `127.0.0.1`
- port: `8332` (adapter-side, configurable)

## Transport and Envelope

- JSON-RPC 2.0 request/response structure.
- Method and params are validated in the adapter.
- Error codes are compatibility-oriented and documented in [RPC Error Codes](rpc-error-codes.md).

## Method Compatibility Strategy

Methods fall into three buckets:

- Core-like: close behavior to Bitcoin Core semantics.
- Adapted: behavior mapped to account-based/PoS internals.
- Intentional stubs: unsupported by architecture (for example, PoW-only flows).

See [RPC Compatibility Matrix](rpc-compatibility-matrix.md).

## Wallet Lifecycle Expectations

Wallet-scoped calls require a loaded wallet context.

Typical flow:

1. `createwallet` or `loadwallet`
2. unlock where required (`walletpassphrase`)
3. sign/send methods
4. optional `walletlock`
5. optional `unloadwallet`

When wallet context is absent, wallet-scoped calls return `-18`.

## PSBT Workflow

Supported PSBT method set is adapted for Bitcoin Infinity execution.

Canonical flow:

1. `createpsbt`
2. `walletprocesspsbt`
3. `finalizepsbt`
4. `sendrawtransaction` or equivalent send path

Operational notes:

- malformed base64/PSBT structures map to decode/format errors
- locked wallet flows return lock-state errors
- mismatch guards are implemented for combine/join paths

## Patoshi Owner Operations

The v89 design applies to v2 lock records created at genesis. Legacy v1 locks lack owner evidence and fail closed under v89. Genesis requires each funded snapshot address matched by the CSV to be canonical mainnet P2PKH or P2WPKH, the address types supported by the owner RPC and offline signer. For each authorized operation, a separate funded Bitcoin Infinity wallet submits the transaction and pays the fee in BIT.

| RPC method | Positional parameters | Purpose |
| --- | --- | --- |
| `getpatoshistatus` | `[address]` | Read `domain_hex`, `next_nonce`, and `unlock_at_ns`. The deadline is a nanosecond timestamp encoded as a decimal string, or `null` before scheduling. |
| `patoshiunlock` | `[address, fee_payer, nonce, signature_base64]` | Submit an owner-authorized unlock request. Unlock takes at least seven elapsed days from on-chain acceptance, measured by consensus block timestamps. |
| `patoshistake` | `[address, fee_payer, nonce, stake_yocto_decimal_string, validator_ed25519_key, signature_base64]` | Submit an owner-authorized stake request. Pass the amount as a decimal string in yoctoBIT and the validator key as `ed25519:<base58>`. |

Patoshi stake proofs authorize an Ed25519 validator key. Once a lock expires, a qualifying Bitcoin account can enroll for v90 hybrid signing. The runtime rejects sponsored Patoshi stake and unlock operations on an account already enrolled for hybrid signing.

Use the domain and nonce from `getpatoshistatus` to sign offline with the original address's private key in a local Wallet Import Format (WIF) file. For an unlock request, run:

```bash
bitinfinity-btcrpc sign-patoshi --address ADDRESS --domain DOMAIN_HEX \
  --nonce NONCE --wif-file FILE
```

To authorize staking, include the specific stake amount and validator key:

```bash
bitinfinity-btcrpc sign-patoshi --address ADDRESS --domain DOMAIN_HEX \
  --nonce NONCE --wif-file FILE --stake-yocto AMOUNT --validator-key KEY
```

With the fee-payer wallet loaded and unlocked, submit the corresponding RPC with the owner's Base64 signature and `next_nonce` as a JSON integer. Keep the WIF file on the offline signing system. [Patoshi floor policy](tokenomics-and-governance.md#patoshi-floor-policy)

## Mempool and State Observability

Mempool APIs are adapter-backed and reflect pending state model semantics.

- `getrawmempool`
- `getmempoolentry`
- `getmempoolancestors`
- `getmempooldescendants`

Use these for operational monitoring, but treat semantics as adapted rather than byte-for-byte Bitcoin Core internals.

## Recommended Client-Side Hardening

- retry idempotent read methods with bounded backoff
- classify errors by code (`-28`, `-22`, `-18`, `-13`, etc.)
- avoid silent fallback across wallet contexts
- enforce strict JSON types for numeric fields

## Integration Test Checklist

- valid/invalid JSON-RPC envelope handling
- method-not-found behavior
- wallet loaded/unloaded transitions
- lock-state handling for signing flows
- PSBT malformed payload rejection
- mempool request behavior for missing txids

## Incident Diagnostics

If integration fails in production-like environments:

1. capture full request/response JSON (with sensitive values redacted)
2. verify adapter version/commit
3. check backend readiness (`-28` patterns)
4. validate wallet state transitions before sign/send calls
5. compare behavior against matrix and error-code docs

## Remote RPC over hybrid TLS 1.3

Use the repository's [Caddyfile](../deploy/Caddyfile) with Caddy 2.11 or newer.
Set `BTC_RPC_HOST` to the client-facing DNS name. Keep
`BTC_RPC_ADDR=127.0.0.1:8332` and configure RPC cookies or `BTC_RPC_USER` and
`BTC_RPC_PASS`. Leave `BTC_RPC_NOAUTH` unset. Limit access to the proxy listener
with your network firewall or private network, especially for wallet RPCs.

```sh
BTC_RPC_HOST=rpc.example.com caddy validate --config deploy/Caddyfile --adapter caddyfile
BTC_RPC_HOST=rpc.example.com caddy run --config deploy/Caddyfile --adapter caddyfile
```

Both endpoints must support `X25519MLKEM768`. Confirm the negotiated group
with each client you intend to use. Use this command with OpenSSL 3.5 or newer.

```sh
openssl s_client -connect rpc.example.com:443 -servername rpc.example.com \
  -tls1_3 -groups X25519MLKEM768 -verify_return_error -verify_hostname rpc.example.com -brief </dev/null
```

Keep `NEAR_RPC_URL=http://127.0.0.1:3030` when both services share a host.
For separate hosts, run [Caddyfile.near-rpc](../deploy/Caddyfile.near-rpc) on the
node host and [Caddyfile.near-client](../deploy/Caddyfile.near-client) as a second
Caddy service on the adapter host. Pass `--adapter caddyfile` and set
`NEAR_RPC_HOST` to the node's private DNS name on both hosts. The adapter uses
`NEAR_RPC_URL=http://127.0.0.1:3031`. The node listens on loopback for HTTP and
its TLS proxy should accept connections only from the adapter host. The client
proxy verifies the node's certificate against the system trust store and
requires the hybrid key exchange. For a private CA, install its root certificate
on the adapter host and configure the origin proxy to present a certificate for `NEAR_RPC_HOST`. Hybrid TLS protects the transport. The chain
verifies signatures on transactions independently.
