# Wallet Operations Guide

This guide summarizes wallet behavior and operational flows when using Bitcoin Core-style RPC against Bitcoin Infinity.

## Core Principle

Your Bitcoin key material remains the identity anchor. Wallet-facing RPC behavior is adapted to Bitcoin Infinity runtime semantics while preserving compatibility where practical.

## Lifecycle States

Wallet context can be in one of these effective states:

- not loaded
- loaded and unlocked
- loaded and locked (for encrypted wallet mode)

Many signing and send paths require unlocked state.

## Common Lifecycle Flow

1. Load or create wallet context.
2. Unlock wallet (when encryption is enabled).
3. Perform signing/sending operations.
4. Optionally lock wallet.
5. Unload wallet when done.

## Operational Guardrails

- `-18` signals missing wallet context.
- `-13` signals locked wallet for operations requiring key use.
- `-14` signals passphrase mismatch.
- `-15` signals encryption/lock state conflict.

For full mapping see [RPC Error Codes](rpc-error-codes.md).

## Transaction Flows

### Direct send flows

Use direct send methods for simple value movement and straightforward wallet UX.

### PSBT flows

Use PSBT flows for hardware-signing, multi-step reviews, or advanced transaction assembly:

- `createpsbt`
- `walletprocesspsbt`
- `finalizepsbt`

## Key Hygiene

- never log raw private key material
- avoid passphrase persistence in shell history
- keep wallet unlock windows minimal
- isolate automation credentials by environment

## Operational Checks Before Production Use

- validate wallet load/unload behavior under restarts
- verify lock/unlock behavior across all signing methods in use
- run negative tests for malformed parameters and invalid amounts
- run smoke tests for mempool visibility of submitted transactions

## Recovery Readiness

Prepare for operator mistakes and restarts by documenting:

- wallet alias naming conventions
- unlock procedures
- process ownership and secret storage paths
- rollback plan for deployment config changes

## Post-quantum Bitcoin-address accounts

Protocol version 90 supports hybrid secp256k1 and ML-DSA-65 authorization for
Bitcoin-address accounts without contract code. Use `getquantumstatus` to read
finalized enrollment from the chain. The older `addquantumkey`,
`removequantumkey`, and `listquantumkeys` RPCs access the adapter's local
compatibility registry. They do not change chain state.

Generate the seed on a signing machine and back it up separately from the
Bitcoin WIF. The command creates a new private file and prints the public key.
Keep `bitcoin.wif` in a private file. Neither secret belongs on the RPC server.

```sh
bitinfinity-btcrpc generate-quantum-key --output wallet.mldsa
bitinfinity-btcrpc sign-quantum-transfer --operation enroll \
  --signer "$ADDRESS" --wif-file bitcoin.wif --seed-file wallet.mldsa \
  --nonce "$NEXT_NONCE" --block-hash "$FINAL_NEAR_BLOCK_HASH"
```

Read the access-key nonce and final block hash from the nearcore
`view_access_key` query. For an address without a registered key, use the next
nonce in the current block-height nonce range. For example, start at
`final_block_height * 1000000 + 1` and refresh the final block before retrying.
Submit the command's base64 output as the first parameter to the authenticated
`submitquantumtransaction` RPC. Check the finalized outcome and then confirm
that `getquantumstatus` reports `enforcement_active: true` before relying on the
new protection.

- To transfer, use `--operation spend --receiver "$DESTINATION" --amount-yocto "$AMOUNT"`.
  One satoshi equals 10,000,000,000,000,000 yoctoBIT. Fetch a fresh nonce and block hash.
- To rotate the ML-DSA key, create a second seed file and use `--operation rotate
  --replacement-seed-file replacement.mldsa` with the current seed and the
  original WIF. Keep both seeds until the new commitment is finalized.
- Enrollment changes authorization for the whole account. Standard Bitcoin raw
  transactions and delegated transactions cannot carry the second signature.
  Enrolled accounts also reject contract installation because contracts can move
  their own funds through promises. The testnet signing command supports transfers
  and key updates. Keep recoverable backups of both signing keys before enrollment.
