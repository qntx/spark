# Changelog

## Unreleased

### Fixed

- `transfer-package` signatures whose receivers all are the bound SSP now always produce a `swap`
  authorization, even when the corresponding refund shares were authorized as lightning- or
  exit-shaped jobs. The wire package signature does not commit to refund jobs, so those shares
  cannot prove that the package belongs to the service flow. Lightning sends and cooperative
  exits now emit an independent `swap` authorization event after the `lightning`/`exit` event;
  downstream consumers must handle both events before consuming a release that includes this
  change.
- `swap`/`transfer` `totalSats` is signer-derived from refund shares recorded before the package
  was signed; it is not a bound on the value the signed package can move, and consumers must not
  enforce an amount bound on it. The signed package can be re-paired with shares issued
  afterwards in the same signer session (a refund paying any other pending prepared transfer's
  receiver needs no authorization), with shares evicted from the bounded signer record, or with
  shares signed in earlier sessions.
- Authorization-bearing signer inputs are snapshotted before the asynchronous `authorize`
  callback, so caller-side mutation during approval cannot make approval and signing cover
  different bytes.

## 0.5.2

### Fixed

- `@qntx/spark-native` did not declare `qntx_spark.h` as a public pod header, so dependents
  could not include it through the pod's public headers (`Headers/Public/SparkNative`).

## 0.5.1

### Fixed

- `@qntx/spark-native` did not link from C++ consumers: `qntx_spark.h` was generated without an
  `extern "C"` guard, so references were emitted under mangled names. cbindgen now emits the
  guard (`cpp_compat`), and the ffi-host check compiles and links a C++ TU against the header.
- The Android `libqntx_spark.so` carried no `DT_SONAME`, so consumers recorded the build path
  in `DT_NEEDED` and the loader failed at runtime. The Android build now links with
  `-Wl,-soname,libqntx_spark.so` and asserts the soname with `llvm-readelf`.
- Removed `spark-native`'s broken prefab publishing (`../../include` did not exist and an
  IMPORTED target cannot be prefab-published). Consumers link the shipped `.so` directly.

## 0.5.0

## 0.4.0

### Changed

- **BREAKING:** the invoice-payload type `SparkPayment` is renamed `SparkInvoicePayment`; the
  name now denotes the wallet-facing history entry.

### Added

- `client.transfers.history({ limit?, offset? })`: paged transfer history as `SparkPayment`
  entries — direction, method (`spark`/`lightning`/`deposit`/`withdraw`), status, sats and fees —
  folded with the SSP `user_request` (BOLT-11 details, coop-exit fee and payout txid,
  static-deposit credit) via the new `SspClient.transfers(ids)` batch query;
  `queryAllTransfers` gained a `types` filter and reports `nextOffset`.

## 0.3.0

### Changed

- **BREAKING** — `client.transfers.claim` now takes a transfer id instead of a
  `SparkTransfer`: `claim(transferId, { signal? })` re-queries the transfer on
  every attempt and waits through the pre-tweak transient statuses the way
  upstream `TransferService.claimTransfer` does (five attempts, 1/2/4/8 s). It
  claims as soon as the row turns claimable, returns `[]` when this identity's
  receiver leg already completed, throws immediately on a terminal status, and
  throws `SparkRequestError` (`deadline_exceeded`) when the transfer never
  becomes claimable. `claimPending` is unchanged.

## 0.2.1

### Added

- `uuidv7(random, now?)` is exported from `@qntx/spark` so callers can mint the idempotent
  `transferId` that `transfers.send`/`sendMany`, `lightning.pay` and
  `withdrawals.cooperativeExit` accept for safe retries.

## 0.2.0

### Added

- Signer-side outflow derivation (G-SV). `createSparkSigner` accepts an optional
  `authorize?: (outflow: SparkOutflow) => Promise<void>` gate, called with an
  outflow the signer derives itself before every signature that sends value
  out; a throw aborts the signature without consuming nonce commitments.
  `SparkOutflow` variants: `transfer`, `lightning`, `exit`, `swap`, `onchain`,
  `token`.
  - `signFrost` checks every job before producing any share. A multi-input
    target spending a foreign prevout script is a connector refund (`exit`
    candidate): the job must carry `exit: { connectorTx, exitTx }`, the
    connector txid must equal the foreign input, the connector's input 0 must
    spend `exitTx`, and the outflow reports `exitOutputs` (every output of the
    coop-exit payout). Every other output must be an ephemeral anchor, the
    spent prevout's own script, a P2TR to the signer's identity, a P2TR to a
    pending prepared transfer's receiver, or (for `leaf`/`static-deposit` keys
    only) a P2TR to the job's own key; a single-input target outside that
    list is a `lightning` candidate reporting the output script, a
    multi-input one is rejected, and batches mixing candidates are rejected.
  - `transfer-package` identity signatures require a `key_tweak_package`
    byte-equal to this signer's `prepareTransfer` output and a recorded
    refund signature for every leaf. Receivers decide `transfer`
    (per-receiver totals) or `swap` (all receivers the bound SSP); SSP
    transfers whose leaves were all authorized at `signFrost` need no second
    authorization, and partially authorized ones are rejected.
  - `signKeySpend`, `signHtlcTimeout` and the `static-deposit-refund` /
    `watchtower-recovery` statements report `onchain` outputs plus
    `inputSats`; `token-transaction` reports `token` outputs with u128
    amounts as `bigint`.
- `lightningSendHtlcScript`, `decodeBolt11`, `sparkNetworkConfig`,
  `addressToScript` and `EPHEMERAL_ANCHOR_SCRIPT` are exported from
  `@qntx/spark/signer` for `authorize` implementations; `addressToScript` and
  `EPHEMERAL_ANCHOR_SCRIPT` are also exported from `@qntx/spark`.

### Breaking

- `transfer-package` signatures fail unless `prepareTransfer` and the refund
  `signFrost` ran on the same signer instance first.
- `signFrost` rejects targets with outputs outside the whitelist above, and
  connector refunds without their `exit` transaction pair; custom clients
  building cooperative exits must pass the pair.

## 0.1.1

### Release

- First version published from CI through npm trusted publishing; every
  package carries npm provenance. 0.1.0 was published by hand (npm requires
  an existing package before a trusted publisher can be configured) from the
  pack artifacts of Publish run 40066238525 at `d1bec8b`; its registry
  tarballs are byte-identical to those artifacts and have no npm provenance,
  but its native binaries carry GitHub build-provenance attestations
  (`gh attestation verify <file> --repo qntx/spark`). The v0.1.0 tag run
  (40067725524) rebuilt all three packages byte-identical to the published
  0.1.0 tarballs. No library code changes.

### Known issues

- RUSTSEC-2026-0387: crypto-bigint < 0.7.6 has timing variability in
  operations meant to be constant-time; it reaches the wasm and native
  backends through k256 0.13, which frost-secp256k1-tr requires, so no
  patched version is reachable until upstream FROST supports k256 0.14.
  Exploitation needs fine-grained timing observation of signing on the
  user's device. Also applies to 0.1.0.

## 0.1.0

First public pre-release. The workspace ships three packages with lockstep versions:

- `@qntx/spark` — platform-neutral Spark client, the `SparkSigner` and `SparkCrypto`
  interfaces, and the `@qntx/spark/server` Lightning Address server.
- `@qntx/spark-wasm` — `SparkCrypto` backend built from `crates/spark-ffi` for Node
  and browsers.
- `@qntx/spark-native` — `SparkCrypto` backend for React Native via Nitro.

### Protocol coverage

- Spark transfers: single- and multi-receiver sends, idempotent `transferId`, and
  incoming-transfer claims.
- Deposits: single-use and multi-UTXO addresses, static deposits with refunds.
- Lightning: send and receive, including delegated receivers.
- Leaves: SSP swaps, leaf optimization and renewal.
- Exits: cooperative exit, unilateral exit (live `unilateralExit` and
  `offlineExitTransactions` from stored chains), and watchtower recovery.
- Tokens: create, mint, transfer and consolidate, including explicit-input retry.
- Spark invoices and the wallet privacy setting.
- LNURL client (pay, withdraw, auth, Lightning Address registration) and the
  `@qntx/spark/server` Lightning Address server; `apps/lnurl-server` is a private
  reference deployment and is not published.

### API surface

- `createSparkClient` requires an explicit `store`; use `createMemorySparkStore`
  for ephemeral wallets.
- `createSparkSigner` binds the operator set, VSS threshold and SSP identity at
  construction; signing requests do not carry them.
- `lightning.sweepHtlcTimeout` spends an expired HTLC output via
  `SparkSigner.signHtlcTimeout`.
- `withdrawals.offlineExitTransactions` builds unilateral-exit transactions from
  stored chains without contacting operators.
- `tokens.balances` and `tokens.outputs` only report rows all operators agree on.
- `invoices.pay` retries a lost response through `transferId` (sats invoices) or
  `inputOutputIds` (token invoices) instead of paying twice.
- A lost token broadcast throws `SparkTokenBroadcastError`, whose
  `inputOutputIds` are the retry handle for `tokens.transfer` and
  `tokens.consolidate`.

### Platforms and requirements

- Node and browsers via `@qntx/spark-wasm`; `SPARK_WASM_INTEGRITY` exposes the
  build-time SRI hash of the shipped `.wasm` for Worker `fetch` integrity checks.
- React Native via `@qntx/spark-native`: Hermes V1 runtime, Nitro 0.37, and a
  streaming `fetch` (such as the `expo/fetch` default in Expo SDK 56+) for events.

### Security status

- Private keys never leave `SparkSigner`; the client holds no key material.
- Lightning receive rejects an SSP invoice carrying any `f` fallback field —
  on-chain addresses and version-31 embedded Spark invoices could redirect the
  payer away from the terms we requested.
- Multiple internal review rounds have hardened the client against malicious
  operators and counterparties — see AUDIT.md and the Security section of the
  README.
- The SDK has not had a third-party audit and has not been run on mainnet.
