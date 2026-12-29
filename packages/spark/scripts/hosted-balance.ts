#!/usr/bin/env bun
/// <reference types="node" />
// Hosted-suite balance guard: prints account 0's spendable balance after claiming
// pending transfers (sats, one
// number) and exits 1 below MIN_BALANCE_SATS with the faucet instructions. The
// spark address is public; the seed is never logged. .github/workflows/regtest.yml
// runs this before and after the hosted suite; locally it works the same way
// (seed from SPARK_HOSTED_SEED or the gitignored .env.hosted).
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { bytesToHex, equalBytes } from "@noble/curves/utils.js";

import { encodeSparkAddress } from "../src/core/address.ts";
import { hostedSeed, hostedWallet } from "../tests/support/hosted.ts";

const MIN_BALANCE_SATS = 100_000;

const wallet = await hostedWallet(hostedSeed(), 0);
const claimed = await wallet.client.transfers.claimPending();
for (const failure of claimed.failures) {
  const message = failure.error instanceof Error ? failure.error.message : String(failure.error);
  console.error(`claim pending transfer ${failure.transferId} failed: ${message}`);
}
const point = (key: Uint8Array) => secp256k1.Point.fromBytes(key);
const hex = bytesToHex;
const identity = await wallet.signer.identityPublicKey();
console.error(`account identity ${hex(identity)}`);
const yn = (value: boolean) => (value ? "y" : "n");

const pending = await wallet.client.transfers.pending();
const diagnostics = pending.flatMap((transfer) => {
  console.error(`pending transfer ${transfer.id}: ${transfer.status} ${transfer.type}`);
  return transfer.leaves.map(async (leaf) => {
    try {
      const [received] = await wallet.signer.receivedPublicKeys([leaf.secretCipher]);
      const [leafKey] = await wallet.signer.publicKeys([{ type: "leaf", leafId: leaf.leaf.id }]);
      if (received === undefined || leafKey === undefined) {
        console.error(`pending leaf ${leaf.leaf.id}: signer returned no public key`);
        return;
      }
      const owner = leaf.leaf.ownerSigningPublicKey;
      const tweak = leaf.pendingKeyTweakPublicKey;
      const minusTweak =
        tweak.length === 0 ? undefined : point(owner).subtract(point(tweak)).toBytes(true);
      const plusTweak =
        tweak.length === 0 ? undefined : point(owner).add(point(tweak)).toBytes(true);
      console.error(
        `pending leaf ${leaf.leaf.id}: owner=${hex(owner)} received=${hex(received)} ` +
          `leaf=${hex(leafKey)} ownerIdentity=${hex(leaf.leaf.ownerIdentityPublicKey)} tweakLen=${tweak.length} ` +
          `received=owner:${yn(equalBytes(received, owner))} ` +
          `received=owner-tweak:${yn(minusTweak !== undefined && equalBytes(received, minusTweak))} ` +
          `received=owner+tweak:${yn(plusTweak !== undefined && equalBytes(received, plusTweak))} ` +
          `owner=leaf:${yn(equalBytes(owner, leafKey))} ` +
          `owner-tweak=leaf:${yn(minusTweak !== undefined && equalBytes(minusTweak, leafKey))} ` +
          `owner+tweak=leaf:${yn(plusTweak !== undefined && equalBytes(plusTweak, leafKey))}`,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error(`pending leaf ${leaf.leaf.id}: diagnostic failed: ${message}`);
    }
  });
});
await Promise.all(diagnostics);
const balance = await wallet.client.balance();
const address = encodeSparkAddress({
  network: "regtest",
  identityPublicKey: await wallet.signer.identityPublicKey(),
});
console.log(balance);
wallet.client.close();
wallet.signer.dispose();
if (balance < MIN_BALANCE_SATS) {
  console.error(
    `hosted balance ${balance} sats is below ${MIN_BALANCE_SATS} — top up via ` +
      `https://app.lightspark.com/regtest-faucet (account 0 address: ${address})`,
  );
  process.exit(1);
}
