// SPDX-License-Identifier: AGPL-3.0-or-later
// Preview the wallet request for a checked-in fixture; no provider or signer is used.
import { readFileSync } from "node:fs";
import { TypedDataEncoder } from "ethers";

const files = new Map([
  ["supply", "golden-chain184.json"],
  ["transfer", "golden-chain184-transfer.json"],
]);
const args = process.argv.slice(2);
const file = args.length === 1 ? files.get(args[0]) : undefined;
if (!file) {
  console.error("usage: wallet-request.ts supply|transfer");
  process.exitCode = 2;
} else {
  const fixture = JSON.parse(readFileSync(new URL(file, import.meta.url), "utf8"));
  const payload = TypedDataEncoder.getPayload(fixture.domain, fixture.types, fixture.message);
  // ethers infers the domain type when hashing; wallet RPC needs it in the payload.
  const { EIP712Domain, ...types } = payload.types;
  if (TypedDataEncoder.hash(payload.domain, types, payload.message) !== fixture.digest) {
    throw new Error(`${args[0]}: wallet payload differs from the recorded digest`);
  }
  console.log(JSON.stringify({
    method: "eth_signTypedData_v4",
    params: [fixture.message.wallet, JSON.stringify(payload)],
  }, null, 2));
}
