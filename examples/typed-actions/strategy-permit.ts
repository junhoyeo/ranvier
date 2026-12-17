/**
 * Deterministic, offline EIP-712 fixture for strategy::mandate.
 *
 * The key below is the public Ethereum test key #1. It must never receive
 * assets. This script talks to no provider and submits no transaction.
 */
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import {
  TypedDataEncoder,
  Wallet,
  getBytes,
  hexlify,
  verifyTypedData,
} from "ethers";

const fixture = new URL("./strategy-permit.json", import.meta.url);
const write = process.argv.includes("--write");

const instance = "0x6f39b3f35e42d84e1b1f9d8b1a449449bfcfdb6e26a6fdc906d0ecbd907e5df8";
const vaultModule = "0x" + "00".repeat(30) + "5a17";
const agent = "0x" + "00".repeat(30) + "0b0b";
const domain = {
  name: "Ranvier Autopilot",
  version: "1",
  chainId: 1,
  salt: instance,
};
const types = {
  Mandate: [
    { name: "owner", type: "address" },
    { name: "agent", type: "bytes32" },
    { name: "vaultModule", type: "bytes32" },
    { name: "action", type: "string" },
    { name: "market", type: "string" },
    { name: "budgetUSDC", type: "uint64" },
    { name: "perTradeUSDC", type: "uint64" },
    { name: "slippageBps", type: "uint64" },
    { name: "expiresAt", type: "uint64" },
    { name: "nonce", type: "uint64" },
  ],
};
const wallet = new Wallet("0x" + "01".padStart(64, "0"));
const message = {
  owner: wallet.address,
  agent,
  vaultModule,
  action: "Grant",
  market: "FlowX tUSDC/tBTC 0.05%",
  budgetUSDC: 1000n,
  perTradeUSDC: 100n,
  slippageBps: 50n,
  expiresAt: 1_900_000_000n,
  nonce: 7n,
};

function json(value: unknown) {
  return JSON.parse(JSON.stringify(value, (_key, item) =>
    typeof item === "bigint" ? item.toString() : item,
  ));
}

const signature = await wallet.signTypedData(domain, types, message);
const digest = TypedDataEncoder.hash(domain, types, message);
assert.equal(verifyTypedData(domain, types, message, signature), wallet.address);
assert.equal(getBytes(signature).length, 65);
const v = getBytes(signature)[64];
assert.ok(v === 27 || v === 28, "ethers signature must be canonical Ethereum r,s,v");

const output = json({ domain, types, primaryType: "Mandate", message, digest, signature });
if (write) {
  writeFileSync(fixture, JSON.stringify(output, null, 2) + "\n");
} else {
  assert.ok(existsSync(fixture), "missing strategy-permit.json; run with --write once");
  assert.deepEqual(output, JSON.parse(readFileSync(fixture, "utf8")));
}

// Every EIP-712 field, including every domain field, must bind the signer.
for (const field of types.Mandate) {
  const changed: Record<string, unknown> = { ...message };
  const current = changed[field.name];
  if (field.type === "string") changed[field.name] = `${current} x`;
  else if (field.type === "address") changed[field.name] = "0x0000000000000000000000000000000000000001";
  else if (field.type === "bytes32") {
    const bytes = getBytes(current as string);
    bytes[31] ^= 1;
    changed[field.name] = hexlify(bytes);
  } else changed[field.name] = BigInt(current as bigint) + 1n;
  assert.notEqual(TypedDataEncoder.hash(domain, types, changed), digest, field.name);
}
assert.notEqual(TypedDataEncoder.hash({ ...domain, chainId: 2 }, types, message), digest, "chainId");
assert.notEqual(TypedDataEncoder.hash({ ...domain, salt: vaultModule }, types, message), digest, "salt");
assert.notEqual(TypedDataEncoder.hash({ ...domain, name: "Other" }, types, message), digest, "name");
assert.notEqual(TypedDataEncoder.hash({ ...domain, version: "2" }, types, message), digest, "version");
console.log(JSON.stringify(output, null, 2));
console.log("verified 10 mandate fields and 4 domain-field mutations");
