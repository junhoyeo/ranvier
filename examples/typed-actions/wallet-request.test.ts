// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { TypedDataEncoder } from "ethers";

const cli = fileURLToPath(new URL("./wallet-request.ts", import.meta.url));
const run = (...args: string[]) =>
  spawnSync(process.execPath, ["--experimental-strip-types", cli, ...args], { encoding: "utf8" });

for (const [name, primaryType, file] of [
  ["supply", "Supply", "golden-chain184.json"],
  ["transfer", "Transfer", "golden-chain184-transfer.json"],
]) {
  test(`${name}: the serialized request reproduces the chain-184 vector`, () => {
    const fixture = JSON.parse(readFileSync(new URL(file, import.meta.url), "utf8"));
    const result = run(name);
    assert.equal(result.status, 0, result.stderr);
    const request = JSON.parse(result.stdout);
    assert.deepEqual(Object.keys(request).sort(), ["method", "params"]);
    assert.equal(request.method, "eth_signTypedData_v4");
    assert.equal(request.params.length, 2);
    assert.equal(request.params[0], fixture.message.wallet);
    const payload = JSON.parse(request.params[1]);
    assert.deepEqual(Object.keys(payload).sort(), ["domain", "message", "primaryType", "types"]);
    assert.equal(payload.primaryType, primaryType);
    const { EIP712Domain, ...types } = payload.types;
    assert.deepEqual(EIP712Domain, [
      { name: "name", type: "string" }, { name: "version", type: "string" },
      { name: "chainId", type: "uint256" }, { name: "salt", type: "bytes32" },
    ]);
    assert.deepEqual(types, fixture.types);
    assert.deepEqual(payload.domain, { ...fixture.domain, chainId: "0x1" });
    assert.equal(payload.message.destinationChainId, "184");
    assert.deepEqual(Object.keys(payload.message).sort(), Object.keys(fixture.message).sort());
    assert.equal(TypedDataEncoder.hash(payload.domain, types, payload.message), fixture.digest);
  });
}

test("only a single fixture name is accepted", () => {
  for (const args of [[], ["other"], ["transfer", "supply"]]) {
    const result = run(...args);
    assert.equal(result.status, 2);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /supply\|transfer/);
  }
});
