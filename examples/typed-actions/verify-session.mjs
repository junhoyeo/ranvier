#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Verify one Ranvier Sign In EIP-712 envelope from stdin. Never print input or signatures.

import { getAddress, verifyTypedData } from "ethers";

const TYPES = {
  SignIn: [
    { name: "owner", type: "address" },
    { name: "origin", type: "string" },
    { name: "audience", type: "string" },
    { name: "nonce", type: "bytes32" },
    { name: "issuedAt", type: "uint64" },
    { name: "expiresAt", type: "uint64" },
  ],
};

try {
  const input = JSON.parse(await new Response(process.stdin).text());
  const owner = getAddress(input.owner).toLowerCase();
  const types = { ...TYPES };
  delete types.EIP712Domain;
  const recovered = verifyTypedData(input.domain, types, input.message, input.signature).toLowerCase();
  process.stdout.write(JSON.stringify({ owner, recovered }));
} catch {
  process.exitCode = 1;
}
