// Chain-184 TaoCoin `Transfer` vector for 0x1::eip712_account. Research fixture
// only: the private key is public test key 1 and must never hold funds.
import { createHash } from "node:crypto";
import { TypedDataEncoder, Wallet, getBytes, hexlify, verifyTypedData, keccak256 } from "ethers";
import { writeFileSync, readFileSync } from "node:fs";
import assert from "node:assert/strict";

const sha = (v: Uint8Array) => createHash("sha3-256").update(v).digest();
const cat = (...x: Uint8Array[]) => Buffer.concat(x.map((v) => Buffer.from(v)));
const utf = (s: string) => Buffer.from(s, "utf8");
const len = (n: number) => { const r = []; do { let c = n & 127; n = Math.floor(n / 128); if (n) c |= 128; r.push(c); } while (n); return Buffer.from(r); };
const vec = (b: Uint8Array) => cat(len(b.length), b);
const str = (s: string) => vec(utf(s));
const num = (n: bigint, bytes: number) => { let v = n; const b = Buffer.alloc(bytes); for (let i = 0; i < bytes; i++) { b[i] = Number(v & 255n); v >>= 8n; } if (v) throw Error("overflow"); return b; };
const addr = (n: number) => { const b = Buffer.alloc(32); b.writeUInt32BE(n, 28); return b; };

const fields = [
  ["instanceId", "bytes32"], ["destinationChainId", "uint64"], ["account", "bytes32"], ["wallet", "address"],
  ["recipient", "bytes32"], ["asset", "bytes32"], ["assetSymbol", "string"], ["assetDecimals", "uint8"],
  ["amount", "uint64"], ["amountDisplay", "string"], ["maxGas", "uint64"], ["gasPrice", "uint64"],
  ["maxFeeDisplay", "string"], ["expirationMs", "uint64"], ["aptosDigest", "bytes32"],
].map(([name, type]) => ({ name, type }));
const types = { Transfer: fields };

const moduleAddr = addr(1);
const chainByte = 184;
const instance = getBytes("0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb");
const domain = { name: "Ranvier Transfer", version: "1", chainId: 1, salt: keccak256(cat(utf("ranvier.eip712.domain.v1"), instance, moduleAddr)) };
const wallet = new Wallet("0x" + "01".padStart(64, "0"));
const walletBytes = getBytes(wallet.address);
const fi = cat(moduleAddr, str("eip712_account"), str("authenticate"));
const abstractKey = vec(cat(utf("ranvier.ethereum.eoa.v1"), walletBytes));
// The framework wraps the abstract public key in a second BCS vector.
const account = sha(cat(fi, vec(abstractKey), Buffer.from([5])));

const action: any = {
  instanceId: hexlify(instance), destinationChainId: BigInt(chainByte), account: hexlify(account), wallet: wallet.address,
  recipient: hexlify(addr(0xb0b)), asset: hexlify(addr(0xa)), assetSymbol: "TAO", assetDecimals: 9,
  amount: 250000000n, amountDisplay: "0.25 TAO", maxGas: 20000n, gasPrice: 100n, maxFeeDisplay: "0.002 TAO",
  expirationMs: 1900000000000n,
};
const encodeAction = (a: any) => cat(
  getBytes(a.instanceId), num(a.destinationChainId, 8), getBytes(a.account), vec(getBytes(a.wallet)),
  getBytes(a.recipient), getBytes(a.asset), str(a.assetSymbol), num(BigInt(a.assetDecimals), 1),
  num(a.amount, 8), str(a.amountDisplay), num(a.maxGas, 8), num(a.gasPrice, 8), str(a.maxFeeDisplay),
  num(a.expirationMs, 8));
const actionBcs = encodeAction(action);
const raw = cat(account, num(0n, 8), Buffer.from([2]), moduleAddr, str("eip712_account"), str("transfer"),
  Buffer.from([0, 1]), vec(vec(actionBcs)), num(action.maxGas, 8), num(action.gasPrice, 8), num(1900000000n, 8),
  Buffer.from([chainByte]));
const original = cat(sha(utf("APTOS::RawTransaction")), raw);
const aptosDigest = sha(cat(sha(utf("APTOS::AASigningData")), Buffer.from([0]), vec(original), fi));
const message = { ...action, aptosDigest: hexlify(aptosDigest) };
const digest = TypedDataEncoder.hash(domain, types, message);
const signature = await wallet.signTypedData(domain, types, message);
assert.equal(verifyTypedData(domain, types, message, signature), wallet.address);

for (const f of fields) {
  const changed: any = { ...message };
  const v = changed[f.name];
  if (f.type === "string") changed[f.name] = v + "x";
  else if (f.type === "address") changed[f.name] = "0x0000000000000000000000000000000000000001";
  else if (f.type === "bytes32") changed[f.name] = hexlify(Uint8Array.from(getBytes(v), (b, i) => (i === 31 ? b ^ 1 : b)));
  else changed[f.name] = BigInt(v) + 1n;
  assert.notEqual(TypedDataEncoder.hash(domain, types, changed), digest, f.name);
}
assert.notEqual(TypedDataEncoder.hash({ ...domain, chainId: 2 }, types, message), digest);
assert.notEqual(TypedDataEncoder.hash({ ...domain, name: "Ranvier Supply" }, types, message), digest);

const serial = (v: any) => JSON.parse(JSON.stringify(v, (_k, val) => (typeof val === "bigint" ? val.toString() : val)));
const result = serial({ domain, types, message, abstractPublicKey: hexlify(abstractKey), actionBcs: hexlify(actionBcs), aptosRawTransaction: hexlify(raw), digest, signature });
const golden = new URL("./golden-chain184-transfer.json", import.meta.url);
if (process.argv.includes("--write")) writeFileSync(golden, JSON.stringify(result, null, 2) + "\n");
else assert.deepEqual(result, JSON.parse(readFileSync(golden, "utf8")));
console.log(`verified Transfer vector: ${fields.length} field mutations and 2 domain mutations`);
