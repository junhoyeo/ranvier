import { createHash } from "node:crypto";
import { TypedDataEncoder, Wallet, getBytes, hexlify, verifyTypedData, keccak256 } from "ethers";
import { writeFileSync, readFileSync, existsSync } from "node:fs";
import assert from "node:assert/strict";
const sha=(v:Uint8Array)=>createHash("sha3-256").update(v).digest();
const cat=(...x:Uint8Array[])=>Buffer.concat(x.map(v=>Buffer.from(v)));
const utf=(s:string)=>Buffer.from(s,"utf8");
const len=(n:number)=>{const r=[]; do {let c=n&127;n=Math.floor(n/128);if(n)c|=128;r.push(c)}while(n);return Buffer.from(r)};
const vec=(b:Uint8Array)=>cat(len(b.length),b); const str=(s:string)=>vec(utf(s));
const num=(n:bigint, bytes:number)=>{let v=n; const b=Buffer.alloc(bytes); for(let i=0;i<bytes;i++){b[i]=Number(v&255n);v>>=8n}if(v)throw Error("overflow");return b};
const addr=(n:number)=>{const b=Buffer.alloc(32);b.writeUInt32BE(n,28);return b};
const fields = [["instanceId","bytes32"],["destinationChainId","uint64"],["account","bytes32"],["wallet","address"],["pool","bytes32"],["asset","bytes32"],["recipient","bytes32"],["assetSymbol","string"],["assetDecimals","uint8"],["amount","uint256"],["amountDisplay","string"],["maxGas","uint64"],["gasPrice","uint64"],["gasToken","bytes32"],["gasSymbol","string"],["gasDecimals","uint8"],["maxFeeDisplay","string"],["expirationMs","uint64"],["aptosDigest","bytes32"]].map(([name,type])=>({name,type}));
const p184=process.argv.includes("--chain184"); const moduleAddr=addr(p184?1:0xcafe); const chainByte=p184?184:4;
const instance=getBytes("0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb");
const types={Supply:fields}; const domain={name:"Ranvier Supply",version:"1",chainId:1,salt:keccak256(cat(utf("ranvier.eip712.domain.v1"),instance,moduleAddr))};
const privateKey="0x"+"01".padStart(64,"0"); const wallet=new Wallet(privateKey); const walletBytes=getBytes(wallet.address);
const fi=cat(moduleAddr,str("eip712_account"),str("authenticate"));
function mapping(input:Uint8Array) { if (!(input instanceof Uint8Array) || input.length !== 20) throw Error("wallet must be 20 raw bytes"); const identity=vec(cat(utf("ranvier.ethereum.eoa.v1"),input)); return sha(cat(fi,vec(identity),Buffer.from([5]))); }
const abstractKey=vec(cat(utf("ranvier.ethereum.eoa.v1"),walletBytes));
const account=mapping(walletBytes);
assert.throws(()=>mapping(utf(wallet.address)),/20 raw bytes/);
const action:any={instanceId:hexlify(instance),destinationChainId:BigInt(chainByte),account:hexlify(account),wallet:wallet.address,pool:hexlify(addr(0x100)),asset:hexlify(addr(0x101)),recipient:hexlify(account),assetSymbol:"USDC",assetDecimals:6,amount:1234567n,amountDisplay:"1.234567 USDC",maxGas:10000n,gasPrice:100n,gasToken:hexlify(addr(0xa)),gasSymbol:p184?"TAO":"APT",gasDecimals:p184?9:8,maxFeeDisplay:p184?"0.001 TAO":"0.01 APT",expirationMs:process.argv.includes("--expired-fixture") ? 1899000000000n : 1900000000000n};
if(process.argv.includes("--bad-gas-symbol")) { action.gasSymbol="BAD"; action.maxFeeDisplay="0.01 BAD"; }
if(process.argv.includes("--bad-gas-decimals")) { action.gasDecimals=9; action.maxFeeDisplay="0.001 APT"; }
const encodeAction=(a:any)=>cat(getBytes(a.instanceId),num(a.destinationChainId,8),getBytes(a.account),vec(getBytes(a.wallet)),getBytes(a.pool),getBytes(a.asset),getBytes(a.recipient),str(a.assetSymbol),num(BigInt(a.assetDecimals),1),num(a.amount,32),str(a.amountDisplay),num(a.maxGas,8),num(a.gasPrice,8),getBytes(a.gasToken),str(a.gasSymbol),num(BigInt(a.gasDecimals),1),str(a.maxFeeDisplay),num(a.expirationMs,8));
const encodeRaw=(b:Uint8Array)=>cat(account,num(0n,8),Buffer.from([2]),moduleAddr,str("eip712_account"),str("supply"),Buffer.from([0,1]),vec(vec(b)),num(action.maxGas,8),num(action.gasPrice,8),num(1900000000n,8),Buffer.from([chainByte]));
const actionBcs=encodeAction(action); const raw=encodeRaw(actionBcs);
const original=cat(sha(utf("APTOS::RawTransaction")),raw);
const aptosDigest=sha(cat(sha(utf("APTOS::AASigningData")),Buffer.from([0]),vec(original),fi));
const message={...action,aptosDigest:hexlify(aptosDigest)};
const digest=TypedDataEncoder.hash(domain,types,message); const signature=await wallet.signTypedData(domain,types,message);
assert.equal(verifyTypedData(domain,types,message,signature),wallet.address);
const envelopeCases:any={};
for (const [name,variant,secondaries,payer] of [["emptyMulti",0,[],null],["secondary",0,[addr(0xcafe)],null],["selfPayer",1,[],account],["otherPayer",1,[],addr(0xcafe)]] as any[]) {
 const body=cat(Buffer.from([variant]),raw,len(secondaries.length),...secondaries,...(payer?[payer]:[]));
 const envelopeOriginal=cat(sha(utf("APTOS::RawTransactionWithData")),body);
 const envelopeDigest=sha(cat(sha(utf("APTOS::AASigningData")),Buffer.from([0]),vec(envelopeOriginal),fi));
 envelopeCases[name]={aptosDigest:hexlify(envelopeDigest),signature:await wallet.signTypedData(domain,types,{...message,aptosDigest:hexlify(envelopeDigest)})};
}
const bindingCases:any={};
for(const f of fields.slice(0,-1)){const changed={...message};const val=changed[f.name];if(f.type==="string")changed[f.name]=val+"X";else if(f.type==="address")changed[f.name]="0x0000000000000000000000000000000000000001";else if(f.type==="bytes32")changed[f.name]=hexlify(Uint8Array.from(getBytes(val), (b,i)=>i===31?b^1:b));else changed[f.name]=BigInt(val)+1n;const signed=await wallet.signTypedData(domain,types,changed);assert.equal(verifyTypedData(domain,types,changed,signed),wallet.address);bindingCases[f.name]={actionBcs:hexlify(encodeAction(changed)),signature:signed};}
const changedWrapper=Uint8Array.from(actionBcs);changedWrapper[0]^=1;const changedRaw=encodeRaw(changedWrapper);const changedOriginal=cat(sha(utf("APTOS::RawTransaction")),changedRaw);const changedDigest=sha(cat(sha(utf("APTOS::AASigningData")),Buffer.from([0]),vec(changedOriginal),fi));
bindingCases.wrapperChanged={raw:hexlify(changedRaw),aptosDigest:hexlify(changedDigest),signature:await wallet.signTypedData(domain,types,{...message,aptosDigest:hexlify(changedDigest)})};
const bindingFile=new URL("./bindings.json",import.meta.url);
if(process.argv.includes("--write") && !process.argv.includes("--expired-fixture") && !process.argv.includes("--bad-gas-symbol") && !process.argv.includes("--bad-gas-decimals") && !p184)writeFileSync(bindingFile,JSON.stringify(bindingCases,null,2)+"\n");
else if (!process.argv.includes("--write") && !process.argv.includes("--expired-fixture") && !process.argv.includes("--bad-gas-symbol") && !process.argv.includes("--bad-gas-decimals") && !p184)assert.deepEqual(bindingCases,JSON.parse(readFileSync(bindingFile,"utf8")));
const envelopeFile=new URL("./envelopes.json",import.meta.url);
if(process.argv.includes("--write") && !process.argv.includes("--expired-fixture") && !process.argv.includes("--bad-gas-symbol") && !process.argv.includes("--bad-gas-decimals") && !p184) writeFileSync(envelopeFile,JSON.stringify(envelopeCases,null,2)+"\n");
else if (!process.argv.includes("--write") && !process.argv.includes("--expired-fixture") && !process.argv.includes("--bad-gas-symbol") && !process.argv.includes("--bad-gas-decimals") && !p184) assert.deepEqual(envelopeCases,JSON.parse(readFileSync(envelopeFile,"utf8")));
const serial=(v:any)=>JSON.parse(JSON.stringify(v,(_k,val)=>typeof val==='bigint'?val.toString():val));
const result=serial({domain,types,message,abstractPublicKey:hexlify(abstractKey),actionBcs:hexlify(actionBcs),aptosRawTransaction:hexlify(raw),digest,signature});
const golden=new URL(p184 ? "./golden-chain184.json" : process.argv.includes("--expired-fixture") ? "./golden-expired.json" : process.argv.includes("--bad-gas-symbol") ? "./golden-bad-gas-symbol.json" : process.argv.includes("--bad-gas-decimals") ? "./golden-bad-gas-decimals.json" : "./golden.json",import.meta.url); if(process.argv.includes("--write")) writeFileSync(golden,JSON.stringify(result,null,2)+"\n"); else assert.deepEqual(result,JSON.parse(readFileSync(golden,"utf8")));
for(const f of fields){const changed={...message}; const v=changed[f.name]; if(f.type==="string")changed[f.name]=v+"x";else if(f.type==="address")changed[f.name]="0x0000000000000000000000000000000000000001";else if(f.type==="bytes32")changed[f.name]=hexlify(Uint8Array.from(getBytes(v), (b,i)=>i===31?b^1:b));else changed[f.name]=BigInt(v)+1n;assert.notEqual(TypedDataEncoder.hash(domain,types,changed),digest, f.name);}
assert.notEqual(TypedDataEncoder.hash({...domain,chainId:2},types,message),digest);
assert.notEqual(TypedDataEncoder.hash({...domain,salt:hexlify(addr(3))},types,message),digest);
console.log(JSON.stringify(result,null,2)); console.log(`verified ${fields.length} field mutations, domain mutations and raw-address input`);
