# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only pinned native-498 verifier eth_call controls; never signs or sends.

EIP-1898 canonical block selection is mandatory; no latest/height fallback.
Results are local RPC observations, not transaction receipts, finality proofs,
publication acceptance or authorization to submit. No calls run on import.
"""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

import native_deposit_outcome as outcome
import native_settlement as native
import private_settlement as core
import retrospective_deposit_collect as collector

BLOCK="0x61995b16a07d76ce8da2433a6054109977344af327c1159b41ef18dd183903d5"
BLOCK_NUMBER=512
AMM_VKEY="001319f86c7f1ab259c26e7fc7406c6f9476467c1541abd4ee1e24c1a5d01efd"
AMM_PUBLIC_SHA256="fe89a5d7a3263607f5d0e7b16dd463dcb95c999b5b14e787d7d32604660bc0e7"
AMM_PROOF_SHA256="0560a30b3c9ee4ced5e03a8b45241b1c2dc8780dc2688caeee9fdaca04dcb841"
AMM_PUBLIC_SIZE=88230
A_PUBLIC_SIZE=873
PROOF_SIZE=356
INVALID_PROOF="0x7fcdd1f4"


def _word(n): return n.to_bytes(32,"big")
def _dynamic(data): return _word(len(data))+data+bytes((-len(data))%32)


def _calldata(vkey, public, proof):
    a,b=_dynamic(public),_dynamic(proof)
    return "0x"+(bytes.fromhex("41493c60")+vkey+_word(96)+_word(96+len(a))+a+b).hex()


def _read_exact(path, size):
    """Read a regular file once without following a final-component symlink."""
    fd=os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        metadata=os.fstat(fd)
        core.run.check(stat.S_ISREG(metadata.st_mode) and metadata.st_size == size, "wrong input type or size")
        with os.fdopen(fd,"rb",closefd=False) as f:
            data=f.read(size+1)
        core.run.check(len(data)==size, "input changed size while reading")
        return data
    finally:
        os.close(fd)


def _snapshot(config):
    check=core.run.check
    check(set(config)=={"profile","vkey","public_path","public_sha256","proof_path","proof_sha256"}, "invalid config fields")
    profile=config["profile"]
    check(profile in ("amm","a"), "unknown proof profile")
    vkey=core.byte32(config["vkey"])
    check(vkey.hex() == (AMM_VKEY if profile=="amm" else core.VKEY.hex()), "wrong profile vkey")
    public_path,proof_path=Path(config["public_path"]),Path(config["proof_path"])
    check(public_path.is_absolute() and proof_path.is_absolute() and proof_path.suffix==".solidity", "wrong input paths")
    public=_read_exact(public_path,AMM_PUBLIC_SIZE if profile=="amm" else A_PUBLIC_SIZE)
    proof=_read_exact(proof_path,PROOF_SIZE)
    public_sha,proof_sha=hashlib.sha256(public).hexdigest(),hashlib.sha256(proof).hexdigest()
    check(public_sha == config["public_sha256"] and proof_sha == config["proof_sha256"], "proof or public bytes mismatch")
    if profile=="amm":
        check(public_sha==AMM_PUBLIC_SHA256 and proof_sha==AMM_PROOF_SHA256, "wrong pinned AMM vector")
    return vkey,public,proof


def _rpc(node, method, *params):
    rows=node.batch([(method,list(params))])
    core.run.check(isinstance(rows,list) and len(rows)==1 and isinstance(rows[0],dict), "invalid RPC response")
    return rows[0]


def run(node, config):
    """Snapshot inputs first, then perform only checked, canonical read calls."""
    vkey,public,proof=_snapshot(config)
    head=_rpc(node,"eth_getBlockByHash",BLOCK,False)
    block=head.get("result")
    core.run.check(isinstance(block,dict) and block.get("hash","").lower()==BLOCK
        and int(block["number"],16)==BLOCK_NUMBER, "wrong block or unavailable block")
    selector={"blockHash":BLOCK,"requireCanonical":True}
    code=_rpc(node,"eth_getCode",outcome.VERIFIER,selector)
    core.run.check("result" in code and isinstance(code["result"],str), "EIP-1898 code unavailable")
    data=bytes.fromhex(code["result"].removeprefix("0x"))
    core.run.check(core.keccak(data)==core.VERIFIER_HASH, "wrong verifier runtime code")
    def call(p,q):
        return _rpc(node,"eth_call",{"to":outcome.VERIFIER,"gas":"0x1c9c380",
            "data":_calldata(vkey,p,q)},selector)
    valid=call(public,proof)
    core.run.check(valid.get("result")=="0x" and "error" not in valid, "valid verifier call failed")
    bad_proof=bytearray(proof); bad_proof[-1]^=1
    changed_proof=call(public,bytes(bad_proof))
    core.run.check(changed_proof.get("error",{}).get("data")==INVALID_PROOF and "result" not in changed_proof,
        "mutated proof did not fail with expected verifier error")
    bad_public=bytearray(public); bad_public[-1]^=1
    changed_public=call(bytes(bad_public),proof)
    core.run.check(changed_public.get("error",{}).get("data")==INVALID_PROOF and "result" not in changed_public,
        "mutated public values did not fail with expected verifier error")
    # Do not persist private vectors, calldata, paths, or untrusted error text.
    files={"block-head.json":collector.encoded({"hash":BLOCK,"number":BLOCK_NUMBER}),
        "block-code.json":collector.encoded({"keccak":"0x"+core.keccak(data).hex()}),
        "valid.json":collector.encoded({"result":"0x"}),
        "mutated-proof.json":collector.encoded({"error_data":INVALID_PROOF}),
        "mutated-public.json":collector.encoded({"error_data":INVALID_PROOF})}
    report={"scope":"checked-node RPC eth_call observations only; not finality or settlement",
        "profile":config["profile"],"block_hash":BLOCK,"block_number":BLOCK_NUMBER,
        "verifier":outcome.VERIFIER,"verifier_code_keccak":"0x"+core.VERIFIER_HASH.hex(),
        "vkey":"0x"+vkey.hex(),"public_sha256":hashlib.sha256(public).hexdigest(),
        "proof_sha256":hashlib.sha256(proof).hexdigest(),
        "result_sha256":{name:collector.digest(data) for name,data in files.items()}}
    return files,report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config",type=Path); parser.add_argument("output",type=Path)
    args=parser.parse_args(); core.run.check(not args.output.exists() and not args.output.is_symlink(), "output exists")
    config=json.loads(args.config.read_bytes())
    module,live=native.load_pinned_runner()
    node=native.CheckedNode(module,live,native.RUN_DIR,native.DEPOSIT_EVIDENCE)
    files,report=run(node,config); collector.write_new(args.output,files,report)
    print(json.dumps(report,indent=2))

if __name__ == "__main__": main()
