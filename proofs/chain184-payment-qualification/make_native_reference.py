#!/usr/bin/env python3
"""External local-reference encoder, not a guest input and not L1 authority."""
import hashlib
import sys
from pathlib import Path

D=b"ranvier/qualification/chain184/signed-payment-execution/v1\0"
INSTANCE=bytes.fromhex("888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb")
HEADER=["1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf", "20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316", "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc", "5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f", "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb"]
HOLDING=bytes.fromhex("14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d")

def main():
    if len(sys.argv)!=4: raise SystemExit("usage: make_native_reference.py NATIVE_FACTS.bin MEASURED_MODULE_DIGEST_HEX NEW_PUBLIC.bin")
    facts=Path(sys.argv[1]).read_bytes(); module=bytes.fromhex(sys.argv[2]);
    if len(module)!=32: raise SystemExit("module digest must be 32 bytes")
    if hashlib.sha256(facts).hexdigest()!="46d5ff0738bb64961e59f87fbe9b0a8af152527e7875233741c67a8a22ed41e0": raise SystemExit("wrong native facts")
    body=INSTANCE+bytes([184])+b"".join(map(bytes.fromhex,HEADER))+module+HOLDING+(2).to_bytes(8,"big")+(2).to_bytes(8,"big")+facts
    public=D+hashlib.sha256(D+body).digest()
    with Path(sys.argv[3]).open("xb") as output: output.write(public)
    print(f"body_len={len(body)} public_len={len(public)} public_hex={public.hex()}")
if __name__=="__main__": main()
