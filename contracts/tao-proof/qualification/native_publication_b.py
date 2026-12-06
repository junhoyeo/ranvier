# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""B publication components only; no sender or authority to transact.

This is not a sender or an A-finality gate. The approved fixture is for the
owner-selected original chain83 beneficiary; control of that account is not
established. Actual inclusion timestamp must be checked before proving.
"""
import hashlib
import json
import threading
from dataclasses import dataclass
from pathlib import Path

import native_deposit_execute as deposit
import native_settlement as native

core=native.core
A_HEAD=bytes.fromhex("30a4863e13381ff8407336332a784944791cb88ef47c2ed696607aee1c997378")
A_ROOT=bytes.fromhex("4acbc47ebb5f2ffcabce9282fa05a87cef631a6749e8ebdc9edd45f6d886e8ea")
EXPIRY=1797164880
# Owner approved the original chain83 beneficiary 0x01 repeated 32 times.
APPROVED_B_SHA256="8815d2d9c97794fae7a6eab410977513d5c712dd0e1f49cd2f2fd0663582202a"
APPROVED_B_ORDERED=bytes.fromhex("bf80c2dba8414fd66633b9ce08078b508c87fdce76c9c88659b39064a8b864b8")
B_TRANSACTIONS=native.RUN_DIR/"qualified-witness-aabf180/batch/transactions.bcs"


def verified_ordered():
    core.run.check(isinstance(APPROVED_B_SHA256,str) and isinstance(APPROVED_B_ORDERED,bytes)
        and len(APPROVED_B_ORDERED)==32 and isinstance(B_TRANSACTIONS,Path), "B transaction pins not approved")
    import os,stat
    path=B_TRANSACTIONS
    core.run.check(path.is_absolute() and path.resolve()==path and path.is_relative_to(native.RUN_DIR.resolve()),
        "B transaction path outside pinned run or contains symlinks")
    parents=list(path.parents)
    private=next((directory for directory in parents if directory.is_relative_to(native.RUN_DIR.resolve())
        and directory!=native.RUN_DIR.resolve() and directory.is_dir()
        and directory.stat().st_uid==os.getuid() and stat.S_IMODE(directory.stat().st_mode)==0o700),None)
    core.run.check(private is not None,"B witness must be inside an owner-only directory")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as file:
        info=os.fstat(file.fileno())
        core.run.check(stat.S_ISREG(info.st_mode) and info.st_size==843,"wrong B transaction file")
        data=file.read(844)
    core.run.check(len(data)==843 and hashlib.sha256(data).hexdigest()==APPROVED_B_SHA256
        and hashlib.sha3_256(data).digest()==APPROVED_B_ORDERED,"B transaction pin mismatch")
    return APPROVED_B_ORDERED


@dataclass(frozen=True)
class PublicationContext:
    ordered_inputs: bytes
    expected_hash: str


def verify_raw(raw_hex, directory, context):
    core.run.check(isinstance(context,PublicationContext) and context.ordered_inputs==verified_ordered()
        and directory.resolve()==native.DEPOSIT_EVIDENCE.resolve(),"B publication context mismatch")
    payload=core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",context.ordered_inputs,2,A_HEAD,7,0)
    core.run.check(payload.startswith("0x312daf6d"),"wrong B publication selector")
    intent_bytes=(directory/"publication-b-intent.json").read_bytes()
    intent=json.loads(intent_bytes)
    digest=native.verify_signed_deposit_intent(intent_bytes,signer=core.run.ALITH.address,
        chain_id=42,nonce=6,inbox=native.DEPOSIT_INBOX,value=0,calldata=bytes.fromhex(payload[2:]),
        gas_price=20_000_000_000,gas=10_000_000)
    core.run.check(intent["signed_raw"]==raw_hex and digest==context.expected_hash,"B intent mismatch")
    return digest


class ReviewedPublicationNode:
    def __init__(self, checked_node, context):
        core.run.check(isinstance(context,PublicationContext),"missing B context")
        self.__checked_node=checked_node; self.__context=context; self.__lock=threading.Lock()
    def batch(self,calls):
        if not any(method=="eth_sendRawTransaction" for method,_ in calls):
            return self.__checked_node.batch(calls)
        with self.__lock: context,self.__context=self.__context,None
        core.run.check(context is not None,"B authorization already consumed")
        core.run.check(len(calls)==1 and calls[0][0]=="eth_sendRawTransaction" and len(calls[0][1])==1,
            "B mode requires one send")
        verify_raw(calls[0][1][0],self.__checked_node.evidence,context)
        checked=self.__checked_node.checked(); rows=checked.batch(calls); self.__checked_node.checked()
        return rows
    def rpc(self,method,*args):
        row,=self.batch([(method,list(args))]); core.run.check("result" in row,row); return row["result"]


def publication_id(ordered,height,timestamp):
    core.run.check(isinstance(ordered,bytes) and len(ordered)==32 and height>=2 and 0<timestamp<EXPIRY,
        "B publication timestamp invalid or expired")
    data=(b"ranvier/local-native-inbox-publication/v1\0"+(42).to_bytes(32,"big")
        +bytes.fromhex(native.DEPOSIT_INBOX[2:])+core.INSTANCE+ordered+(2).to_bytes(8,"big")
        +A_HEAD+(7).to_bytes(8,"big")+bytes([0])+(2).to_bytes(8,"big")+(2).to_bytes(8,"big")
        +height.to_bytes(32,"big")+timestamp.to_bytes(32,"big")+(height-2).to_bytes(32,"big"))
    return hashlib.sha256(data).digest()


def observe(node,result,digest,ordered):
    """Reconcile a provisional receipt, not a proof of finality or authority."""
    core.run.check(ordered==verified_ordered(),"unapproved B inputs")
    tx,receipt=result["transaction"],result["receipt"]
    block=node.rpc("eth_getBlockByHash",receipt["blockHash"],False)
    height,timestamp=int(block["number"],16),int(block["timestamp"],16)
    pid=publication_id(ordered,height,timestamp)
    core.run.check(height>=1192,"deposits not mature")
    parent=node.rpc("eth_getBlockByHash",block["parentHash"],False)
    sub,mapped=deposit._mapped_block(node,height,block["hash"])
    parent_sub,_=deposit._mapped_block(node,height-1,parent["hash"])
    payload=core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",ordered,2,A_HEAD,7,0)
    core.run.check(mapped["substrate_parent"]==parent_sub.lower()
        and parent["hash"].lower()==block["parentHash"].lower() and int(parent["number"],16)+1==height
        and mapped["transaction_hashes"]==[digest] and [x.lower() for x in block["transactions"]]==[digest]
        and int(tx["transactionIndex"],16)==int(receipt["transactionIndex"],16)==0
        and result["hash"].lower()==tx["hash"].lower()==receipt["transactionHash"].lower()==digest
        and int(receipt["status"],16)==1 and receipt.get("contractAddress") is None
        and tx["blockHash"].lower()==receipt["blockHash"].lower()==block["hash"].lower()
        and int(tx["blockNumber"],16)==int(receipt["blockNumber"],16)==height
        and tx["from"].lower()==receipt["from"].lower()==core.run.ALITH.address.lower()
        and tx["to"].lower()==receipt["to"].lower()==native.DEPOSIT_INBOX.lower()
        and int(tx["nonce"],16)==6 and int(tx["chainId"],16)==42 and int(tx["value"],16)==0
        and int(tx["gas"],16)==10_000_000 and int(tx["gasPrice"],16)==20_000_000_000
        and tx["input"].lower()==payload.lower() and receipt["logs"]==[],"B receipt mismatch")
    packed=7|(2<<64)|(2<<136)
    expected=[ordered,A_HEAD,core.evm_word(packed),core.evm_word(2),core.evm_word(height),
        core.evm_word(timestamp),core.evm_word(height-2)]
    keys=core.inbox_publication_keys(native.DEPOSIT_INBOX,"0x"+pid.hex())
    calls=[("state_getStorage",[key,sub]) for key in keys]
    calls += [("eth_call",[{"to":native.DEPOSIT_INBOX,"data":core.run.data("publication(bytes32)",pid)},hex(height)]),
        ("chain_getBlockHash",[height])]
    rows=node.batch(calls)
    core.run.check(isinstance(rows,list) and len(rows)==len(calls) and all(isinstance(row,dict)
        and row.get("jsonrpc")=="2.0" and type(row.get("id")) is int and row["id"]==i
        and "result" in row and "error" not in row for i,row in enumerate(rows)),"B readback failed")
    data=[row["result"] for row in rows]
    words=[bytes(32) if raw is None else bytes.fromhex(raw.removeprefix("0x")) for raw in data[:7]]
    core.run.check(words==expected and data[-1]==sub,"B publication storage or mapping changed")
    types=["bytes32","bytes32","uint64","uint64","uint8","uint64","uint64","uint256","uint256","uint256"]
    decoded=core.decode(types,bytes.fromhex(data[7].removeprefix("0x")))
    core.run.check(decoded==(ordered,A_HEAD,7,2,0,2,2,height,timestamp,height-2),"B publication ABI mismatch")
    return {"scope":"provisional RPC only; timestamp requires authenticated inclusion before proof",
        "publication_id":"0x"+pid.hex(),"result":result,"ethereum_block":block,"ethereum_parent":parent,
        "substrate_mapping":mapped,"substrate_parent":parent_sub,"storage_keys":keys,
        "storage_words":["0x"+word.hex() for word in words]}
