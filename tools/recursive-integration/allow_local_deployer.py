# /// script
# requires-python = ">=3.11"
# dependencies = ["substrate-interface==1.7.11", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Add public Alith to the isolated development chain's EVM creator list."""
import argparse
import json
from pathlib import Path
import sys
import time
from substrateinterface import SubstrateInterface, Keypair

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "qualification/subtensor-grandpa-finality"))
import native_chain

ALITH = "0xf24ff3a9cf04c71dbc94d0b566f7a27b94566cac"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chain", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    node = native_chain.checked_node(args.chain)
    if node.rpc("eth_chainId") != "0x2a" or node.rpc("chain_getBlockHash", 0) != "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650":
        raise ValueError("not the isolated development chain")
    substrate = SubstrateInterface(url=node.url, ss58_format=42,
        type_registry_preset="substrate-node-template", auto_discover=False)
    alice = Keypair.create_from_uri("//Alice")
    if substrate.query("Sudo", "Key").value != alice.ss58_address:
        raise ValueError("chain does not use the public development sudo account")
    old = substrate.query("EVM", "WhitelistedCreators").value
    if ALITH in [address.lower() for address in old]:
        print("Alith is already registered")
        return
    call = substrate.compose_call("EVM", "set_whitelist", {"new": [*old, ALITH]})
    sudo = substrate.compose_call("Sudo", "sudo", {"call": call})
    extrinsic = substrate.create_signed_extrinsic(call=sudo, keypair=alice)
    # Reserve the journal first; any later rerun must inspect inclusion rather
    # than repeat a possibly successful extrinsic.
    with args.output.open("x") as stream:
        json.dump({"chain": str(args.chain), "call": call.value, "signed_extrinsic": str(extrinsic.data)}, stream, indent=2)
    native_chain.checked_node(args.chain)
    tx = node.rpc("author_submitExtrinsic", str(extrinsic.data))
    for _ in range(90):
        current = substrate.query("EVM", "WhitelistedCreators").value
        if ALITH in [address.lower() for address in current]:
            with args.output.with_suffix(".observed.json").open("x") as stream:
                json.dump({"extrinsic": tx, "whitelist": current,
                    "header": node.rpc("chain_getHeader")}, stream, indent=2)
            print(tx)
            return
        time.sleep(1)
    raise TimeoutError(f"allowlist update pending; do not resubmit: {tx}")


if __name__ == "__main__":
    main()
