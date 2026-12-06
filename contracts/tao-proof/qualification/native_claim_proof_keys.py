# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Derive candidate #205 claim storage keys; not an authenticated layout.

The caller must independently authenticate the deployed vault bytecode/layout,
and prove each value or absence under a justified state root. No RPC or claims.
"""
import native_claim_checks as claim
import native_deposit_outcome as outcome
import private_settlement as core


def check_layout(layout):
    """Check the local Forge layout's semantic mapping and counter types."""
    entries={row["label"]:row for row in layout["storage"]}
    required={"spentPosition":("20",0,"mapping(uint64 => mapping(uint64 => bool))"),
        "spentIntent":("21",0,"mapping(bytes32 => bool)"),
        "paidWithdrawals":("22",0,"uint128"),"paidRefunds":("22",16,"uint128")}
    for name,(slot,offset,label) in required.items():
        row=entries[name]; typ=layout["types"][row["type"]]
        core.run.check(row["slot"]==slot and type(row["offset"]) is int and row["offset"]==offset
            and typ["label"]==label,"local claim storage layout mismatch")


def keys():
    """Candidate keys for (height=2,index=0,intent) and recipient AccountId32."""
    height=(2).to_bytes(32,"big"); index=(0).to_bytes(32,"big")
    position_inner=core.keccak(height+(20).to_bytes(32,"big"))
    position_slot=core.keccak(index+position_inner)
    intent_slot=core.keccak(claim.INTENT+(21).to_bytes(32,"big"))
    return {"spent_position_slot":"0x"+position_slot.hex(), "spent_intent_slot":"0x"+intent_slot.hex(),
        "spent_position":core.evm_storage_key(outcome.VAULT,int.from_bytes(position_slot,"big")),
        "spent_intent":core.evm_storage_key(outcome.VAULT,int.from_bytes(intent_slot,"big")),
        "paid_counters":core.evm_storage_key(outcome.VAULT,22),
        "recipient_account":core.system_account_key(claim.BENEFICIARY),
        "vault_account":core.system_account_key(outcome.VAULT_ACCOUNT)}
