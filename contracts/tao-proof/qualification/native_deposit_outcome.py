# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline verification of the fixed #205 outcome at block 512.

This verifies historical state only. It does not authorize or send deposits,
check current state, or establish a later predeposit parent.
"""
import argparse
import hashlib
import json
import tempfile
from pathlib import Path

import private_settlement as core

BLOCK = "0x95d0cc66da6e11469ecdf8eb29de39bd980c8dc0cf76585db410570c64c88427"
ROOT = "0x039739bd460e41e3c0a4a871676f5037f2e5ff3543cc15d617eb8a1d95512669"
MANIFEST_SHA256 = "dd03ca4d671eec8088184a5e967b2659b690e32f64df59da9e139ad7a52e5f34"
CAPTURE_SHA256 = "af7e57eb6adbd92ef1f0c23de52330e13eeaa2b0d3f4e331ca69b9085f06170b"
EXPORT_SHA256 = "f6ffb6bbb09c8af80ac2d2ee2339b6645480f6a22f266eee4edfcb099d8b52c5"
ALITH_ACCOUNT = bytes.fromhex("a02a00e549cb104f710d3fe6f2f83e91524d2a40c4ed831658a120883077f9a9")
VAULT_ACCOUNT = bytes.fromhex("435572c73d3fd6646057b592aec04fdb6f426e163679b9e8e2674e429e12ae86")
VAULT = "0x970951a12F975E6762482ACA81E57D5A2A4e73F4"
INBOX = "0x5eBA1C5821de8FC5DB70336b286C226120dFf497"
VERIFIER = "0xc01Ee7f10EA4aF4673cFff62710E1D7792aBa8f3"
CODE_SHA256 = {"verifier_code":"d36fc4d3aa478e61e44de4bb5b951d6b9fa45d04878604140720989002e3a342",
    "vault_code":"ba8f8476324d7583e96d133316e7019d9b48cb67d0fe96f9e5fa88e8894feedd",
    "inbox_code":"f391c9bd6cd3f79dde323949e0873bb87b3fa1d360416ddd181b41a668e9dd8e"}
PROOF_SHA256 = {'alith_account': 'd72d90435c4031a470d7cfd6ceea8485daec9151acb676a4deacb1373b1980e8', 'alith_alias': 'd3662637cdfaee0df136a9a6998519e083eaf2ab7e146b750604ceaebbe7eeb0', 'inbox_code': '807d24b4b6c21aa944a284ae7e05960292add497f96e4aac0c8afc6fd4a756a7', 'inbox_prefix_0': '68a48238781ce846ba8a1a69e0c57a147b377fcd4dff8f65ab5affc77b16022c', 'inbox_prefix_1': '7ab23b07cefbbea4b957370ebfe8ccbf3384f40dc60cc20e8890df8aa00f1cba', 'inbox_prefix_2': '7e9d8a5691ebf88c6bc18ce9eef3a24180c01577559e8ca80787e9664adb68b0', 'inbox_prefix_3': '0365ad00969cb6a4163768cb899eb1f806024423372c435fe581daba4f3254fc', 'inbox_prefix_4': '59dfea3e74e350faa7fa03ff1497f62548831caaac5b4300b3ffd03216d7be72', 'inbox_prefix_5': '4bac3ac88a10d2e46b23e03a46f00acf14892b3389d41bbaced18adaa175fa1d', 'inbox_prefix_6': '6852e8296badbec179c873f2779bb7023f63159aeef9a04e69068cc6d5b1a207', 'inbox_prefix_7': '9a8e36f5d6ec8f58df2689dbee9ff6b82f58d421ff69d7b1e95ed46cb1637961', 'inbox_prefix_8': '03df8f62522549926d063af782cb0559273e156153a5ed017a7a346c6d840616', 'inbox_slot_0': '2c8ba381ca1359d5a366028f8fb61f98a4574fca84eeac0c046b2f776a06e7bb', 'inbox_slot_1': '7694701f10fc218330a388c93394bf8ab9f12ad9fb37bd9519d0f95e8105caa1', 'runtime': '401ccef76649e204db3cba43176b912d9fbfe59f71b825fd3555cbdc6f543d41', 'vault_account': 'a33011c7a52fc3d67c396f8d35ebad1d85cd2fa762c2ae3403a0136afafec581', 'vault_alias': 'ac6c3ab54f626a840307a2855ed80ee8fb4f1bf8d7762f3bf74058ca17856310', 'vault_code': '1b14b92babb5c89e3886180aeae9f8359f78655ea67648e4abedb79be9b470aa', 'vault_slot_0': '3ebebcebf4404ab90eca7f280bc720680e1f245f5ae39c2d9a41382c8dc3fd13', 'vault_slot_1': '3a71fbc4b5a1d4b5e725de92e1f8fe21a30d4040c53ca4fd927ea92fc87d254a', 'vault_slot_10': '13736125f42df693af74da35c31db59d75fec9fb150eaa116aa20ae69aa5908e', 'vault_slot_11': '91cb84740546ee5aa20ee9d174594f741c43d3f97e91e44c858b5540dfe03bbb', 'vault_slot_12': '7a6fed914e806581c94ece562d4c9c7ff420ea398f7812dfc5ac02e7f27fe468', 'vault_slot_13': 'b07d9aa5cafe8e6904e421b819998687e7cc85237cfa617221e2d367a85bf141', 'vault_slot_14': 'e2dce68040661f2e7488ed7a60442859678c6f5d9a79763860cec4961ae69224', 'vault_slot_15': '98c7792dd67bae81645cad35167b6fcc5fcd3a8e1d607a7beeb3dcbfd54eb4fb', 'vault_slot_16': 'a02508056a840e81d4eb27bb7c20c5530d4621f336249a0aed691628c39f5b27', 'vault_slot_17': 'fe754f3778d8a715879175d0f7e83c4558a07c2a9644733a9c93ddbb1c5e7dd7', 'vault_slot_18': 'dde46475a3ed50df12898dff95b5e1b6cfba2a5683ebc45d990f250775585885', 'vault_slot_19': '2b86e676c4302c5f3b178bb10af273bba8f6adec80fecdd7b279193442a5af6a', 'vault_slot_2': '7766de20058dfa67a905e165c99acc937552e732bfde1eb350d160f2ebf2b87a', 'vault_slot_20': 'c0a41f097ba24c62c36f18eccb6b3396c8a26985c1ea893e975946af2190c07e', 'vault_slot_21': '3c2937c83ec50eaaef51f6cb121084c22af897dcc815c07cb7b541d06c3e7083', 'vault_slot_22': 'de5bd905754acc102cb51a6949c5e46ec350900e92e0815008c22941e6d16c40', 'vault_slot_3': '3b0efc40b93347b711ec0b0cbac3b5ca5af3ec5735a09e16ee55eef11bdf14df', 'vault_slot_4': '64680940cfef314b4e93ed80e9c82f5b16085a85f61c621ab137363098b681ef', 'vault_slot_5': 'aac173943e0b95c77b87c89f9a301a4bc5c22e302903392b104645f8b75657be', 'vault_slot_6': 'e5b48c094564691e9a5a4553ab3c52685ed883403e444e94ed93866a515b39e7', 'vault_slot_7': 'e28dd89fc8f9eceb52f4bb793bbe3839df3d2140c730218c2394a20f141e9653', 'vault_slot_8': '4cf9a9e26d071373f0bb7e62ff25cb1ad80a20a2ab9e1bd6a2a8d8b2545fe772', 'vault_slot_9': 'fb99666185b2413803e4d2cf8d6416f71d7e23cd7e52775eb8424da0170f0180', 'verifier_code': '5148c0e928f3b057d272d69d5a50a0e84a668956fe5570af290f4cc58eb8b334'}


def checked_bytes(path, digest):
    data = path.read_bytes()
    core.run.check(hashlib.sha256(data).hexdigest() == digest, f"wrong pinned bytes: {path.name}")
    return data


def verify(chain_dir, capture, manifest, proofs):
    """Verify private snapshots of pinned inputs. No network calls or writes to evidence."""
    dep = json.loads(checked_bytes(manifest, MANIFEST_SHA256))
    core.run.check(dep["vault"] == VAULT and dep["inbox"] == INBOX and dep["verifier"] == VERIFIER
        and core.byte32(dep["vault_native"]) == VAULT_ACCOUNT
        and core.byte32(dep["signer_native"]) == ALITH_ACCOUNT
        and core.legacy_account(VAULT) == VAULT_ACCOUNT
        and core.legacy_account(core.run.ALITH.address) == ALITH_ACCOUNT, "manifest identity mismatch")
    capture_bytes = checked_bytes(capture / "capture.json", CAPTURE_SHA256)
    export_bytes = checked_bytes(capture / "export.bin", EXPORT_SHA256)
    meta = json.loads(capture_bytes)
    core.run.check(meta["finalized_head"] == BLOCK and meta["finalized_number"] == 512
        and meta["genesis"] == core.L1_GENESIS, "capture identity mismatch")
    keys = {"vault_alias":core.alias_key(VAULT), "alith_alias":core.alias_key(core.run.ALITH.address),
        "vault_account":core.system_account_key(VAULT_ACCOUNT),
        "alith_account":core.system_account_key(ALITH_ACCOUNT),
        "verifier_code":core.evm_code_key(VERIFIER), "vault_code":core.evm_code_key(VAULT),
        "inbox_code":core.evm_code_key(INBOX), "runtime":"0x3a636f6465"}
    keys.update({f"vault_slot_{i}":core.evm_storage_key(VAULT,i) for i in range(23)})
    keys.update({f"inbox_slot_{i}":core.evm_storage_key(INBOX,i) for i in range(2)})
    base = int.from_bytes(core.keccak(bytes(32)),"big")
    keys.update({f"inbox_prefix_{i}":core.evm_storage_key(INBOX,(base+i) % 2**256) for i in range(9)})
    core.run.check(keys.keys() == PROOF_SHA256.keys(), "proof inventory mismatch")
    with tempfile.TemporaryDirectory(prefix="ranvier-outcome-512-") as temporary:
        scratch = Path(temporary)
        for name, digest in PROOF_SHA256.items():
            (scratch / (name+".json")).write_bytes(checked_bytes(proofs / (name+".json"), digest))
        ancestor = core.verify_ancestor(chain_dir,capture,BLOCK,VAULT,
            scratch/"vault_alias.json",scratch/"runtime.json",(capture_bytes,export_bytes))
        core.run.check(ancestor["finalized_hash"] == BLOCK
            and ancestor["ancestor"]["block_hash"] == BLOCK
            and ancestor["ancestor"]["block_number"] == 512
            and ancestor["ancestor"]["state_root"] == ROOT, "wrong authenticated outcome root")
        values = {}
        for name,key in keys.items():
            value,digest = core.optional_proved(chain_dir,ROOT,BLOCK,key,scratch/(name+".json"))
            core.run.check(digest == PROOF_SHA256[name], "proof snapshot changed")
            values[name] = value
    absent = ["vault_alias", "alith_alias", "inbox_slot_1"]
    absent += [f"vault_slot_{i}" for i in range(23) if i != 9]
    absent += [f"inbox_prefix_{i}" for i in range(9)]
    core.run.check(all(values[n] is None for n in absent), "nonempty outcome state")
    core.run.check(values["vault_slot_9"] == core.GENESIS
        and values["inbox_slot_0"] == (1).to_bytes(32,"big"), "wrong genesis state")
    expected_accounts = {
        "alith_account":"0200000000000000010000000000000048828da7d10100000000000000000000000000000000000000000000000000000000000000000080",
        "vault_account":"02000000000000000100000001000000f4010000000000000000000000000000000000000000000000000000000000000000000000000080"}
    core.run.check(all(values[n] == bytes.fromhex(expected) for n,expected in expected_accounts.items()),
        "authenticated account mismatch")
    for name,digest in CODE_SHA256.items():
        core.run.check(values[name] is not None and hashlib.sha256(values[name]).hexdigest() == digest,
            f"wrong authenticated {name}")
    core.run.check(hashlib.sha256(values["runtime"]).hexdigest() == core.WASM_SHA256,
        "wrong authenticated runtime")
    core.run.check(core.keccak(core.scale_vec(values["verifier_code"])) == core.VERIFIER_HASH
        and hashlib.sha256(core.scale_vec(values["vault_code"])).hexdigest() == dep["vault_runtime_sha256"]
        and hashlib.sha256(core.scale_vec(values["inbox_code"])).hexdigest() == dep["inbox_runtime_sha256"],
        "authenticated runtime code mismatch")
    return {"scope":"historical #512 state only; not deposit authorization", "block":BLOCK,
        "state_root":ROOT,"proofs_verified":len(values),"manifest_sha256":MANIFEST_SHA256}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("chain_dir","capture","manifest","proofs"):
        parser.add_argument(name,type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.chain_dir,args.capture,args.manifest,args.proofs),indent=2))


if __name__ == "__main__":
    main()
