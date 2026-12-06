# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build private TEST witnesses after offline retrospective verification.

This only reads chain evidence; it signs local Aptos fixture transactions but
never signs or sends an EVM transaction. Outputs are not SP1 proofs, authenticated
publication contexts, accepted heads, or claim evidence.
"""
import argparse
import ctypes
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

import native_deposit_outcome as outcome
import private_settlement as core
import retrospective_deposit_bundle as retrospective

ROOT = Path(__file__).resolve().parents[3]
EXECUTOR = ROOT / "crates/ranvier-aptos-executor"
GENESIS_SHA256 = "6ca090a8e12959d531f23068aac3017b57564d3fcc74be45799d7ee546f4e1b0"
SETUP_SHA256 = "98e30770ca34f7fcd6686125b773b4b27aaec40dbcdfecefba11d3254e76bc4d"
SENDER_SHA256 = "9eea247d3ec8e900d3999f6fc8cfdf69083509620bdcda3b153654b997f072d4"
SPONSOR_SHA256 = "ea268f099b99be829e334e53405408cdf99b9cec609b4284b6496e3f1ffafae9"
ELF_SHA256 = "43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c"
VKEY = "0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17"
PREFIX_1 = "dfdaa2993f069a7a0809f63dafad07fd560d6b92f18f60898570eb916c1940a0"
PREFIX_2 = "c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec"


def pinned(path, digest):
    data = Path(path).read_bytes()
    core.run.check(hashlib.sha256(data).hexdigest() == digest, f"wrong pinned file: {path}")
    return data


def export_verified(verified):
    """Consume only bytes returned from the verifier's immutable input snapshot."""
    journals = [json.loads(bytes.fromhex(verified["journal_bytes_hex"][f"deposit-{i}-tx.json"])) for i in range(2)]
    heights = [int(row["receipt"]["blockNumber"],16) for row in journals]
    core.run.check(heights == [1188,1190], "unexpected qualified deposit heights")
    rows = [(core.OWNER,outcome.ALITH_ACCOUNT,100_000), (core.SPONSOR,outcome.ALITH_ACCOUNT,1_000_000_000)]
    payload,digest,total = core.deposit_input(rows)
    words = core.deposit_words([(r,a,n,h) for (r,a,n),h in zip(rows,heights)])
    core.run.check(words["prefix_1_digest"].hex() == PREFIX_1
        and words["prefix_2_digest"].hex() == PREFIX_2
        and digest.hex() == PREFIX_2 and total == 1_000_100_000
        and words["prefix_1_height"] == core.evm_word(1188)
        and words["prefix_2_height"] == core.evm_word(1190), "wrong deposit fold")
    return payload


def run_example(name, args, target_dir):
    command = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)",
        "/usr/bin/nice", "-n", "10", "cargo", "+1.90.0", "run", "--locked", "--offline", "--example", name, "--"]
    env = dict(os.environ, CARGO_BUILD_JOBS="2", CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(target_dir))
    return subprocess.run(command + [str(x) for x in args], cwd=EXECUTOR, env=env, check=True,
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def check_source(commit):
    """Require a detached, clean checkout of an ancestor of the local tracking ref.

    The caller must separately fetch and verify the remote reference. A local
    tracking reference alone does not prove what is currently published.
    """
    core.run.check(bool(re.fullmatch(r"[0-9a-f]{40}",commit)), "expected full source commit")
    def git(*args):
        return subprocess.run(["git",*args],cwd=ROOT,check=True,text=True,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout.strip()
    core.run.check(git("rev-parse","--abbrev-ref","HEAD") == "HEAD"
        and git("rev-parse","HEAD") == commit, "source checkout not detached at expected commit")
    core.run.check(git("status","--porcelain","--untracked-files=all") == "", "source checkout not clean")
    git("merge-base","--is-ancestor",commit,"refs/remotes/origin/feat/publication-withdrawal-v2")


def build(bundle, chain_dir, genesis, setup, elf, sender, sponsor, expiry, output, source_commit):
    """Authenticate evidence before creating output or starting a builder."""
    core.run.check(type(expiry) is int and int(time.time()) < expiry < 2**64, "expiry must be a future Unix second")
    output = Path(output).resolve()
    core.run.check(not output.is_relative_to(ROOT), "output must be outside source checkout")
    core.run.check(not output.exists(), "output already exists")
    verified = retrospective.verify(Path(bundle),Path(chain_dir))
    payload = export_verified(verified)
    check_source(source_commit)
    genesis_bytes = pinned(genesis,GENESIS_SHA256)
    setup_bytes = pinned(setup,SETUP_SHA256)
    sender_bytes = pinned(sender,SENDER_SHA256)
    sponsor_bytes = pinned(sponsor,SPONSOR_SHA256)
    pinned(elf,ELF_SHA256)
    core.run.check(core.VKEY.hex() == VKEY and core.ELF_SHA256 == ELF_SHA256, "guest pin mismatch")
    destination = output
    with tempfile.TemporaryDirectory(prefix=".ranvier-witness-", dir=destination.parent) as tmp:
        scratch = Path(tmp)
        output = scratch/"output"
        output.mkdir(mode=0o700)
        (output/"issuance-input.bcs").write_bytes(payload)
        for name,data in (("genesis.bcs",genesis_bytes),("setup.bcs",setup_bytes),
                ("sender.key",sender_bytes),("sponsor.key",sponsor_bytes)):
            path = scratch/name
            path.write_bytes(data)
            path.chmod(0o600)
        target = scratch/"cargo-target"
        log_a = run_example("chain184_prepared_issuance_witness",[scratch/"genesis.bcs",
            output/"issuance-input.bcs",output/"issuance-witness.bcs"],target)
        match = re.search(r"final version=(\d+) root=([0-9a-f]{64})",log_a)
        core.run.check(match is not None and int(match.group(1)) == 2, "missing issuance post root")
        log_b = run_example("chain184_prepared_batch_fixture",[scratch/"genesis.bcs",
            output/"issuance-input.bcs",scratch/"setup.bcs",scratch/"sender.key",scratch/"sponsor.key",
            output/"batch",1,-1,1,expiry],target)
        readback = json.loads((output/"batch/readback.json").read_bytes())
        core.run.check(readback["parent_version"] == 2 and readback["parent_root"] == match.group(2)
            and readback["expiry_secs"] == expiry and readback["withdraw"] == 40_000,
            "B parent does not match A")
        (output/"batch-capture").mkdir()
        log_replay = run_example("chain184_prepared_batch_replay",[output/"batch/parent.bcs",
            output/"batch/transactions.bcs",output/"batch/outputs.bcs",output/"batch/poststate.bcs",
            output/"batch-capture/witness.bcs"],target)
        check_source(source_commit)
        report = {"scope":"local witness preparation only; no SP1 proof or publication authority",
            "deposit_heights":[1188,1190], "input_sha256":hashlib.sha256(payload).hexdigest(),
            "prefix_digest":PREFIX_2,"a_post_root":match.group(2),"a_post_version":2,
            "expiry_secs":expiry,"elf_sha256":ELF_SHA256,"vkey":VKEY,"source_commit":source_commit,
            "bundle_input_sha256":verified["input_sha256"], "transaction_hashes":verified["transaction_hashes"]}
        (output/"witness-preparation.json").write_text(json.dumps(report,indent=2)+"\n")
        for path in output.rglob("*"):
            core.run.check(not path.is_symlink(), "unexpected symlink in witness output")
            path.chmod(0o700 if path.is_dir() else 0o600)
        # macOS renamex_np provides atomic publication without replacing an
        # existing destination. The temporary directory is on the same volume.
        libc = ctypes.CDLL(None, use_errno=True)
        rename = libc.renamex_np
        rename.argtypes = [ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint]
        rename.restype = ctypes.c_int
        if rename(os.fsencode(output),os.fsencode(destination),4) != 0:
            error = ctypes.get_errno()
            raise OSError(error,os.strerror(error),str(destination))
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("bundle","chain_dir","genesis","setup","elf","sender","sponsor","output"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--expiry",required=True,type=int,help="absolute Unix seconds, must exceed actual publication timestamp")
    parser.add_argument("--source-commit",required=True,help="full detached pushed source commit; fetch and verify remote separately")
    a=parser.parse_args()
    print(json.dumps(build(a.bundle,a.chain_dir,a.genesis,a.setup,a.elf,a.sender,a.sponsor,a.expiry,a.output,a.source_commit),indent=2))


if __name__ == "__main__":
    main()
