#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Materialize the separate, unqualified chain-184 exit-recipient candidate."""
import argparse
from pathlib import Path
import shutil
import subprocess
import materialize_taocoin_framework as baseline

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--upstream", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
args = parser.parse_args()
out = args.out.resolve()
baseline.materialize(args.upstream.resolve(), out)
baseline.verify(out, "source-sha3.json")
framework = out / baseline.FRAMEWORK
for patch in ("move-profiles/taocoin-combined-experiment/combined.patch",
              "move-profiles/taocoin-chain184-v3/publisher.patch"):
    subprocess.run(["git", "apply", "--no-index", str(baseline.ROOT / patch)],
                   cwd=framework, check=True)
# The combined historical profile uses v1; v3 requires the pre-burn v2 guard.
shutil.copyfile(baseline.ROOT / "move-profiles/tao-withdraw-prototype-v2/sources/tao_withdraw.move",
                framework / "aptos-framework/sources/tao_withdraw.move")
# The v3 host does not register this upstream test authenticator. Do not publish it.
(framework / "aptos-experimental/sources/test_derivable_account_abstraction_ed25519_hex.move").unlink()
package = out / "exit-recipient"
(package / "sources").mkdir(parents=True)
shutil.copy2(baseline.ROOT / "move/sources/exit_recipient.move", package / "sources")
(package / "Move.toml").write_text('''[package]
name = "RanvierExitRecipient"
version = "0.1.0"

[addresses]
ranvier = "0xa11ce"

[dependencies]
MoveStdlib = { local = "../aptos-move/framework/move-stdlib" }
RanvierFramework = { local = "../aptos-move/framework/aptos-framework" }
''')
print("UNQUALIFIED V3 CANDIDATE: no proof, finality or funded activation")
