// SPDX-License-Identifier: AGPL-3.0-or-later
//! Native derivation for private TEST-profile chain inputs. No chain or proof authentication.
use anyhow::{bail, ensure, Result};
use ranvier_aptos_executor::wire::chain184_unified::{self, UnifiedContext};
use ranvier_core::sha256::{hex, sha256};
use std::{env, fs, path::Path};

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [mode, witness_path, input_path, context_path, output_dir] = args.as_slice() else {
        bail!("usage: chain184_unified_derive issuance|signed WITNESS INPUT CONTEXT NEW_DIR");
    };
    let witness = fs::read(witness_path)?;
    let input = fs::read(input_path)?;
    let context_bytes = fs::read(context_path)?;
    let context: UnifiedContext = bcs::from_bytes(&context_bytes)?;
    ensure!(
        bcs::to_bytes(&context)? == context_bytes,
        "noncanonical context"
    );
    let (public, leaf) = match mode.to_str() {
        Some("issuance") => {
            ensure!(context.statement.height == 1, "wrong issuance height");
            (
                chain184_unified::execute_issuance(&input, &witness, context)?,
                None,
            )
        }
        Some("signed") => {
            ensure!(context.statement.height == 2, "wrong signed height");
            let r = chain184_unified::execute_signed(&witness, &input, context)?;
            (r.public, r.withdrawal)
        }
        _ => bail!("unsupported mode"),
    };
    ensure!(public.len() == 873, "invalid public length");
    fs::create_dir(output_dir)?;
    let out = Path::new(output_dir);
    fs::write(out.join("public.bin"), &public)?;
    if let Some(leaf) = leaf {
        fs::write(
            out.join("withdrawal.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "instance":format!("0x{}", hex(&leaf.instance)), "epoch":leaf.epoch,
                "height":leaf.height, "index":leaf.index, "intent":format!("0x{}", hex(&leaf.intent)),
                "kind":leaf.kind as u8, "amount":leaf.amount,
                "beneficiary":format!("0x{}", hex(&leaf.beneficiary)), "siblings":[]
            }))?,
        )?;
    }
    println!(
        "public_sha256={} public_bytes={}",
        hex(&sha256(&public)),
        public.len()
    );
    Ok(())
}
