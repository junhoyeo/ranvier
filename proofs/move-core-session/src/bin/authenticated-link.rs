//! Authenticate the script's direct code dependencies, then call the core script loader.
#![cfg_attr(target_os = "zkvm", no_main)]
use move_binary_format::{access::ScriptAccess, file_format::CompiledScript};
use ranvier_authenticated_module_read::verify_module_read;
use ranvier_sp1_move_core_session::module_link::{link, LoadReport};
use std::collections::BTreeMap;

type Witness<'a> = (&'a [u8], Vec<[u8; 32]>);

fn verify(root: [u8; 32], script: &[u8], witness_bcs: &[u8]) -> LoadReport {
    let ids = CompiledScript::deserialize(script)
        .expect("invalid script")
        .immediate_dependencies();
    let witnesses: Vec<Witness> = bcs::from_bytes(witness_bcs).expect("invalid witness bundle");
    assert_eq!(ids.len(), witnesses.len(), "one inclusion per dependency");
    let mut catalog = BTreeMap::new();
    for (id, (value, siblings)) in ids.into_iter().zip(witnesses) {
        let module =
            verify_module_read(&root, &id, value, &siblings).expect("invalid module inclusion");
        assert!(catalog.insert(id, module).is_none(), "duplicate dependency");
    }
    link(&bcs::to_bytes(&catalog).unwrap(), script)
}

fn report(root: &[u8], script: &[u8], witness_bcs: &[u8]) -> Vec<u8> {
    let root: [u8; 32] = root.try_into().expect("expected 32-byte root");
    let result = verify(root, script, witness_bcs);
    bcs::to_bytes(&(b"RVMAUT01", root, result)).unwrap()
}

#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    let root = sp1_zkvm::io::read_vec();
    let script = sp1_zkvm::io::read_vec();
    let witnesses = sp1_zkvm::io::read_vec();
    sp1_zkvm::io::commit_slice(&report(&root, &script, &witnesses));
}

#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 4 {
        return Err(
            "usage: authenticated-link ROOT.bin SCRIPT.mv WITNESSES.bcs NEW_REPORT.bcs".into(),
        );
    }
    let bytes = report(
        &fs::read(&args[0])?,
        &fs::read(&args[1])?,
        &fs::read(&args[2])?,
    );
    fs::File::create_new(&args[3])?.write_all(&bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ranvier_sp1_move_core_session::module_link::LoadStatus;
    const ROOT: [u8; 32] = *include_bytes!("../../fixture/payment-loader/parent-root.bin");
    const SCRIPT: &[u8] = include_bytes!("../../fixture/payment-loader/agent_pay.mv");
    const COIN: &[u8] = include_bytes!("../../fixture/payment-loader/aptos-coin-read.bcs");
    const VAULT: &[u8] =
        include_bytes!("../../../authenticated-module-read/fixture/payment-vault-read.bcs");

    fn bundle() -> Vec<u8> {
        let witnesses: Vec<Witness> = [COIN, VAULT]
            .into_iter()
            .map(|w| bcs::from_bytes(w).unwrap())
            .collect();
        bcs::to_bytes(&witnesses).unwrap()
    }

    #[test]
    fn links_payment_from_two_proven_module_values() {
        let LoadStatus::Linked {
            immediate_dependencies,
            parameters,
        } = verify(ROOT, SCRIPT, &bundle()).status
        else {
            panic!("payment script must link")
        };
        assert_eq!(parameters, 7);
        assert_eq!(
            immediate_dependencies,
            [
                "0x1::aptos_coin".parse().unwrap(),
                "0xa11ce::payment_vault".parse().unwrap()
            ]
        );
    }

    #[test]
    #[should_panic(expected = "invalid module inclusion")]
    fn refuses_different_parent() {
        verify([0; 32], SCRIPT, &bundle());
    }
}
