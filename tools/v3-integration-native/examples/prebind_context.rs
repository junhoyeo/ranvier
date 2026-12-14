// SPDX-License-Identifier: AGPL-3.0-or-later
//! Prospective bind-context builder (#329, pre-initialization liveness).
//!
//! Offline. From a public plan it predicts the addresses a deployer EOA would
//! create for the current `AggregateNativeJmtVaultV3` constructor and builds
//! the matching height-1 bind `ContextV3` and `Envelope::Bind`:
//!
//! - vault: CREATE(deployer, vault_nonce)
//! - queue: CREATE(vault, 1), the `ForcedQueueV3` made first, in
//!   `AggregateAdmissionV3`'s constructor
//! - inbox: CREATE(vault, 2), the `NativePublicationInboxV3` made second, in
//!   `AggregateNativeAtomicVaultV3`'s constructor body (base constructors run first)
//!
//! Contract nonces start at 1 (EIP-161). Every address is an ASSUMPTION about a
//! future deployment, not an authenticated deployed address. A predicted nonce
//! says nothing about deposits, recovery, finality or admission, and nothing
//! here deploys, signs, proves or contacts a node.
//!
//! The execution root and version come from the trusted profile, never from the
//! plan. `chain_id` is the host (L1) chain id, not the Move chain id.
//!
//! Usage: prebind_context PROFILE_BCS PUBLIC_PLAN_JSON NEW_DIR
use anyhow::{bail, ensure, Context, Result};
use ranvier_aptos_executor::{
    proving_work_spec::Calibrated,
    wire::{
        v3_forced,
        v3_general::{Boundary, ContextV3, Envelope, TrustedProfile},
    },
};
use ranvier_core::{
    keccak256::keccak256,
    sha256::{hex, hex_decode},
};
use serde::Deserialize;
use std::{fs, io::Write, path::Path};

const PROFILE_SHA3: &[u8; 32] =
    include_bytes!("../../../proofs/general-move-v3/profile/profile-sha3.bin");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    chain_id: u64,
    deployer: String,
    vault_nonce: u64,
    aggregate_vkey: String,
    anchor_block: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct Predicted {
    vault: [u8; 20],
    queue: [u8; 20],
    inbox: [u8; 20],
    instance: [u8; 32],
    checkpoint0: [u8; 32],
}

fn fixed<const N: usize>(value: &str, what: &str) -> Result<[u8; N]> {
    let body = value
        .strip_prefix("0x")
        .with_context(|| format!("{what} needs a 0x prefix"))?;
    ensure!(body.len() == 2 * N, "{what} must be {N} bytes");
    hex_decode(body)
        .map_err(|e| anyhow::anyhow!("{what}: {e}"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{what} length"))
}

fn word(value: u64) -> [u8; 32] {
    let mut out = [0; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

/// Address of the contract created by `sender` at account nonce `nonce`:
/// `keccak256(rlp([sender, nonce]))[12..]`. The list is always short (at most
/// 30 payload bytes), so one length byte covers it.
fn create_address(sender: [u8; 20], nonce: u64) -> [u8; 20] {
    let mut payload = Vec::with_capacity(30);
    payload.push(0x80 + 20);
    payload.extend_from_slice(&sender);
    match nonce {
        0 => payload.push(0x80),
        1..=0x7f => payload.push(nonce as u8),
        _ => {
            let bytes = nonce.to_be_bytes();
            let digits = &bytes[bytes.iter().take_while(|b| **b == 0).count()..];
            payload.push(0x80 + digits.len() as u8);
            payload.extend_from_slice(digits);
        }
    }
    let mut rlp = vec![0xc0 + payload.len() as u8];
    rlp.extend_from_slice(&payload);
    keccak256(&rlp)[12..].try_into().unwrap()
}

/// `keccak256(abi.encode(keccak256("ranvier/v3-instance/v1"), block.chainid,
/// address(vault), aggregateVkey, genesisRoot))`, as in `AggregateAdmissionV3`.
fn instance(chain: [u8; 32], vault: [u8; 20], vkey: [u8; 32], genesis_root: [u8; 32]) -> [u8; 32] {
    let mut abi = Vec::with_capacity(160);
    abi.extend_from_slice(&keccak256(b"ranvier/v3-instance/v1"));
    abi.extend_from_slice(&chain);
    abi.extend_from_slice(&[0; 12]);
    abi.extend_from_slice(&vault);
    abi.extend_from_slice(&vkey);
    abi.extend_from_slice(&genesis_root);
    keccak256(&abi)
}

fn predict(
    chain: [u8; 32],
    deployer: [u8; 20],
    vault_nonce: u64,
    vkey: [u8; 32],
    genesis_root: [u8; 32],
) -> Predicted {
    let vault = create_address(deployer, vault_nonce);
    let queue = create_address(vault, 1);
    Predicted {
        vault,
        queue,
        inbox: create_address(vault, 2),
        instance: instance(chain, vault, vkey, genesis_root),
        checkpoint0: v3_forced::initial_checkpoint(chain, queue),
    }
}

fn build(profile: &TrustedProfile, plan: &Plan) -> Result<(ContextV3, Predicted)> {
    ensure!(plan.chain_id != 0, "chain_id must be nonzero");
    ensure!(
        plan.vault_nonce < u64::MAX,
        "vault_nonce must be below 2^64-1 (EIP-2681)"
    );
    let deployer = fixed::<20>(&plan.deployer, "deployer")?;
    let vkey = fixed::<32>(&plan.aggregate_vkey, "aggregate_vkey")?;
    ensure!(vkey != [0; 32], "aggregate_vkey must be nonzero");
    let spec = &profile.data().spec;
    let (Calibrated::Value(root), Calibrated::Value(version)) =
        (&spec.genesis_state_root, &spec.genesis_version)
    else {
        bail!("profile genesis is uncalibrated");
    };
    let chain = word(plan.chain_id);
    let predicted = predict(chain, deployer, plan.vault_nonce, vkey, *root);
    let context = ContextV3 {
        chain_id: chain,
        vault: predicted.vault,
        queue: predicted.queue,
        instance: predicted.instance,
        predecessor: [0; 32],
        height: 1,
        epoch: 0,
        anchor_block: word(plan.anchor_block),
        forced_from: [0; 32],
        forced_start_accumulator: predicted.checkpoint0,
        pre_root: *root,
        pre_version: *version,
        old_boundary: Boundary::default(),
    };
    Ok((context, predicted))
}

/// Typed serialization of the two artifacts: the context as JSON and the
/// bind envelope as canonical BCS.
fn artifacts(context: &ContextV3) -> Result<(Vec<u8>, Vec<u8>)> {
    let envelope = Envelope::Bind {
        instance: context.instance,
    };
    Ok((
        serde_json::to_vec_pretty(context)?,
        bcs::to_bytes(&envelope)?,
    ))
}

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(name))
        .with_context(|| format!("create {name}"))?;
    file.write_all(bytes)?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3,
        "usage: prebind_context PROFILE_BCS PUBLIC_PLAN_JSON NEW_DIR"
    );
    let profile = TrustedProfile::from_bytes_owned(&fs::read(&args[0])?, PROFILE_SHA3)?;
    let plan: Plan = serde_json::from_slice(&fs::read(&args[1])?).context("plan JSON")?;
    let out = Path::new(&args[2]);
    ensure!(!out.exists(), "output directory already exists");
    let (context, predicted) = build(&profile, &plan)?;
    let (context_json, envelope_bcs) = artifacts(&context)?;
    fs::create_dir(out)?;
    write_new(out, "context.json", &context_json)?;
    write_new(out, "envelope.bcs", &envelope_bcs)?;
    let h = |b: &[u8]| format!("0x{}", hex(b));
    println!(
        "{}",
        serde_json::json!({
            "status": "PROSPECTIVE_ASSUMPTION_NOT_AUTHENTICATED",
            "note": "Addresses assume this deployer sends the vault deployment at vault_nonce with the current constructor order. They are not deployed addresses and imply no deposit, recovery, finality or admission guarantee.",
            "vault": h(&predicted.vault),
            "queue": h(&predicted.queue),
            "inbox": h(&predicted.inbox),
            "instance": h(&predicted.instance),
            "checkpoint0": h(&predicted.checkpoint0),
            "genesis_root": h(&context.pre_root),
            "genesis_version": context.pre_version,
            "envelope_bcs_sha3_256": hex(aptos_crypto::HashValue::sha3_256_of(&envelope_bcs).as_ref()),
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &[u8] = include_bytes!("../../../proofs/general-move-v3/profile/profile.bcs");
    const GENESIS_ROOT: &str = "cbc24b9062540a17021e7d186acdf86ef3197b8669f950b57294f9022eb474e9";
    // Vectors below were computed with Foundry `cast compute-address`,
    // `cast abi-encode` and `cast keccak`, an implementation independent of this one.
    const DEPLOYER: &str = "0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0";

    fn addr(s: &str) -> [u8; 20] {
        fixed(s, "address").unwrap()
    }

    #[test]
    fn create_address_matches_independent_vectors_at_rlp_length_boundaries() {
        for (nonce, expected) in [
            (0, "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d"),
            (1, "0x343c43a37d37dff08ae8c4a11544c718abb4fcf8"),
            (2, "0xf778b86fa74e846c4f0a1fbd1335fe81c00a0c91"),
            (127, "0x06d9a77f5e4b311bae8d559db9cdb4df94104aa0"),
            (128, "0x08e190dcb7b73f5fcdabb43e102215c83659a76d"),
            (255, "0x3ef7c1a519e4b4431e317d7839340e3139b03c65"),
            (256, "0x3837c1ae70354f670550c746580199ac6a73cb0a"),
            (65535, "0x65260eecff4edebabe134f76f1f39a91defde56c"),
            (65536, "0xf666a819b370d38f44f2573464da3fba8479b917"),
            (16777215, "0x0bdba1d0a9e4d61885e0688be1daed6ad1fceb0c"),
            (16777216, "0x2f7e0b32826965de88a6febf0f35f55fdc22b262"),
            (4294967295, "0x4c9958390a81acc68a5f19aa8e6188bebbbeefd7"),
            (4294967296, "0xf4bf328880432064068338f915c49f817dc4ce18"),
            (
                72057594037927936,
                "0xc581fcf5bf78cca5e1ec09f3720829b28f4ebdd8",
            ),
            (
                18446744073709551614,
                "0x9ab3917bcc9efbcf7de35bced143ed95c3b3cbf5",
            ),
        ] {
            assert_eq!(
                create_address(addr(DEPLOYER), nonce),
                addr(expected),
                "nonce {nonce}"
            );
        }
    }

    #[test]
    fn derived_children_instance_and_checkpoint_match_independent_vectors() {
        let chain = word(31337);
        let vault = addr("0x343c43a37d37dff08ae8c4a11544c718abb4fcf8");
        let p = predict(chain, addr(DEPLOYER), 1, [0xab; 32], [0xcd; 32]);
        assert_eq!(p.vault, vault);
        assert_eq!(p.queue, addr("0x6394c4f7ad88116e1a73b9a8a0e5ced3bce87458"));
        assert_eq!(p.inbox, addr("0xdcc9c4300946da1e50c62926aaa12fa5bc053d50"));
        assert_eq!(
            hex(&p.instance),
            "4ae6b0eca7ef04bfc0adb2c3fdbcfffc67a7ad8493f2c115895b52494e93294d"
        );
        assert_eq!(
            hex(&p.checkpoint0),
            "e64110c673d5a6b1e0060428a57ee778a0106df16760e0251a650b1561c81a49"
        );
        assert_eq!(
            hex(&v3_forced::initial_checkpoint(
                word(1),
                addr("0x0000000000000000000000000000000000000001")
            )),
            "88ebd06d1006ff87ee7cd790a26bd279b4931aed078420e687366ebf98fff3cc"
        );
    }

    fn plan(json: &str) -> Result<Plan> {
        Ok(serde_json::from_str(json)?)
    }

    fn good_plan() -> String {
        format!(
            r#"{{"chain_id":31337,"deployer":"{DEPLOYER}","vault_nonce":1,"aggregate_vkey":"0x{}","anchor_block":7}}"#,
            "ab".repeat(32)
        )
    }

    fn profile() -> TrustedProfile {
        TrustedProfile::from_bytes_owned(PROFILE, PROFILE_SHA3).unwrap()
    }

    #[test]
    fn builds_the_empty_height_one_bind_context_from_the_trusted_profile() {
        let (context, predicted) = build(&profile(), &plan(&good_plan()).unwrap()).unwrap();
        assert_eq!(hex(&context.pre_root), GENESIS_ROOT);
        assert_eq!(context.pre_version, 0);
        assert_eq!(context.anchor_block, word(7));
        let (json, envelope) = artifacts(&context).unwrap();
        assert!(!json.is_empty());
        let Envelope::Bind { instance } = bcs::from_bytes(&envelope).unwrap() else {
            panic!("not a bind");
        };
        assert_eq!(instance, predicted.instance);
    }

    #[test]
    fn rejects_incorrect_plans() {
        let ok = good_plan();
        for bad in [
            ok.replace("31337", "0"),
            ok.replace(DEPLOYER, &DEPLOYER[..40]),
            ok.replace("0x6ac7", "6ac7"),
            ok.replace(&"ab".repeat(32), &"00".repeat(32)),
            ok.replace("\"vault_nonce\":1", "\"vault_nonce\":18446744073709551615"),
        ] {
            let p = plan(&bad).unwrap();
            assert!(build(&profile(), &p).is_err(), "{bad}");
        }
        assert!(plan(&ok.replace("}", ",\"root\":\"0x00\"}")).is_err());
        assert!(plan(&ok.replace("\"anchor_block\":7", "\"anchor_block\":-1")).is_err());
        assert!(plan(&ok.replace(",\"anchor_block\":7", "")).is_err());
    }

    #[test]
    fn fixed_width_hex_rejects_malformed_input_without_panicking() {
        for bad in [
            "",
            "0x",
            "0x1",
            "0xzz",
            "0x\u{e9}\u{e9}",
            "0X00",
            "0xéééééééééééééééééééé",
            "00",
            "0x0000000000000000000000000000000000000000000000000000000000000000ff",
            "0x\u{1f600}\u{1f600}\u{1f600}\u{1f600}\u{1f600}",
        ] {
            assert!(fixed::<20>(bad, "x").is_err(), "{bad:?}");
            assert!(fixed::<32>(bad, "x").is_err(), "{bad:?}");
        }
        assert!(fixed::<1>("0xAb", "x").is_ok());
    }

    #[test]
    fn rejects_a_profile_that_does_not_match_the_committed_pin() {
        assert!(TrustedProfile::from_bytes_owned(PROFILE, &[0; 32]).is_err());
        let mut changed = PROFILE.to_vec();
        *changed.last_mut().unwrap() ^= 1;
        assert!(TrustedProfile::from_bytes_owned(&changed, PROFILE_SHA3).is_err());
    }
}
