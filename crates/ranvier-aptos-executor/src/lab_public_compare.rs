// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compare lab guest bytes to separately pinned full-state artifacts.
use crate::lab_amm_observation::Snapshot;
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use std::{env, fs, path::PathBuf};

type LabPublic = (
    Vec<u8>,
    Vec<u8>,
    u64,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<(Vec<u8>, u64)>,
    Vec<(Snapshot, Snapshot)>,
    Vec<Vec<u8>>,
    Vec<u8>,
);

/// Local artifact comparison only. This does not verify a proof or ELF identity.
/// The observation SHA3 must be supplied from an independently reconstructed
/// oracle, never from the capture candidate under comparison.
#[test]
#[ignore = "requires independently pinned native oracle, observations and guest public bytes"]
fn guest_public_matches_independent_amm_oracle() -> Result<()> {
    let fixture = PathBuf::from(env::var("RANVIER_LAB_ORACLE_DIR")?);
    let public = fs::read(env::var("RANVIER_LAB_GUEST_PUBLIC")?)?;
    let observation_bytes = fs::read(env::var("RANVIER_LAB_EXPECTED_OBSERVATIONS")?)?;
    let observation_pin =
        HashValue::from_hex(&env::var("RANVIER_LAB_EXPECTED_OBSERVATIONS_SHA3")?)?;
    let profile_pin = HashValue::from_hex(&env::var("RANVIER_LAB_EXPECTED_PROFILE_SHA3")?)?;
    ensure!(
        HashValue::sha3_256_of(&observation_bytes) == observation_pin,
        "observation pin mismatch"
    );
    let output = fs::read(fixture.join("outputs.bcs"))?;
    ensure!(
        HashValue::sha3_256_of(&output)
            == HashValue::from_hex(
                "ec0a67f06e3213ee03a229bed57a6582dfd58ebeae63a95c87693c98f07e8316"
            )?,
        "output oracle pin mismatch"
    );
    let manifest = fs::read(fixture.join("manifest.json"))?;
    ensure!(
        HashValue::sha3_256_of(&manifest)
            == HashValue::from_hex(
                "99e9a9a562b836d1c25f7d92ecd3180a3240cffa846cd6204f3b590117712b39"
            )?,
        "manifest pin mismatch"
    );
    let manifest: serde_json::Value = serde_json::from_slice(&manifest)?;
    let expected_roots = manifest["roots_after"]
        .as_array()
        .context("missing oracle roots")?;
    ensure!(expected_roots.len() == 24, "oracle root count");
    let decoded: LabPublic = bcs::from_bytes(&public).context("invalid guest public BCS")?;
    ensure!(
        bcs::to_bytes(&decoded)? == public,
        "noncanonical guest public BCS"
    );
    let (domain, root, version, signed, profile, actual_output, roots, observations, pools, probe) =
        decoded;
    ensure!(
        domain == b"ranvier/lab-open-user-publish/v1",
        "wrong domain"
    );
    let parent =
        HashValue::from_hex("19fe833bf3a51d590fc1b599a280fcc366560743f442ff1e20d25a25a5f817e9")?;
    ensure!(
        root.as_slice() == parent.as_ref() && version == 2,
        "wrong parent"
    );
    let expected_signed =
        HashValue::from_hex("e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997")?;
    ensure!(
        signed.as_slice() == expected_signed.as_ref(),
        "wrong signed digest"
    );
    ensure!(
        profile.as_slice() == profile_pin.as_ref(),
        "wrong lab profile"
    );
    ensure!(actual_output == output, "complete output mismatch");
    ensure!(roots.len() == expected_roots.len(), "root count mismatch");
    for (i, ((root, version), expected)) in roots.iter().zip(expected_roots).enumerate() {
        let expected = HashValue::from_hex(expected.as_str().context("invalid oracle root")?)?;
        ensure!(
            root.as_slice() == expected.as_ref() && *version == 3 + u64::try_from(i)?,
            "root or version mismatch at {i}"
        );
    }
    ensure!(
        bcs::to_bytes(&(observations, pools, probe))? == observation_bytes,
        "observations differ from independently pinned oracle"
    );
    Ok(())
}
