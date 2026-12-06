// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compare minimal lab guest bytes with separately pinned native evidence.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use std::{env, fs, path::PathBuf};

type Public = (
    Vec<u8>,
    Vec<u8>,
    u64,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<(Vec<u8>, u64)>,
    (Vec<u8>, Vec<u8>),
);

/// This local byte comparison does not verify an ELF or proof. The profile and
/// observation pins must come from independent sources, not the candidate.
#[test]
#[ignore = "requires independently pinned minimal oracle and guest execution bytes"]
fn minimal_guest_public_matches_independent_oracle() -> Result<()> {
    let fixture = PathBuf::from(env::var("RANVIER_MINIMAL_ORACLE_DIR")?);
    let public = fs::read(env::var("RANVIER_MINIMAL_GUEST_PUBLIC")?)?;
    let observation = fs::read(env::var("RANVIER_MINIMAL_EXPECTED_OBSERVATION")?)?;
    let observation_pin = HashValue::from_hex(&env::var("RANVIER_MINIMAL_OBSERVATION_SHA3")?)?;
    let profile_pin = HashValue::from_hex(&env::var("RANVIER_MINIMAL_PROFILE_SHA3")?)?;
    ensure!(
        HashValue::sha3_256_of(&observation) == observation_pin,
        "observation pin mismatch"
    );
    let output = fs::read(fixture.join("outputs.bcs"))?;
    ensure!(
        HashValue::sha3_256_of(&output)
            == HashValue::from_hex(
                "4c415e42f9f3428500de46954683c6972c236ab6b8e5040d477b2b9940667684"
            )?,
        "native outputs pin mismatch"
    );
    let manifest = fs::read(fixture.join("manifest.json"))?;
    ensure!(
        HashValue::sha3_256_of(&manifest)
            == HashValue::from_hex(
                "3be16f917cdd2a98b11bcb5b4e2bb6787d4380e6872d033ea3b282ef41f51e2b"
            )?,
        "manifest pin mismatch"
    );
    let manifest: serde_json::Value = serde_json::from_slice(&manifest)?;
    let expected_roots = manifest["roots_after"]
        .as_array()
        .context("missing roots")?;
    ensure!(expected_roots.len() == 2, "oracle root count");
    let decoded: Public = bcs::from_bytes(&public)?;
    ensure!(
        bcs::to_bytes(&decoded)? == public,
        "noncanonical public bytes"
    );
    let (domain, root, version, signed, profile, outputs, roots, observed) = decoded;
    ensure!(domain == b"ranvier/lab-minimal-amm/v1", "domain mismatch");
    let expected_root =
        HashValue::from_hex("e02732facb80ae76b71db22689fdb4e35a5633d112e24d4204941ec7f0806c67")?;
    ensure!(
        root.as_slice() == expected_root.as_ref() && version == 9,
        "parent mismatch"
    );
    let expected_signed =
        HashValue::from_hex("9f3def65a481abef4b756da6318809ae45cdd15dd106378a8c8e6b8fd071fc0c")?;
    ensure!(
        signed.as_slice() == expected_signed.as_ref() && profile.as_slice() == profile_pin.as_ref(),
        "signed/profile mismatch"
    );
    ensure!(
        outputs == output && roots.len() == 2,
        "outputs or root count mismatch"
    );
    for (i, ((root, version), expected)) in roots.iter().zip(expected_roots).enumerate() {
        let expected = HashValue::from_hex(expected.as_str().context("invalid oracle root")?)?;
        ensure!(
            root.as_slice() == expected.as_ref() && *version == 10 + u64::try_from(i)?,
            "root/version mismatch at {i}"
        );
    }
    ensure!(
        bcs::to_bytes(&observed)? == observation,
        "independent observation mismatch"
    );
    Ok(())
}
