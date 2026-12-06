// SPDX-License-Identifier: AGPL-3.0-or-later
//! Reconstruct the local #252 CLMM artifact inventory without a witness or manifest.
//! Fixed hashes are lab integrity locks, not an independently accepted chain anchor.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use move_binary_format::CompiledModule;
use move_core_types::{account_address::AccountAddress, language_storage::ModuleId};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

const MODULE_SHA256: [&str; 20] = [
    "0a644ce5ea1a8160fee648ad90632513c3f5a60f8ab00e5cb7874f37a3b1643c",
    "11824483c8fec8471a0a77cc4e7f50e52389404dab1ccaa7e130a09faa366bd8",
    "1ab333bb0afd8a63ef1f566f777760ef50f82cd3d7c8ba3909ad8a4b0a8fff9c",
    "231b33182d82098bff57554cc06cd952eecb65da39f60adaf24a6d0cbe2338fb",
    "390348b190fe614d4549b406a82b88fcfd3b69490bca95320fb4cf19f3cb6a80",
    "3dd5b126645abe3946bb6ab5dcf300f58e630ca160ab7f9c980a30d77045a2ad",
    "4de15defaac909fe667e596f4ba6da1bc84c2510adf3034a2e1f9abe8a26a591",
    "4fd34a3148555e3bab79c5a2563b189e5d2eab981892213093b37830388f8e81",
    "668a12a9247c437a4b2333a2fdc37724c8a8253c0d3d93fb44190c38c7a0ea37",
    "6ca1d697df92c6d4fbff88179fa4034ca79de359012fceb82780e74d10b37360",
    "7b391f561c02174221bf950ded44ec94e270005b68f7ff41a9c358c9e4805cd6",
    "7f085c3e22c18de75c66ba90d05cad7f852d5d06bd835489b2cb5b81dadcb928",
    "897c3ecb084dbbde6b724091e230710dcae52956be43fc00b2663dbdb85a42a5",
    "98f41dcf013d94351981f8ee48f53f3b9db560fcd25ee33eb7663337cc591b0c",
    "bb8d77be4178ab274cafad5d34a3ba0640cac8f733a6e890927057baed0c17c9",
    "e5427dd6babc457a158323812a52c297721556ce4a7d8fe1e0ccf8dc515282b4",
    "e7b98a71efe386127c3bec21d9e9f4d0d691aeb01db72c3ec6f017a6046bb3d6",
    "eb0108968a0f926ecb4b925708328678a9e55e539d7c2f2de70e94a7dc31a6cd",
    "f1edd7a2bea04ec352741fe251f2729a81bdacbb419a38d4c6150343ac56835a",
    "fbeda6e2a825e7e1ed30e978b73450a3af0f46f1477bc34e9a4a93d5f8ca610c",
];
fn metadata(root: &Path, path: &str, expected: &str) -> Result<HashValue> {
    let bytes = fs::read(root.join(path))?;
    ensure!(
        ranvier_core::sha256::sha256_hex(&bytes) == expected,
        "metadata input hash mismatch: {path}"
    );
    Ok(HashValue::sha3_256_of(&bytes))
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2,
        "usage: minimal_amm_inventory <frozen-sources-root> <new-inventory-file>"
    );
    let root = Path::new(&args[0]);
    let publisher: AccountAddress =
        "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042".parse()?;
    let assets = metadata(
        root,
        "assets/build/RanvierDefiLocal/package-metadata.bcs",
        "c001df2e51e8965505c31b13c2225ef0098ca2481c5010e93419c92a9339c864",
    )?;
    let staging = metadata(
        root,
        "staging/build/Staging/package-metadata.bcs",
        "0d10d8ee4710c187eac5f428aeb03b0a339ed7b9f215ce768958edfc35481d32",
    )?;
    let clmm = metadata(
        root,
        "clmm/build/RanvierCLMM/package-metadata.bcs",
        "2cbc95929383eb3fb93e0b845d218d9f041bce62c9d0d8c75c75d98ef3603a4d",
    )?;
    let paths = fs::read_dir(root.join("clmm/build/RanvierCLMM/bytecode_modules"))?;
    let mut inventory: Vec<(ModuleId, [u8; 32])> = Vec::new();
    let mut input_hashes = BTreeSet::new();
    for entry in paths {
        let path = entry?.path();
        if path.extension().is_none_or(|ext| ext != "mv") {
            continue;
        }
        let bytes = fs::read(&path)?;
        ensure!(
            input_hashes.insert(ranvier_core::sha256::sha256_hex(&bytes)),
            "duplicate module artifact"
        );
        let module = CompiledModule::deserialize(&bytes).context("invalid compiled module")?;
        let id = module.self_id();
        ensure!(
            *id.address() == publisher,
            "unexpected module publisher: {id}"
        );
        let hash: [u8; 32] = HashValue::sha3_256_of(&bytes).as_ref().try_into()?;
        inventory.push((id, hash));
    }
    ensure!(
        input_hashes == MODULE_SHA256.iter().map(|s| s.to_string()).collect(),
        "module input set differs from frozen artifacts"
    );
    inventory.sort_by(|a, b| a.0.cmp(&b.0));
    ensure!(
        inventory.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "duplicate module IDs"
    );
    let bytes = bcs::to_bytes(&inventory)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(Path::new(&args[1]))?
        .write_all(&bytes)?;
    for (id, hash) in &inventory {
        println!("module={id} sha3={}", ranvier_core::sha256::hex(hash));
    }
    println!(
        "inventory_count={} bytes={} sha3={:x}",
        inventory.len(),
        bytes.len(),
        HashValue::sha3_256_of(&bytes)
    );
    println!("assets_metadata_sha3={assets:x}");
    println!("staging_metadata_sha3={staging:x}");
    println!("clmm_metadata_sha3={clmm:x}");
    Ok(())
}
