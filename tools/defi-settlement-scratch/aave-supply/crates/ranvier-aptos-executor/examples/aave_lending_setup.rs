// SOURCE ONLY: unbuilt, untested local setup transaction generator.
// Genesis balances and package-owner accounts are simulated, not a public chain.
use anyhow::{ensure, Context, Result};
use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{account_address::create_object_address, transaction::{EntryFunction, SignedTransaction}};
use move_core_types::{account_address::AccountAddress, identifier::Identifier};
use ranvier_aptos_executor::{state_commitment, wire::encode_parent};
use std::{env, fs, path::Path};

fn u256(v: u64) -> [u8; 32] { let mut b = [0; 32]; b[..8].copy_from_slice(&v.to_le_bytes()); b }
fn entry(module: &str, function: &str, args: Vec<Vec<u8>>) -> Result<EntryFunction> {
    Ok(EntryFunction::new(module.parse()?, Identifier::new(function)?, vec![], args))
}
fn sign(owner: &Account, seq: u64, chain: aptos_types::chain_id::ChainId, call: EntryFunction) -> SignedTransaction {
    owner.transaction().sequence_number(seq).chain_id(chain).gas_unit_price(100)
        .max_gas_amount(2_000_000).entry_function(call).sign()
}
fn addr(s: &str) -> Result<AccountAddress> { Ok(AccountAddress::from_hex_literal(s)?) }
// Simulated genesis installs this explicit fixture key as each publisher's auth key.
fn publisher(address: &str, key_path: &str) -> Result<Account> {
    let key = Ed25519PrivateKey::try_from(fs::read(key_path)?.as_slice()).map_err(|_| anyhow::anyhow!("invalid fixture key"))?;
    let public = Ed25519PublicKey::from(&key);
    Ok(Account::new_validator(addr(address)?, key, public))
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [source, staging, supplier_key, liquidator_key, out] = args.as_slice() else {
        anyhow::bail!("usage: aave_setup_fixture COMPILED_AAVE_DIR COMPILED_STAGING_BUILD SUPPLIER_PRIVATE_KEY LIQUIDATOR_PRIVATE_KEY NEW_DIR")
    };
    let key = Ed25519PrivateKey::try_from(fs::read(supplier_key)?.as_slice()).map_err(|_| anyhow::anyhow!("invalid supplier key"))?;
    let public = Ed25519PublicKey::from(&key);
    let supplier = Account::with_keypair(key, public);
    let key = Ed25519PrivateKey::try_from(fs::read(liquidator_key)?.as_slice()).map_err(|_| anyhow::anyhow!("invalid liquidator key"))?;
    let public = Ed25519PublicKey::from(&key);
    let liquidator = Account::with_keypair(key, public);
    let state = InMemoryStateStore::from_head_genesis();
    // The guest block executor cannot materialize delayed fields. This is a
    // local genesis profile choice, not a runtime product feature switch.
    let mut features = state.get_features()?;
    features.disable(aptos_types::on_chain_config::FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    state.set_features(features)?;
    // Local genesis timestamp is one second so Aave's strict grace-period
    // check can execute. This is not an external chain clock or a signer.
    state.set_on_chain_config(&aptos_types::on_chain_config::CurrentTimeMicroseconds { microseconds: 1_000_000 })?;
    let deployer = publisher("0xcafe", supplier_key)?;
    let acl = publisher("0x44", supplier_key)?;
    let pool = publisher("0x48", supplier_key)?;
    let mock = publisher("0x49", supplier_key)?;
    let packages = [
        ("aave-config/build/AaveConfig", "0x42"),
        ("aave-math/build/AaveMath", "0x43"),
        ("aave-acl/build/AaveAcl", "0x44"),
        ("local-feeds/build/LocalFeeds", "0x46"),
        ("aave-oracle/build/AaveOracle", "0x45"),
        ("aave-pool/build/AavePool", "0x48"),
        ("aave-mock-underlyings/build/AaveMockUnderlyings", "0x49"),
    ];
    // In-memory genesis fixture only. All subsequent operations are signed user transactions.
    state.store_and_fund_account(deployer.clone(), 1_000_000_000, 0)?;
    state.store_and_fund_account(supplier.clone(), 1_000_000_000, 0)?;
    state.store_and_fund_account(liquidator.clone(), 1_000_000_000, 0)?;
    for (_, a) in packages { state.store_and_fund_account(publisher(a, supplier_key)?, 1_000_000_000, 0)?; }
    let chain = state.get_chain_id()?;
    let parent = state.to_btree_map();
    let root = state_commitment(&parent)?;
    let mut txs = Vec::new();
    let staging = Path::new(staging);
    let metadata = fs::read(staging.join("package-metadata.bcs"))?;
    let module = fs::read(staging.join("bytecode_modules/large_packages.mv"))?;
    txs.push(sign(&deployer, 0, chain, entry("0x1::code", "publish_package_txn", vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&vec![module])?])?));
    let mut pool_seq = 0u64;
    let mut mock_seq = 0u64;
    let mut acl_seq = 0u64;
    for (path, address) in packages {
        let owner = publisher(address, supplier_key)?;
        let path = Path::new(source).join(path);
        let metadata = fs::read(path.join("package-metadata.bcs")).with_context(|| format!("metadata {}", path.display()))?;
        let mut files = fs::read_dir(path.join("bytecode_modules"))?.map(|x| x.map(|v| v.path())).collect::<std::io::Result<Vec<_>>>()?;
        files.retain(|p| p.extension().is_some_and(|x| x == "mv")); files.sort();
        let modules = files.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>()?;
        ensure!(!modules.is_empty(), "empty package {}", path.display());
        let mut chunks: Vec<(Vec<u8>, Vec<u16>, Vec<Vec<u8>>)> = metadata.chunks(30_000).map(|x| (x.to_vec(), vec![], vec![])).collect();
        let (mut indices, mut group, mut size) = (Vec::new(), Vec::new(), 0usize);
        for (i, module) in modules.iter().enumerate() {
            ensure!(module.len() <= 30_000, "module too large");
            if size + module.len() > 30_000 && !group.is_empty() {
                chunks.push((vec![], std::mem::take(&mut indices), std::mem::take(&mut group))); size = 0;
            }
            size += module.len(); indices.push(u16::try_from(i)?); group.push(module.clone());
        }
        if !group.is_empty() { chunks.push((vec![], indices, group)); }
        let count = chunks.len();
        for (i, (part, indices, modules)) in chunks.into_iter().enumerate() {
            let name = if i + 1 == count { "stage_code_chunk_and_publish_to_account" } else { "stage_code_chunk" };
            txs.push(sign(&owner, i as u64, chain, entry("0xcafe::large_packages", name, vec![bcs::to_bytes(&part)?, bcs::to_bytes(&indices)?, bcs::to_bytes(&modules)?])?));
        }
        match address { "0x44" => acl_seq = count as u64, "0x48" => pool_seq = count as u64, "0x49" => mock_seq = count as u64, _ => () }
    }
    let pool_address = addr("0x48")?;
    let asset = create_object_address(addr("0x49")?, b"U_0");
    txs.push(sign(&acl, acl_seq, chain, entry("0x44::acl_manage", "add_pool_admin", vec![bcs::to_bytes(&pool_address)?])?));
    txs.push(sign(&mock, mock_seq, chain, entry("0x49::mock_underlying_token_factory", "create_token", vec![
        bcs::to_bytes(&0u128)?, bcs::to_bytes(&"Aave local underlying")?, bcs::to_bytes(&"U_0")?, bcs::to_bytes(&8u8)?, bcs::to_bytes(&"")?, bcs::to_bytes(&"")?])?));
    mock_seq += 1;
    // Zero collateral parameters are left untouched. This isolates the supply path.
    // Treasury is a local address, not an Aave production treasury.
    let amounts = [u256(400), u256(100), u256(200), u256(300)];
    txs.push(sign(&pool, pool_seq, chain, entry("0x48::pool_configurator", "init_reserves", vec![
        bcs::to_bytes(&vec![asset])?, bcs::to_bytes(&vec![pool_address])?,
        bcs::to_bytes(&vec!["Local aToken"])?, bcs::to_bytes(&vec!["aU_0"])?,
        bcs::to_bytes(&vec!["Local debt token"])?, bcs::to_bytes(&vec!["vU_0"])?,
        bcs::to_bytes(&vec![Option::<AccountAddress>::None])?,
        bcs::to_bytes(&vec![amounts[0]])?, bcs::to_bytes(&vec![amounts[1]])?,
        bcs::to_bytes(&vec![amounts[2]])?, bcs::to_bytes(&vec![amounts[3]])?])?));
    txs.push(sign(&mock, mock_seq, chain, entry("0x49::mock_underlying_token_factory", "mint", vec![
        bcs::to_bytes(supplier.address())?, bcs::to_bytes(&1_000_000_000u64)?, bcs::to_bytes(&asset)?])?));
    mock_seq += 1;
    pool_seq += 1;
    let collateral = create_object_address(addr("0x49")?, b"U_1");
    txs.push(sign(&mock, mock_seq, chain, entry("0x49::mock_underlying_token_factory", "create_token", vec![
        bcs::to_bytes(&0u128)?, bcs::to_bytes(&"Local collateral")?, bcs::to_bytes(&"U_1")?, bcs::to_bytes(&8u8)?, bcs::to_bytes(&"")?, bcs::to_bytes(&"")?])?)); mock_seq += 1;
    txs.push(sign(&pool, pool_seq, chain, entry("0x48::pool_configurator", "init_reserves", vec![
        bcs::to_bytes(&vec![collateral])?, bcs::to_bytes(&vec![pool_address])?,
        bcs::to_bytes(&vec!["Local collateral aToken"])?, bcs::to_bytes(&vec!["aU_1"])?,
        bcs::to_bytes(&vec!["Local collateral debt"])?, bcs::to_bytes(&vec!["vU_1"])?,
        bcs::to_bytes(&vec![Option::<AccountAddress>::None])?,
        bcs::to_bytes(&vec![amounts[0]])?, bcs::to_bytes(&vec![amounts[1]])?,
        bcs::to_bytes(&vec![amounts[2]])?, bcs::to_bytes(&vec![amounts[3]])?])?)); pool_seq += 1;
    txs.push(sign(&pool, pool_seq, chain, entry("0x48::pool_configurator", "set_reserve_borrowing", vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&true)?])?)); pool_seq += 1;
    txs.push(sign(&pool, pool_seq, chain, entry("0x48::pool_configurator", "configure_reserve_as_collateral", vec![bcs::to_bytes(&collateral)?, bcs::to_bytes(&u256(8000))?, bcs::to_bytes(&u256(8500))?, bcs::to_bytes(&u256(10500))?])?)); pool_seq += 1;
    txs.push(sign(&pool, pool_seq, chain, entry("0x45::oracle", "set_asset_custom_price", vec![bcs::to_bytes(&asset)?, bcs::to_bytes(&u256(100_000_000))?])?)); pool_seq += 1;
    txs.push(sign(&pool, pool_seq, chain, entry("0x45::oracle", "set_asset_custom_price", vec![bcs::to_bytes(&collateral)?, bcs::to_bytes(&u256(100_000_000))?])?));
    txs.push(sign(&mock, mock_seq, chain, entry("0x49::mock_underlying_token_factory", "mint", vec![bcs::to_bytes(supplier.address())?, bcs::to_bytes(&1_000_000_000u64)?, bcs::to_bytes(&collateral)?])?)); mock_seq += 1;
    txs.push(sign(&mock, mock_seq, chain, entry("0x49::mock_underlying_token_factory", "mint", vec![bcs::to_bytes(liquidator.address())?, bcs::to_bytes(&1_000_000_000u64)?, bcs::to_bytes(&asset)?])?));
    println!("liquidator={} collateral={} debt_asset={}", liquidator.address(), collateral, asset);
    for tx in &txs { tx.clone().verify_signature()?; }
    let out = Path::new(out); fs::create_dir(out)?;
    // Version zero is a local measurement label, not a historical ledger version.
    fs::write(out.join("base-parent.bcs"), encode_parent(0, parent)?)?;
    fs::write(out.join("setup-signed.bcs"), bcs::to_bytes(&txs)?)?;
    println!("base_root={root:x} setup_count={} supplier={} asset={} (local genesis only)", txs.len(), supplier.address(), asset);
    Ok(())
}
