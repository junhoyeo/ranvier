// SPDX-License-Identifier: AGPL-3.0-or-later
//! Diagnostic module extraction only. Not a verifier or authority proof.
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{chain_id::ChainId, on_chain_config::OnChainConfig, state_store::{state_key::{inner::StateKeyInner, StateKey}, state_slot::StateSlot, state_storage_usage::StateStorageUsage, StateViewResult, TStateView}};
use move_binary_format::file_format::CompiledModule;
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use std::{fs, path::Path};
#[derive(serde::Serialize, serde::Deserialize)]
struct Parent { tag: [u8; 8], version: u64, values: StateSnapshot }
struct View(StateSnapshot);
impl TStateView for View {
 type Key=StateKey;
 fn next_version(&self)->u64 { 1 }
 fn get_usage(&self)->StateViewResult<StateStorageUsage> { Ok(StateStorageUsage::Untracked) }
 fn get_state_slot(&self,key:&StateKey)->StateViewResult<StateSlot> { Ok(StateSlot::from_db_get(self.0.get(key).cloned().map(|v|(0,v)))) }
}
fn profile(p:&str)->Result<(&'static str,&'static str)> { Ok(match p {
 "historical"=>("927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923","6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26"),
 "v3"=>("de4f2915aaaf62d2a2212745c5048afc50aa6816fd1caadce2cec81335c124de","11bdb3999021f0c2194d9ca8a0935bce46ce3f74295320589ce60dccff8dbac1"),
 "test-setup"=>("0a471cf349af5907d95a600769ec7a1ab6b4c03dae5bc50fadedced353bf5647","ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7"),
 "v3-secondary"=>("15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c","e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae"),
 _=>bail!("unknown profile")}) }
fn main()->Result<()> {
 let args:Vec<_>=std::env::args().skip(1).collect();
 ensure!(args.len()==3,"usage: chain184_module_extract PROFILE PARENT NEW_OUTPUT_DIR");
 let (expected_hash, expected_root)=profile(&args[0])?;
 let bytes=fs::read(&args[1])?;
 ensure!(format!("{:x}",HashValue::sha3_256_of(&bytes))==expected_hash,"wrong parent hash");
 let parent:Parent=bcs::from_bytes(&bytes)?;
 ensure!(parent.tag==*b"RVAPAR01" && parent.version==0 && bcs::to_bytes(&parent)?==bytes,"invalid parent");
 ensure!(format!("{:x}",state_commitment(&parent.values)?)==expected_root,"wrong root");
 let view=View(parent.values);
 ensure!(ChainId::fetch_config(&view).context("missing chain")?.id()==184,"wrong chain");
 let features=aptos_types::on_chain_config::Features::fetch_config(&view).context("missing features")?;
 println!("FEATURES account_abstraction={} derivable_account_abstraction={} txn_payload_v2={} simulation_enhancement={}", features.is_account_abstraction_enabled(), features.is_derivable_account_abstraction_enabled(), features.is_transaction_payload_v2_enabled(), features.is_transaction_simulation_enhancement_enabled());
 let dir=Path::new(&args[2]); fs::create_dir(dir)?;
 let mut count=0;
 for (key,value) in &view.0 {
  let StateKeyInner::AccessPath(path)=key.inner() else {continue};
  let Some(id)=path.try_get_module_id() else {continue};
  let raw=value.bytes();
  let module=CompiledModule::deserialize(raw).map_err(|e|anyhow::anyhow!("{id}: {e:?}"))?;
  ensure!(module.self_id()==id && path.address==*id.address(),"module id mismatch");
  let filename=format!("{}_{}.mv",id.address().to_hex(),id.name());
  fs::write(dir.join(&filename),raw)?;
  fs::write(dir.join(format!("{filename}.debug.txt")), format!("{module:#?}"))?;
  println!("MODULE {id} SHA3={:x} FILE={filename}",HashValue::sha3_256_of(raw));
  count+=1;
 }
 ensure!(count>0,"no modules");
 println!("profile={} count={count} NOT A VERIFIER OR AUTHORITY PROOF",args[0]); Ok(())
}
#[cfg(test)] mod tests { use super::*; #[test] fn profiles_are_distinct_and_unknown_rejected(){let p=[profile("historical").unwrap(),profile("v3").unwrap(),profile("test-setup").unwrap(),profile("v3-secondary").unwrap()]; for i in 0..p.len() { for j in i+1..p.len() { assert_ne!(p[i],p[j]); } } assert!(profile("other").is_err());} }
