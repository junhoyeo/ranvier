//! Insecure, local-only native AA context probe. Never publish this module.
use anyhow::{ensure, Result};
use aptos_crypto::{traits::signing_message, HashValue};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{chain_id::ChainId, function_info::FunctionInfo, transaction::{authenticator::{AASigningData, AccountAuthenticator}, EntryFunction, ExecutionStatus, RawTransaction, SignedTransaction, TransactionPayload, TransactionStatus}};
use move_core_types::{account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId};
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};
fn main() -> Result<()> {
 let package=PathBuf::from(std::env::args().nth(1).expect("path to compiled EthereumTypedActionsProbe"));
 let metadata=fs::read(package.join("package-metadata.bcs"))?;
 let module=fs::read(package.join("bytecode_modules/context_probe.mv"))?;
 let state=InMemoryStateStore::from_head_genesis();
 let publisher=Account::new_genesis_account(AccountAddress::from_hex_literal("0xcafe")?);
 state.store_and_fund_account(publisher.clone(),1_000_000_000,0)?;
 let vm=AptosExecutor::new(ExecutionSettings{concurrency_level: 1,..Default::default()})?;
 let success=TransactionStatus::Keep(ExecutionStatus::Success);
 let exec=|tx: SignedTransaction| -> Result<_> { let mut out=vm.execute(&state,vec![tx],Mode::SequentialOnly)?; Ok(out.remove(0)) };
 let entry=EntryFunction::new("0x1::code".parse::<ModuleId>()?,Identifier::new("publish_package_txn")?,vec![],vec![bcs::to_bytes(&metadata)?,bcs::to_bytes(&vec![module])?]);
 let out=exec(publisher.transaction().sequence_number(0).gas_unit_price(100).entry_function(entry).sign())?;
 ensure!(out.status()==&success,"publish: {:?}",out.status()); state.apply_write_set(out.write_set())?;
 let framework=Account::new_genesis_account(AccountAddress::ONE);
 // Local test only: replace the framework account auth key with the test genesis key.
 state.store_and_fund_account(framework.clone(),1_000_000_000,0)?;
 let entry=EntryFunction::new("0x1::account_abstraction".parse::<ModuleId>()?,Identifier::new("register_derivable_authentication_function")?,vec![],vec![bcs::to_bytes(publisher.address())?,bcs::to_bytes(&"context_probe".to_string())?,bcs::to_bytes(&"authenticate".to_string())?]);
 let out=exec(framework.transaction().sequence_number(0).gas_unit_price(100).entry_function(entry).sign())?;
 ensure!(out.status()==&success,"framework registration: {:?}",out.status()); state.apply_write_set(out.write_set())?;
 let fi=FunctionInfo::new(*publisher.address(),"context_probe".into(),"authenticate".into());
 let identity=vec![0x11;20]; let mut preimage=bcs::to_bytes(&fi)?; preimage.extend(bcs::to_bytes(&identity)?); preimage.push(5);
 let sender=AccountAddress::new(HashValue::sha3_256_of(&preimage).to_vec().try_into().unwrap());
 state.store_and_fund_account(Account::new_genesis_account(sender),1_000_000_000,0)?;
 let payload=vec![0x51,0x23,0x99];
 let transaction=|action: Vec<u8>, signed_action: Vec<u8>, gas: u64, price: u64| -> Result<SignedTransaction> {
  let entry=EntryFunction::new("0xcafe::context_probe".parse::<ModuleId>()?,Identifier::new("supply")?,vec![],vec![bcs::to_bytes(&action)?]);
  let raw=RawTransaction::new(sender,0,TransactionPayload::EntryFunction(entry),gas,price,u64::MAX,ChainId::new(4));
  let digest=AASigningData::signing_message_digest(signing_message(&raw)?,fi.clone())?;
  Ok(SignedTransaction::new_single_sender(raw,AccountAuthenticator::derivable_abstraction(fi.clone(),digest,signed_action,identity.clone())))
 };
 let good=exec(transaction(payload.clone(),payload.clone(),10_000,100)?)?;
 ensure!(good.status()==&success,"valid probe: {:?}",good.status()); println!("valid: {:?}",good.status());
 for (label, tx) in [("argument",transaction(vec![0x52],payload.clone(),10_000,100)?),("gas",transaction(payload.clone(),payload.clone(),10_001,100)?),("price",transaction(payload.clone(),payload,10_000,101)?)] {
  let out=exec(tx)?; ensure!(out.status()!=&success,"{label} unexpectedly succeeded"); println!("{label} rejected: {:?}",out.status());
 }
 Ok(())
}
