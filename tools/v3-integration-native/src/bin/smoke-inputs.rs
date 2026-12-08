// SPDX-License-Identifier: AGPL-3.0-or-later
//! Deterministic public development transactions for the generic native path.
use anyhow::{ensure, Result};
use aptos_crypto::{ed25519::{Ed25519PrivateKey,Ed25519PublicKey}};
use aptos_types::{chain_id::ChainId,transaction::{RawTransaction,EntryFunction,authenticator::AuthenticationKey}};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::wire::v3_general::{Envelope,DepositRecord};
use std::{fs,path::PathBuf};
fn main()->Result<()> {
 let args:Vec<_>=std::env::args_os().skip(1).map(PathBuf::from).collect();
 ensure!(args.len()==1 || args.len()==2,"smoke-inputs NEW_DIR [COMPILED_GENERIC_PACKAGE]");fs::create_dir(&args[0])?;
 let key=Ed25519PrivateKey::try_from(&[7u8;32][..])?;
 let public=Ed25519PublicKey::from(&key);
 let sender=AuthenticationKey::ed25519(&public).account_address();
 let recipient=AccountAddress::new([0x0f;32]);
 let native=ranvier_core::sha256::hex_decode("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d").map_err(anyhow::Error::msg)?;
 let deposit=Envelope::Execute{forced:vec![],deposits:vec![DepositRecord{receiver:sender.into_bytes(),refund:native.clone().try_into().unwrap(),index:0,amount:1_000_000_000}],users:vec![]};
 fs::write(args[0].join("deposit.bcs"),bcs::to_bytes(&deposit)?)?;
 for (name,sequence,module,function,arguments) in [
 ("transfer",0,"0x1::aptos_account","transfer",vec![bcs::to_bytes(&recipient)?,bcs::to_bytes(&1000u64)?]),
 ("withdraw",1,"0x1::tao_withdraw","withdraw",vec![bcs::to_bytes(&0u64)?,bcs::to_bytes(&40_000u64)?,bcs::to_bytes(&native)?])
 ] {
  let raw=RawTransaction::new_entry_function(sender,sequence,EntryFunction::new(module.parse()?,move_core_types::identifier::Identifier::new(function)?,vec![],arguments),2_000_000,1,u64::MAX,ChainId::new(184));
  let signed=raw.sign(&key,public.clone())?.into_inner();
  signed.verify_signature()?;
  let bytes=bcs::to_bytes(&signed)?;
  fs::write(args[0].join(format!("{name}-signed.bcs")),&bytes)?;
  fs::write(args[0].join(format!("{name}.bcs")),bcs::to_bytes(&Envelope::Execute{forced:vec![],deposits:vec![],users:vec![bytes]})?)?;
 }
 if args.len()==2 {
  let package=&args[1];
  let metadata=fs::read(package.join("package-metadata.bcs"))?;
  let module_bytes=fs::read(package.join("bytecode_modules/generic_app.mv"))?;
  let app=format!("{}::generic_app",sender.to_hex_literal());
  let cases=vec![
   ("publish",0,"0x1::code","publish_package_txn",vec![bcs::to_bytes(&metadata)?,bcs::to_bytes(&vec![module_bytes])?]),
   ("open",1,app.as_str(),"open",vec![bcs::to_bytes(&7u64)?,bcs::to_bytes(&4096u64)?]),
   ("increase",2,app.as_str(),"increase",vec![bcs::to_bytes(&5u64)?]),
   ("abort",3,app.as_str(),"fail_after_write",vec![]),
   ("refund",4,app.as_str(),"close",vec![]),
   ("nested-withdraw",5,app.as_str(),"withdraw",vec![bcs::to_bytes(&0u64)?,bcs::to_bytes(&40_000u64)?,bcs::to_bytes(&native)?]),
  ];
  for (name,sequence,module,function,arguments) in cases {
   let raw=RawTransaction::new_entry_function(sender,sequence,EntryFunction::new(module.parse()?,move_core_types::identifier::Identifier::new(function)?,vec![],arguments),2_000_000,1,u64::MAX,ChainId::new(184));
   let signed=raw.sign(&key,public.clone())?.into_inner();signed.verify_signature()?;
   let bytes=bcs::to_bytes(&signed)?;
   fs::write(args[0].join(format!("{name}-signed.bcs")),&bytes)?;
   fs::write(args[0].join(format!("{name}.bcs")),bcs::to_bytes(&Envelope::Execute{forced:vec![],deposits:vec![],users:vec![bytes]})?)?;
  }
 }
 let payer=Ed25519PrivateKey::try_from(&[8u8;32][..])?;
 let payer_public=Ed25519PublicKey::from(&payer);
 let payer_address=AuthenticationKey::ed25519(&payer_public).account_address();
 let funding=Envelope::Execute{forced:vec![],deposits:vec![DepositRecord{receiver:payer_address.into_bytes(),refund:native.clone().try_into().unwrap(),index:1,amount:1_000_000_000}],users:vec![]};
 fs::write(args[0].join("payer-deposit.bcs"),bcs::to_bytes(&funding)?)?;
 let sponsored=RawTransaction::new_entry_function(sender,0,EntryFunction::new("0x1::aptos_account".parse()?,move_core_types::identifier::Identifier::new("transfer")?,vec![],vec![bcs::to_bytes(&recipient)?,bcs::to_bytes(&1000u64)?]),2_000_000,1,u64::MAX,ChainId::new(184))
     .sign_fee_payer(&key,vec![],vec![],payer_address,&payer)?.into_inner();
 sponsored.verify_signature()?;
 fs::write(args[0].join("sponsored.bcs"),bcs::to_bytes(&Envelope::Execute{forced:vec![],deposits:vec![],users:vec![bcs::to_bytes(&sponsored)?]})?)?;
 if args.len()==2 {
  let app=format!("{}::generic_app",sender.to_hex_literal());
  let txn=RawTransaction::new_entry_function(sender,1,EntryFunction::new(app.parse()?,move_core_types::identifier::Identifier::new("open")?,vec![],vec![bcs::to_bytes(&0u64)?,bcs::to_bytes(&1_000_000u64)?]),400,1,u64::MAX,ChainId::new(184)).sign(&key,public.clone())?.into_inner();
  fs::write(args[0].join("out-of-gas.bcs"),bcs::to_bytes(&Envelope::Execute{forced:vec![],deposits:vec![],users:vec![bcs::to_bytes(&txn)?]})?)?;
 }
 println!("public development sender {}",sender.to_hex_literal());
 Ok(())
}
