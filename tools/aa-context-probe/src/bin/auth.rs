//! Local research test; module and synthetic governance signer are not production.
use anyhow::{ensure,Result};
use aptos_crypto::{traits::signing_message, SigningKey};
use aptos_transaction_simulation::{Account,InMemoryStateStore,SimulationStateStore};
use aptos_types::{function_info::FunctionInfo,transaction::{authenticator::{AASigningData,AccountAuthenticator},EntryFunction,ExecutionStatus,RawTransaction,RawTransactionWithData,SignedTransaction,TransactionStatus}};
use move_core_types::{account_address::AccountAddress,identifier::Identifier,language_storage::ModuleId,vm_status::StatusCode};
use ranvier_aptos_executor::{AptosExecutor,ExecutionSettings}; use ranvier_core::Mode; use serde_json::Value; use std::{fs,path::PathBuf,str::FromStr};
fn unhex(v:&Value)->Vec<u8>{hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()}
fn main()->Result<()> {
 let mut args=std::env::args().skip(1);let package=PathBuf::from(args.next().unwrap());let fixture:Value=serde_json::from_slice(&fs::read(args.next().unwrap())?)?;
 let state=InMemoryStateStore::from_head_genesis();let publisher=Account::new_genesis_account(AccountAddress::from_str("0xcafe")?);state.store_and_fund_account(publisher.clone(),1_000_000_000,0)?;
 let vm=AptosExecutor::new(ExecutionSettings{concurrency_level:1,..Default::default()})?;let success=TransactionStatus::Keep(ExecutionStatus::Success);
 let exec=|tx:SignedTransaction|->Result<_>{let mut out=vm.execute(&state,vec![tx],Mode::SequentialOnly)?;Ok(out.remove(0))};
 let metadata=fs::read(package.join("package-metadata.bcs"))?;let modules=vec![fs::read(package.join("bytecode_modules/eip712_account.mv"))?];
 let entry=EntryFunction::new("0x1::code".parse::<ModuleId>()?,Identifier::new("publish_package_txn")?,vec![],vec![bcs::to_bytes(&metadata)?,bcs::to_bytes(&modules)?]);let out=exec(publisher.transaction().sequence_number(0).gas_unit_price(100).entry_function(entry).sign())?;ensure!(out.status()==&success,"publish: {:?}",out.status());state.apply_write_set(out.write_set())?;
 let address=|s:&str| AccountAddress::from_str(s).unwrap(); let mut chain_word=vec![0u8;32];chain_word[0]=1;
 let init=EntryFunction::new("0xcafe::eip712_account".parse::<ModuleId>()?,Identifier::new("initialize")?,vec![],vec![chain_word,bcs::to_bytes(&address("0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"))?,bcs::to_bytes(&address("0x100"))?,bcs::to_bytes(&address("0x101"))?,bcs::to_bytes(&b"USDC".to_vec())?,bcs::to_bytes(&6u8)?]);
 let out=exec(publisher.transaction().sequence_number(1).gas_unit_price(100).entry_function(init).sign())?;ensure!(out.status()==&success,"initialize: {:?}",out.status());state.apply_write_set(out.write_set())?;
 let framework=Account::new_genesis_account(AccountAddress::ONE);state.store_and_fund_account(framework.clone(),1_000_000_000,0)?;
 let registration=EntryFunction::new("0x1::account_abstraction".parse::<ModuleId>()?,Identifier::new("register_derivable_authentication_function")?,vec![],vec![bcs::to_bytes(publisher.address())?,bcs::to_bytes(&"eip712_account".to_string())?,bcs::to_bytes(&"authenticate".to_string())?]);
 let out=exec(framework.transaction().sequence_number(0).gas_unit_price(100).entry_function(registration).sign())?;ensure!(out.status()==&success,"register: {:?}",out.status());state.apply_write_set(out.write_set())?;
 let fi=FunctionInfo::new(*publisher.address(),"eip712_account".into(),"authenticate".into());let raw:RawTransaction=bcs::from_bytes(&unhex(&fixture["aptosRawTransaction"]))?;
 let sender=AccountAddress::from_str(fixture["message"]["account"].as_str().unwrap())?;state.store_and_fund_account(Account::new_genesis_account(sender),1_000_000_000,0)?;
 let key=unhex(&fixture["abstractPublicKey"]);let action=unhex(&fixture["actionBcs"]);let sig=unhex(&fixture["signature"]);let digest=AASigningData::signing_message_digest(signing_message(&raw)?,fi.clone())?;
 let build=|a:Vec<u8>,s:Vec<u8>|->Result<SignedTransaction>{let mut proof=bcs::to_bytes(&a)?;proof.extend(bcs::to_bytes(&s)?);Ok(SignedTransaction::new_single_sender(raw.clone(),AccountAuthenticator::derivable_abstraction(fi.clone(),digest.clone(),proof,key.clone())))};
 let good_tx=build(action.clone(),sig.clone())?;let good=exec(good_tx.clone())?;ensure!(good.status()==&success,"golden auth: {:?}",good.status());println!("golden auth: {:?}",good.status());
 let mut bad_action=action.clone();bad_action[0]^=1;let mut bad_sig=sig.clone();bad_sig[0]^=1;
 // secp256k1's other valid S and flipped recovery id: must be rejected as malleable.
 let mut high_s=sig.clone();
 let order=hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")?;
 let mut borrow=0i16;for i in (0..32).rev(){let n=order[i] as i16-high_s[32+i] as i16-borrow;if n<0{high_s[32+i]=(n+256) as u8;borrow=1}else{high_s[32+i]=n as u8;borrow=0}}high_s[64]=if high_s[64]==27{28}else{27};
 for (label,tx) in [("action mutation",build(bad_action,sig.clone())?),("signature mutation",build(action.clone(),bad_sig)?),("high-S signature",build(action.clone(),high_s)?)]{let out=exec(tx)?;ensure!(out.status()!=&success,"{label} accepted");println!("{label}: {:?}",out.status());}
 // Mutate the signed action carried in the proof, independently for every field.
 // The wrapper argument and signature remain the original canonical bytes.
 let mut offsets=Vec::new();let mut pos=0usize;
 for width in [32,8,32] {offsets.push(pos);pos+=width;}
 let take_vec=|pos:&mut usize, offsets:&mut Vec<usize>| {let n=action[*pos] as usize; assert!(n<128);*pos+=1;offsets.push(*pos);*pos+=n;};
 take_vec(&mut pos,&mut offsets); // wallet
 for _ in 0..3 {offsets.push(pos);pos+=32;} // pool, asset, recipient
 take_vec(&mut pos,&mut offsets); // asset symbol
 offsets.push(pos);pos+=1; offsets.push(pos);pos+=32; // decimals, amount
 take_vec(&mut pos,&mut offsets); // amount display
 for _ in 0..2 {offsets.push(pos);pos+=8;} // gas, gas price
 offsets.push(pos);pos+=32;take_vec(&mut pos,&mut offsets); // gas token, symbol
 offsets.push(pos);pos+=1;take_vec(&mut pos,&mut offsets); // decimals, fee display
 offsets.push(pos);pos+=8;assert_eq!(pos,action.len());assert_eq!(offsets.len(),18);
 for (i,offset) in offsets.into_iter().enumerate() {let mut changed=action.clone();changed[offset]^=1;let out=exec(build(changed,sig.clone())?)?;ensure!(out.status()==&TransactionStatus::Discard(StatusCode::ABORTED),"field {i} not rejected in auth: {:?}",out.status());}
 println!("18 action proof field mutations: Discard(ABORTED)");
 let bindings:Value=serde_json::from_slice(&fs::read("../../examples/typed-actions/bindings.json")?)?;
 let objects=bindings.as_object().unwrap();assert_eq!(objects.len(),19);
 for (name,case) in objects {if name=="wrapperChanged"{continue;}let tx=build(unhex(&case["actionBcs"]),unhex(&case["signature"]))?;let out=exec(tx)?;ensure!(out.status()==&TransactionStatus::Discard(StatusCode::ABORTED),"validly re-signed {name} unexpectedly accepted: {:?}",out.status());}
 println!("18 validly re-signed changed actions with original wrapper: Discard(ABORTED)");
 let reverse=&bindings["wrapperChanged"];let reverse_raw:RawTransaction=bcs::from_bytes(&unhex(&reverse["raw"]))?;let reverse_digest=AASigningData::signing_message_digest(signing_message(&reverse_raw)?,fi.clone())?;ensure!(reverse_digest==unhex(&reverse["aptosDigest"]),"reverse digest mismatch");
 let mut reverse_proof=bcs::to_bytes(&action)?;reverse_proof.extend(bcs::to_bytes(&unhex(&reverse["signature"]))?);let reverse_tx=SignedTransaction::new_single_sender(reverse_raw,AccountAuthenticator::derivable_abstraction(fi.clone(),reverse_digest,reverse_proof,key.clone()));let out=exec(reverse_tx)?;ensure!(out.status()==&TransactionStatus::Discard(StatusCode::ABORTED),"resigned changed wrapper unexpectedly accepted: {:?}",out.status());println!("validly re-signed changed wrapper with original action: Discard(ABORTED)");
 for name in ["golden-bad-gas-symbol.json","golden-bad-gas-decimals.json"] {
  let bad:Value=serde_json::from_slice(&fs::read(format!("../../examples/typed-actions/{name}"))?)?;
  let tx_raw:RawTransaction=bcs::from_bytes(&unhex(&bad["aptosRawTransaction"]))?;
  let tx_digest=AASigningData::signing_message_digest(signing_message(&tx_raw)?,fi.clone())?;
  let mut proof=bcs::to_bytes(&unhex(&bad["actionBcs"]))?;proof.extend(bcs::to_bytes(&unhex(&bad["signature"]))?);
  let tx=SignedTransaction::new_single_sender(tx_raw,AccountAuthenticator::derivable_abstraction(fi.clone(),tx_digest,proof,key.clone()));
  let out=exec(tx)?;println!("{name}: {:?}",out.status());ensure!(out.status()==&TransactionStatus::Discard(StatusCode::ABORTED),"{name} wrong rejection");
 }
 let envelope:Value=serde_json::from_slice(&fs::read("../../examples/typed-actions/envelopes.json")?)?;
 for (name,secondary,payer,expect_success) in [("emptyMulti",false,None,true),("secondary",true,None,false),("selfPayer",false,Some(sender),false),("otherPayer",false,Some(*publisher.address()),false)] {
  let addrs=if secondary{vec![*publisher.address()]}else{vec![]};
  let signed=if let Some(payer)=payer{RawTransactionWithData::new_fee_payer(raw.clone(),addrs.clone(),payer)}else{RawTransactionWithData::new_multi_agent(raw.clone(),addrs.clone())};
  let ed=aptos_vm_genesis::GENESIS_KEYPAIR.0.sign(&signed)?;
  let extra=AccountAuthenticator::ed25519(aptos_vm_genesis::GENESIS_KEYPAIR.1.clone(),ed);
  let computed=AASigningData::signing_message_digest(signing_message(&signed)?,fi.clone())?;
  ensure!(computed==unhex(&envelope[name]["aptosDigest"]),"{name} digest mismatch");
  let mut proof=bcs::to_bytes(&unhex(&fixture["actionBcs"]))?;proof.extend(bcs::to_bytes(&unhex(&envelope[name]["signature"]))?);
  let sender_auth=AccountAuthenticator::derivable_abstraction(fi.clone(),computed,proof,key.clone());
  let secondary_auth=if secondary{vec![extra.clone()]}else{vec![]};
  let tx=if let Some(payer)=payer {let payer_auth=if payer==sender{sender_auth.clone()}else{extra}; SignedTransaction::new_fee_payer(raw.clone(),sender_auth,addrs,secondary_auth,payer,payer_auth)}else{SignedTransaction::new_multi_agent(raw.clone(),sender_auth,addrs,secondary_auth)};
  let out=exec(tx)?;println!("{name}: {:?}",out.status());let expected=if expect_success {success.clone()} else if name=="selfPayer" {TransactionStatus::Discard(StatusCode::ACCOUNT_AUTHENTICATION_GAS_LIMIT_EXCEEDED)} else {TransactionStatus::Discard(StatusCode::ABORTED)};ensure!(out.status()==&expected,"{name} unexpected status: {:?}",out.status());
 }
 // Test an independently signed action whose displayed deadline precedes raw transaction expiry.
 let expired:Value=serde_json::from_slice(&fs::read("../../examples/typed-actions/golden-expired.json")?)?;
 let expired_raw:RawTransaction=bcs::from_bytes(&unhex(&expired["aptosRawTransaction"]))?;
 let expired_digest=AASigningData::signing_message_digest(signing_message(&expired_raw)?,fi.clone())?;
 let mut expired_proof=bcs::to_bytes(&unhex(&expired["actionBcs"]))?;expired_proof.extend(bcs::to_bytes(&unhex(&expired["signature"]))?);
 let expired_tx=SignedTransaction::new_single_sender(expired_raw,AccountAuthenticator::derivable_abstraction(fi.clone(),expired_digest,expired_proof,key.clone()));
 let original_time=state.get_resource::<aptos_types::timestamp::TimestampResource>(AccountAddress::ONE)?.unwrap();
 state.set_resource(AccountAddress::ONE,&aptos_types::timestamp::TimestampResource{timestamp:aptos_types::timestamp::Timestamp{microseconds:1_899_000_000_000_000}})?;
 let expired_out=exec(expired_tx)?;ensure!(expired_out.status()==&TransactionStatus::Discard(StatusCode::ABORTED),"expired action not rejected in authenticator");println!("expired action: {:?}",expired_out.status());
 state.set_resource(AccountAddress::ONE,&original_time)?;
 state.apply_write_set(good.write_set())?;let replay=exec(good_tx)?;ensure!(replay.status()!=&success,"replay accepted");println!("replay: {:?}",replay.status());Ok(())
}
