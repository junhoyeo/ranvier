use anyhow::{ensure, Result};
use aptos_crypto::{traits::signing_message,HashValue};
use aptos_types::{function_info::FunctionInfo,transaction::{authenticator::AASigningData,RawTransaction}};
use move_core_types::account_address::AccountAddress;
use serde_json::{json,Value};
use sha3::{Digest,Keccak256};
use std::{fs, str::FromStr};
fn keccak(b: &[u8])->Vec<u8>{Keccak256::digest(b).to_vec()}
fn hexbytes(s:&str)->Vec<u8>{hex::decode(s.strip_prefix("0x").unwrap()).unwrap()}
fn num(v:&Value)->u128 { if let Some(s)=v.as_str(){s.parse().unwrap()}else{v.as_u64().unwrap() as u128} }
fn word(v:&Value,kind:&str)->Vec<u8>{match kind {
 "string"=>keccak(v.as_str().unwrap().as_bytes()),
 "bytes32"=>{let b=hexbytes(v.as_str().unwrap()); assert_eq!(b.len(),32);b},
 "address"=>{let b=hexbytes(v.as_str().unwrap());assert_eq!(b.len(),20);let mut out=vec![0;12];out.extend(b);out},
 "uint8"|"uint64"|"uint256"=>{let n=num(v);if kind=="uint8" {assert!(n<=u8::MAX as u128)} if kind=="uint64" {assert!(n<=u64::MAX as u128)}let mut out=vec![0;16];out.extend(n.to_be_bytes());out},
 _=>panic!("unknown type")}}
/// The module address is an input, not read from the vector: it selects the authenticator identity
/// (`0xcafe` for the PR #198 prototype, `0x1` for the chain-184 wallet profile). The primary type is
/// the single entry of `types`; its domain name is fixed here per type.
fn primary(data:&Value)->(&str,&'static str){
 let types=data["types"].as_object().unwrap();assert_eq!(types.len(),1,"expected one primary type");
 let name=types.keys().next().unwrap().as_str();
 (name,match name {"Supply"=>"Ranvier Supply","Transfer"=>"Ranvier Transfer",_=>panic!("unknown primary type")})
}
fn salt(data:&Value,module:&AccountAddress)->Vec<u8>{let mut salt=b"ranvier.eip712.domain.v1".to_vec();salt.extend(hexbytes(data["message"]["instanceId"].as_str().unwrap()));salt.extend(module.to_vec());keccak(&salt)}
fn digest(data:&Value,msg:&Value,module:&AccountAddress)->Vec<u8>{
 let (name,domain_name)=primary(data);
 let fields=data["types"][name].as_array().unwrap();
 let schema=format!("{name}({})",fields.iter().map(|f|format!("{} {}",f["type"].as_str().unwrap(),f["name"].as_str().unwrap())).collect::<Vec<_>>().join(","));
 let mut packed=keccak(schema.as_bytes()); for f in fields {packed.extend(word(&msg[f["name"].as_str().unwrap()],f["type"].as_str().unwrap()));}
 let mut domain=keccak(b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)");domain.extend(keccak(domain_name.as_bytes()));domain.extend(keccak(b"1"));domain.extend(word(&json!(1),"uint256"));domain.extend(salt(data,module));
 let mut prefix=vec![0x19,0x01];prefix.extend(keccak(&domain));prefix.extend(keccak(&packed));keccak(&prefix)
}
fn main()->Result<()>{
 let path=std::env::args().nth(1).expect("usage: vector GOLDEN.json [AUTH_MODULE_ADDRESS, default 0xcafe]");let data:Value=serde_json::from_slice(&fs::read(path)?)?;
 let module=AccountAddress::from_str(&std::env::args().nth(2).unwrap_or_else(||"0xcafe".into()))?;
 let (name,_)=primary(&data);let fields=data["types"][name].as_array().unwrap();
 ensure!(salt(&data,&module)==hexbytes(data["domain"]["salt"].as_str().unwrap()),"domain salt mismatch: wrong authenticator module address for this vector");
 let msg=&data["message"]; let hash=digest(&data,msg,&module);ensure!(hash==hexbytes(data["digest"].as_str().unwrap()),"EIP-712 mismatch");
 for f in fields{let name=f["name"].as_str().unwrap();let kind=f["type"].as_str().unwrap();let mut changed=msg.clone(); let v=&msg[name];changed[name]=match kind {"string"=>json!(format!("{}x",v.as_str().unwrap())),"address"|"bytes32"=>{let mut b=hexbytes(v.as_str().unwrap());let i=b.len()-1;b[i]^=1;json!(format!("0x{}",hex::encode(b)))},_=>json!((num(v)+1).to_string())};ensure!(digest(&data,&changed,&module)!=hash,"unbound {name}");}
 let fi=FunctionInfo::new(module,"eip712_account".into(),"authenticate".into());let public=hexbytes(data["abstractPublicKey"].as_str().unwrap());let mut pre=bcs::to_bytes(&fi)?;pre.extend(bcs::to_bytes(&public)?);pre.push(5);ensure!(HashValue::sha3_256_of(&pre).to_vec()==hexbytes(msg["account"].as_str().unwrap()),"account mapping mismatch");
 let tx:RawTransaction=bcs::from_bytes(&hexbytes(data["aptosRawTransaction"].as_str().unwrap()))?;let aptos=AASigningData::signing_message_digest(signing_message(&tx)?,fi)?;ensure!(aptos==hexbytes(msg["aptosDigest"].as_str().unwrap()),"native Aptos digest mismatch");
 println!("{name} at {}: native Aptos signing digest and mapping match; independent Rust EIP-712 digest and domain salt match; {} field mutations pass",module.to_hex_literal(),fields.len());Ok(())
}
