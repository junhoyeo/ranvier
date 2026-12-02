#!/usr/bin/env python3
"""Extract pinned persistence and SMT implementations without the node graph or random helpers."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
if len(sys.argv) != 2:
    sys.exit("usage: python3 prepare.py APTOS_CORE")

def read(path):
    return subprocess.check_output(["git", "-C", sys.argv[1], "show", f"{PIN}:{path}"], text=True)

def emit(path, text):
    dest = HERE / "src/upstream" / path
    # Upstream node-only generators are not part of the serialized data or hash functions.
    text = text.replace('any(test, feature = "fuzzing")', 'any()')
    if dest.exists():
        if dest.read_text() != text:
            sys.exit(f"refusing to replace changed source: {dest}")
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text)

def cut(s, left, right, repl=""):
    i=s.index(left)
    return s[:i]+repl+s[s.index(right,i+len(left)):]

def replace(s, a, b):
    assert s.count(a)==1, a
    return s.replace(a,b)

hashes=read("crates/aptos-crypto/src/hash.rs")
hashes=cut(hashes,"use rand::{", "use serde::")
hashes=cut(hashes,"    /// Create a cryptographically random instance.","    /// Convenience function")
# Rustdoc compiles examples as external callers; use the projected crate's real name.
for prefix in ("//!", "///"):
    hashes=hashes.replace(f"{prefix} use aptos_crypto::", f"{prefix} # use ranvier_pinned_state_row as aptos_crypto;\n{prefix} use aptos_crypto::")
# The derive-only doctest also needs its generated references to the crate in scope.
hashes=hashes.replace("//! use aptos_crypto_derive::CryptoHasher;", "//! # use ranvier_pinned_state_row as aptos_crypto;\n//! use aptos_crypto_derive::CryptoHasher;")
emit("hash.rs",cut(hashes,"impl Distribution<HashValue>","/// Parse error"))
base="types/src/"
emit("timestamp.rs",read(base+"on_chain_config/timestamp.rs").replace("use crate::on_chain_config::OnChainConfig;", "").split("impl OnChainConfig")[0])
emit("access_path.rs",read(base+"access_path.rs"))
emit("table.rs",read(base+"state_store/table.rs").split("impl From<move_table_extension")[0].replace("    language_storage::TypeTag,\n", ""))
for f in ("inner.rs","registry.rs"):
    emit("state_key/"+f,read(base+"state_store/state_key/"+f))
key=read(base+"state_store/state_key/mod.rs").replace("pub mod prefix;", "").replace("#[cfg(test)]\nmod tests;", "").replace("    on_chain_config::OnChainConfig,\n", "")
emit("state_key/mod.rs",cut(key,"    pub fn on_chain_config<", "    pub fn resource_group("))
val=read(base+"state_store/state_value.rs")
val=cut(val,"use crate::{", "use aptos_crypto_derive", "use crate::on_chain_config::CurrentTimeMicroseconds;\n")
emit("state_value.rs",val.split("/// TODO(joshlind)")[0])
nodes=read(base+"proof/mod.rs")
nodes=cut(nodes,"pub mod accumulator;", "pub struct MerkleTreeInternalNode", "use crate::{hash::{CryptoHash,CryptoHasher,SparseMerkleInternalHasher,TransactionAccumulatorHasher,EventAccumulatorHasher,TestOnlyHasher,SPARSE_MERKLE_PLACEHOLDER_HASH},HashValue};\nuse aptos_crypto_derive::CryptoHasher;\nuse serde::{Serialize,Deserialize};\nuse std::{marker::PhantomData,any::type_name};\nuse anyhow::{Result,bail,ensure};\n")
proof=read(base+"proof/definition.rs")
a=proof.index("pub struct SparseMerkleProof {")
a=proof.rindex("#[derive(",0,a)
b=proof.index("#[derive(",a+1)
c=proof.index("impl SparseMerkleProof {")
d=proof.index("/// An in-memory accumulator",c)
emit("proof.rs",nodes+"\n"+proof[a:b]+proof[c:d])
