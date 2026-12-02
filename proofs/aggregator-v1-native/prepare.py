#!/usr/bin/env python3
"""Import the pinned V1 native, its real shared context and the delta/materialization logic."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"

def source(path):
    return subprocess.check_output(["git", "-C", sys.argv[1], "show", f"{PIN}:{path}"]).decode()

def emit(name,text):
    out = HERE / "port/upstream/src/pinned" / name
    if out.exists():
        if out.read_bytes() != text.encode():
            sys.exit(f"refusing to replace changed file: {out}")
    else:
        out.parent.mkdir(parents=True,exist_ok=True)
        out.write_bytes(text.encode())

def between(text, left, right):
    start=text.index(left)
    return text[start:text.index(right,start+len(left))]

if len(sys.argv)!=2:
    sys.exit("usage: python3 prepare.py /path/to/aptos-core")
for folder in ["pinned-state-row", "signer-native-factory"]:
    subprocess.run([sys.executable,HERE.parent / folder / "prepare.py",sys.argv[1]],check=True)
base="aptos-move/aptos-aggregator/src"
for name in ["aggregator_v1_extension", "bounded_math", "delayed_change", "delayed_field_extension", "delta_change_set", "delta_math", "types"]:
    emit(name+".rs",source(f"{base}/{name}.rs"))
for name in ["context", "helpers_v1", "aggregator"]:
    emit(name+".rs",source(f"aptos-move/framework/src/natives/aggregator_natives/{name}.rs"))
for name in ["error","delayed_fields","serde_helper/bcs_utils"]:
    emit(Path(name).name+".rs",source(f"types/src/{name}.rs"))
# The host StateView blanket impls are not the resolver used by this narrow guest.
s=source(f"{base}/resolver.rs").replace("        StateView,\n", "")
s=s[:s.index("impl<S> TAggregatorV1View for S")] + between(s, "/// Allows to query DelayedFields", "impl<S> TDelayedFieldView for S")
emit("resolver.rs",s)
# A legacy V1 delta only constructs a modification; serialize via the original persisted enum.
s=source("types/src/write_set.rs")
w=s[:s.index("//! For each transaction")] + "use bytes::Bytes;\nuse serde::{Serialize, Deserialize, Serializer};\nuse crate::state_store::state_value::{StateValue, StateValueMetadata, PersistedStateValueMetadata};\n"
w+=between(s,'#[derive(Serialize, Deserialize)]','impl PersistedWriteOp')
w+=between(s,'pub enum BaseStateOp','impl BaseStateOp')
w+="impl BaseStateOp {\n"+between(s,'    pub fn as_state_value_opt','    pub fn as_write_op_opt')+"}\n"
w+=between(s,'#[repr(transparent)]','    /// Merges two write ops')
w+=between(s,'    pub fn as_state_value_opt(&self) -> Option<&StateValue>','    pub fn bytes(&self)')
w+=between(s,'    pub fn metadata(&self)','    pub fn metadata_mut')
w+=between(s,'    pub fn legacy_modification','    pub fn legacy_deletion')+"}\n"
w+=between(s,'impl Serialize for WriteOp','pub enum WriteOpSize')
emit("write_set.rs",w)
