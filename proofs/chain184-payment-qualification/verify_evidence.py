#!/usr/bin/env python3
"""Check local qualification artifacts; does not verify a proof."""
import ast
import hashlib
import json
import runpy
from pathlib import Path
from native_fact_vector import payload
here=Path(__file__).resolve().parent
facts=(here/"native-facts.bin").read_bytes()
assert payload(json.loads((here/"native-facts-source.json").read_text()))==facts
assert hashlib.sha256(facts).hexdigest()=="46d5ff0738bb64961e59f87fbe9b0a8af152527e7875233741c67a8a22ed41e0"
ref=runpy.run_path(str(here/"make_native_reference.py"))
module=bytes.fromhex("60e21b193bc4df2b91137043ce292420637fe8b4e38435c43e1e4bb812e0956a")
body=ref["INSTANCE"]+bytes([184])+b"".join(map(bytes.fromhex,ref["HEADER"]))+module+ref["HOLDING"]+(2).to_bytes(8,"big")+(2).to_bytes(8,"big")+facts
domain=ref["D"]; public=domain+hashlib.sha256(domain+body).digest()
assert len(body)==1958 and len(public)==91 and public==(here/"reference-public.bin").read_bytes()
for name in ["positive","bad-signed","bad-parent","canonical-parent-v2"]:
    rec=json.loads((here/(name+".json")).read_text())
    assert rec["case"]==name and rec["qualification_control_passed"] and not rec["proof_eligible"]
    assert rec["monitor_attached"] and rec["sample_count"]>=2 and rec["failure_reason"] is None
    if name=="positive":
        assert rec["guest_metrics"]["guest_exit"]==0 and rec["guest_metrics"]["public_bytes"]==91 and rec["public_matches_reference"]
    else:
        assert rec["guest_metrics"]["guest_exit"]==1 and rec["guest_metrics"]["public_bytes"]==0 and not rec["public_file_exists"]
for name in ["run_supervisor.py","run_supervisor_canonical_v2.py","make_native_reference.py","make_negative_inputs.py"]:
    ast.parse((here/name).read_text())
print("PASS: qualification artifact consistency; no proof verified")
