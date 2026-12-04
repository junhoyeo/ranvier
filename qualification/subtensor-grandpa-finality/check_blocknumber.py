"""Reproduce the BlockNumber evidence from the pinned runtime metadata.

Usage (with the interpreter that has the pinned SDK installed, e.g. the
receipt-validation venv):

    python check_blocknumber.py /path/to/capture.json

The capture is the #180 chain run's report whose `metadata` field holds the
pinned runtime's V14 metadata blob; `release_sha256` must match the pinned
Wasm. The script decodes it with the installed pinned SDK
(bittensor==11.3.7, bittensor-core==0.1.14), asserts that the runtime's
`System.Number` value type (frame_system's
`StorageValue<_, BlockNumberFor<T>>`) is `u32`, and compares the result with
the committed `blocknumber-evidence.json`. No network, no node.
"""

import hashlib
import json
import sys
from pathlib import Path

RELEASE_SHA256 = "7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e"
EVIDENCE = Path(__file__).resolve().parent / "blocknumber-evidence.json"


def main():
    capture = json.loads(Path(sys.argv[1]).read_bytes())
    assert capture["release_sha256"] == RELEASE_SHA256, "capture is not the pinned release"
    assert capture["spec_version"] == 498, "capture is not spec 498"
    metadata = bytes.fromhex(capture["metadata"][2:])
    from bittensor._transport.codec import RuntimeCodec

    codec = RuntimeCodec(metadata, spec_version=498, transaction_version=2)
    system = next(p for p in codec.metadata_ir().pallets if p.name == "System")
    storage = {s.name: s.value_type_ident for s in system.storage}
    assert storage["Number"] == "u32", f"System.Number is {storage['Number']!r}, not u32"
    assert storage["BlockHash"] == "H256", f"System.BlockHash is {storage['BlockHash']!r}"
    assert codec.type_name_of(codec.type_id_of("u32")) == "u32"
    recorded = json.loads(EVIDENCE.read_bytes())
    digest = hashlib.sha256(metadata).hexdigest()
    assert recorded["metadata_sha256"] == digest, "metadata blob differs from the record"
    assert recorded["metadata_bytes"] == len(metadata), "metadata length differs"
    assert recorded["system_number_value_type"] == "u32"
    print(
        json.dumps(
            {
                "system_number": storage["Number"],
                "system_blockhash": storage["BlockHash"],
                "metadata_sha256": digest,
                "conclusion": recorded["conclusion"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
