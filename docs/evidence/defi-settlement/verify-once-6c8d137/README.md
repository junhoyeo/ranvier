# Final-tip scoped verifier diagnostic — 6c8d137

These are SP1 mock executions against detached tracked runtime commit `6c8d13752912e1e96aae13a5c3ff460a14a75388`, not proofs or settlement admission. Each pair uses the same guest ELF and inputs apart from a cold/warm selector. Separate guest harnesses and copied machine-local compatibility overlays (plus AA link archives) are not covered by that Git commit; their identities are in the manifests. An independent read-only reviewer verified each manifest, source/overlay hashes, guest exits, verifier-hash lists, and full canonical native output equality. Earlier results remain labeled [40b48b3](../verify-once-40b48b3/README.md).

| Case | Cold clocks | Warm clocks | Cold PGU | Warm PGU | Local verifier calls cold / warm | Witness rows / bytes | Full output |
|---|---:|---:|---:|---:|---:|---:|---|
| CLMM swap 0 ticks | 130,626,000 | 40,103,849 | 130,424,788 | 46,171,837 | 35 / 0 | 56 / 188,375 | Native byte-equal |
| Aave supply | 153,159,595 | 45,186,943 | 155,062,123 | 55,260,188 | 42 / 0 | 75 / 250,875 | Native byte-equal |
| AA no-op Supply, valid | 161,273,809 | 50,000,265 | 159,312,433 | 55,471,072 | 34 / 0 | 47 / 188,993 | Native byte-equal; Keep(Success) |
| AA no-op Supply, altered signature | 128,677,260 | 40,918,520 | 126,575,042 | 44,309,993 | 27 / 0 | 37 / 146,654 | Native byte-equal; Discard(ABORTED) |

Guest exit 0 in the altered-signature case means replay completed and emitted a discard, not that the signature was accepted. Whole diagnostic streams differ because they include miss lists; the extracted canonical transaction outputs are identical. The verifier-call list covers only the patched local module bytecode verifier entry, not scripts, dependency linking, cache hits or all checks. Saturation at 4096 is rejected. Every reported cold hash was independently matched to witnessed bytecode, but that is not proof of prior verification.

The warm path assumes the caller-supplied parent is valid and its modules were previously verified under the applicable config; no genesis-to-parent lineage, publication policy or verifier-config transition is proven here. No proof or production-readiness claim follows. All runs emitted an insecure-RNG warning. AA Supply is a no-op rather than Aave lending, and feature 36 is disabled only in its local fixture, not asserted by that guest. The `SHA256SUMS` file hashes the retained manifests and decoded reports; manifest paths point to original machine-local artifacts and do not make this a portable reproduction package.
