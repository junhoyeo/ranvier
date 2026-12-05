<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# SP1 tiny-keccak parity

This guest links `../../../patches/tiny-keccak` directly. It generates 1,920
combinations: 8 source offsets, 40 lengths, and 6 update chunk sizes. It
covers empty updates, SHA3-224/256/384/512, SHAKE-128, lengths around the
72, 104, 136, 144 and 168-byte rates, and up to 1,024-byte inputs. It also
checks streaming versus single-update Keccak-224/256/384/512 and the known
Keccak-256 empty-input digest. The public stream contains SHA3/SHAKE digest
bytes in the order checked independently by `check.py` with Python hashlib.

Build this workspace with the same pinned SP1 RV64 compiler and flags as the
payment guest. Run `ranvier-tiny-keccak-parity` with an SP1 6.10 executor,
check exit 0, save its public stream, and run:

```sh
python3 check.py /path/to/public-stream.bin
```

The native `Buffer::xorin` tests in the tiny-keccak source separately compare
all destination offsets and lengths, source alignment residues, short inputs,
and out-of-range destinations. Those native tests exercise the unchanged
non-SP1 fallback, not the SP1 word path. A passing finite suite is not a proof
of equivalence for all inputs.
