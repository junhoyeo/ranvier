# Provisional replay-envelope vector

`asymmetric.json` is a synthetic, non-authoritative BCS v1 case. Its encoding
was assembled independently in Python from explicit fixed-width fields and
minimal BCS ULEB128 lengths. Both envelope vectors include the provisional
NUL-terminated BCS replay domain and all #270 deployment/head context fields;
integers use BCS little-endian u64 and U256 raw big-endian bytes. The #219 checkpoint preimage is exactly five ABI
words (previous hash, uint256 index, left-padded address, Keccak of signed
bytes, uint256 deadline). Hashes were generated independently with Foundry
`cast keccak` over the stored hex preimages; the DA preimage is the NUL-ended
`ranvier/da-envelope/v1` domain, u64 big-endian byte length, then the exact
stored envelope bytes. `carry.json` independently encodes a two-entry deposit
vector, two
forced records crossing index 255 to 256, and 128 ordinary records (a two-byte
ULEB128 count); both append hashes and DA use `cast keccak`. This does not
qualify a DA, queue or settlement policy.
