# SPDX-License-Identifier: AGPL-3.0-or-later
# /// script
# dependencies = ["xxhash==3.6.0"]
# ///
import xxhash, hashlib
p=lambda x:b"".join(xxhash.xxh64(x,seed=i).intdigest().to_bytes(8,"little") for i in range(2))
a=bytes([1])*20
print((p(b"HashedAccounts")+p(b"EvmAliases")+hashlib.blake2b(a,digest_size=16).digest()+a).hex())
