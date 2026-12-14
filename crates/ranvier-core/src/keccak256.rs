//! Keccak-256 (the pre-standard padding used by Ethereum).
//!
//! Ethereum's `keccak256` is the original Keccak submission: the sponge uses a
//! `0x01` domain separator and a `0x80` final bit, not the `0x06` of
//! FIPS-202 SHA3-256. The EIP-712 typed-action digests in [`crate::eip712`]
//! depend on this exact padding, so it is implemented here without third party
//! dependencies and pinned against the published vectors in the unit tests.

const ROUNDS: usize = 24;

const ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const RC: [u64; ROUNDS] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const RATE: usize = 136;

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in RC.iter().take(ROUNDS) {
        // Theta.
        let mut c = [0u64; 5];
        for (i, lane) in c.iter_mut().enumerate() {
            *lane = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
        }
        for (i, lane) in c.iter().enumerate() {
            let d = c[(i + 4) % 5] ^ c[(i + 1) % 5].rotate_left(1);
            for row in 0..5 {
                state[row * 5 + i] ^= d;
            }
            let _ = lane;
        }

        // Rho and pi.
        let mut carried = state[1];
        for i in 0..24 {
            let target = PILN[i];
            let saved = state[target];
            state[target] = carried.rotate_left(ROTC[i]);
            carried = saved;
        }

        // Chi.
        for row in 0..5 {
            let mut lanes = [0u64; 5];
            for i in 0..5 {
                lanes[i] = state[row * 5 + i];
            }
            for i in 0..5 {
                state[row * 5 + i] ^= !lanes[(i + 1) % 5] & lanes[(i + 2) % 5];
            }
        }

        // Iota.
        state[0] ^= rc;
    }
}

fn absorb(state: &mut [u64; 25], block: &[u8]) {
    debug_assert_eq!(block.len(), RATE);
    for (lane, chunk) in state.iter_mut().take(RATE / 8).zip(block.chunks_exact(8)) {
        *lane ^= u64::from_le_bytes(chunk.try_into().expect("eight byte lane"));
    }
    keccak_f1600(state);
}

/// Incremental Keccak-256 sponge.
pub struct Keccak256 {
    state: [u64; 25],
    buffer: [u8; RATE],
    buffered: usize,
}

impl Default for Keccak256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Keccak256 {
    pub fn new() -> Self {
        Self {
            state: [0u64; 25],
            buffer: [0u8; RATE],
            buffered: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buffered > 0 {
            let take = std::cmp::min(RATE - self.buffered, data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < RATE {
                return;
            }
            let block = self.buffer;
            absorb(&mut self.state, &block);
            self.buffered = 0;
        }
        while data.len() >= RATE {
            absorb(&mut self.state, &data[..RATE]);
            data = &data[RATE..];
        }
        self.buffer[..data.len()].copy_from_slice(data);
        self.buffered = data.len();
    }

    /// Finish the sponge with Ethereum's Keccak padding and return 32 bytes.
    pub fn finalize(mut self) -> [u8; 32] {
        let mut block = [0u8; RATE];
        block[..self.buffered].copy_from_slice(&self.buffer[..self.buffered]);
        block[self.buffered] = 0x01;
        block[RATE - 1] |= 0x80;
        absorb(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (chunk, lane) in out.chunks_exact_mut(8).zip(self.state.iter()) {
            chunk.copy_from_slice(&lane.to_le_bytes());
        }
        out
    }
}

/// One-shot Keccak-256.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Keccak-256 of the empty input, the canonical sanity vector.
pub const EMPTY_HASH: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn empty_input_matches_the_published_vector() {
        assert_eq!(keccak256(b""), EMPTY_HASH);
        assert_eq!(
            hex(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn abc_matches_the_published_vector() {
        assert_eq!(
            hex(&keccak256(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }

    #[test]
    fn long_and_chunked_inputs_agree() {
        let data = vec![0x61u8; 1000];
        let one_shot = keccak256(&data);
        let mut chunked = Keccak256::new();
        for part in data.chunks(7) {
            chunked.update(part);
        }
        assert_eq!(chunked.finalize(), one_shot);
        assert_eq!(
            hex(&one_shot),
            "b6a4ac1f51884d71f30fa397a5e155de3099e11fc0edef5d08b646e621e19de9"
        );
    }

    #[test]
    fn rate_boundaries_are_padded_correctly() {
        for len in [0usize, 1, 135, 136, 137, 271, 272, 273] {
            let data = vec![0x5au8; len];
            let direct = keccak256(&data);
            let mut streamed = Keccak256::new();
            streamed.update(&data[..len / 2]);
            streamed.update(&data[len / 2..]);
            assert_eq!(direct, streamed.finalize(), "length {len}");
        }
    }

    #[test]
    fn distinct_inputs_differ() {
        assert_ne!(keccak256(b"a"), keccak256(b"b"));
        assert_ne!(keccak256(&[0u8; 32]), keccak256(&[1u8; 32]));
    }
}
