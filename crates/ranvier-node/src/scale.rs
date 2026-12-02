//! SCALE codec primitives.
//!
//! Substrate encodes every extrinsic call argument, every storage key, and every
//! signing payload with the SCALE codec. The node writes those bytes directly
//! instead of linking a Substrate client, so the encoding rules that matter for
//! weight submission and native commitments live here in one audited place.
//!
//! Implemented here:
//!
//! * little endian fixed width unsigned integers,
//! * the compact integer forms (single byte, two byte, four byte, and big integer),
//! * length prefixed byte strings and vectors,
//! * fixed size 32 byte hashes,
//! * the one byte enum variant tag that precedes enum payloads.
//!
//! The module also carries a small decoder so tests can prove round trips instead
//! of asserting against hard coded byte strings only.

/// Little endian, self describing integer encoding used for lengths, nonces, and
/// compact balance style fields.
pub fn compact_u64(value: u64) -> Vec<u8> {
    if value < 1 << 6 {
        vec![(value as u8) << 2]
    } else if value < 1 << 14 {
        let encoded = ((value as u16) << 2) | 0b01;
        encoded.to_le_bytes().to_vec()
    } else if value < 1 << 30 {
        let encoded = ((value as u32) << 2) | 0b10;
        encoded.to_le_bytes().to_vec()
    } else {
        let bytes = value.to_le_bytes();
        let mut out = Vec::with_capacity(9);
        let length = bytes
            .iter()
            .rposition(|byte| *byte != 0)
            .map(|position| position + 1)
            .unwrap_or(0);
        let header = (((length - 4) as u8) << 2) | 0b11;
        out.push(header);
        out.extend_from_slice(&bytes[..length]);
        out
    }
}

/// Compact encoding for a length, matching `Compact<u32>` in the runtime.
pub fn compact_len(length: usize) -> Vec<u8> {
    compact_u64(length as u64)
}

/// A byte string as the runtime sees a `Vec<u8>`: a compact length then the bytes.
pub fn bytes(value: &[u8]) -> Vec<u8> {
    let mut out = compact_len(value.len());
    out.extend_from_slice(value);
    out
}

/// A `Vec<u16>` with a compact length.
pub fn u16_vec(values: &[u16]) -> Vec<u8> {
    let mut out = compact_len(values.len());
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

/// A `Vec<Vec<u16>>` used by the batch weight calls.
pub fn u16_matrix(rows: &[Vec<u16>]) -> Vec<u8> {
    let mut out = compact_len(rows.len());
    for row in rows {
        out.extend_from_slice(&u16_vec(row));
    }
    out
}

/// A `Vec<u8>` used for commitment fields, with the same layout as [`bytes`].
pub fn byte_vec(value: &[u8]) -> Vec<u8> {
    bytes(value)
}

/// A minimal SCALE encoder for tests and for call construction.
#[derive(Debug, Default, Clone)]
pub struct Encoder {
    out: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { out: Vec::new() }
    }

    pub fn u8(mut self, value: u8) -> Self {
        self.out.push(value);
        self
    }

    pub fn u16(mut self, value: u16) -> Self {
        self.out.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u32(mut self, value: u32) -> Self {
        self.out.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn u64(mut self, value: u64) -> Self {
        self.out.extend_from_slice(&value.to_le_bytes());
        self
    }

    pub fn compact(mut self, value: u64) -> Self {
        self.out.extend_from_slice(&compact_u64(value));
        self
    }

    pub fn raw(mut self, value: &[u8]) -> Self {
        self.out.extend_from_slice(value);
        self
    }

    pub fn byte_string(mut self, value: &[u8]) -> Self {
        self.out.extend_from_slice(&bytes(value));
        self
    }

    pub fn hash(mut self, value: &[u8; 32]) -> Self {
        self.out.extend_from_slice(value);
        self
    }

    pub fn u16_list(mut self, values: &[u16]) -> Self {
        self.out.extend_from_slice(&u16_vec(values));
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.out
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.out
    }
}

/// A minimal SCALE decoder used by the tests and by the offline transport.
#[derive(Debug, Clone)]
pub struct Decoder<'a> {
    input: &'a [u8],
    position: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError {
    pub message: String,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for DecodeError {}

impl DecodeError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

pub type DecodeResult<T> = Result<T, DecodeError>;

impl<'a> Decoder<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    pub fn position(&self) -> usize {
        self.position
    }

    pub fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.position)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn take(&mut self, length: usize) -> DecodeResult<&'a [u8]> {
        if self.remaining() < length {
            return Err(DecodeError::new(format!(
                "scale: asked for {} bytes with {} remaining",
                length,
                self.remaining()
            )));
        }
        let slice = &self.input[self.position..self.position + length];
        self.position += length;
        Ok(slice)
    }

    pub fn u8(&mut self) -> DecodeResult<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> DecodeResult<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub fn u32(&mut self) -> DecodeResult<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn u64(&mut self) -> DecodeResult<u64> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(array))
    }

    pub fn hash(&mut self) -> DecodeResult<[u8; 32]> {
        let bytes = self.take(32)?;
        let mut array = [0u8; 32];
        array.copy_from_slice(bytes);
        Ok(array)
    }

    pub fn compact(&mut self) -> DecodeResult<u64> {
        let first = self.u8()?;
        match first & 0b11 {
            0b00 => Ok((first >> 2) as u64),
            0b01 => {
                let second = self.u8()?;
                let value = u16::from_le_bytes([first, second]) >> 2;
                Ok(value as u64)
            }
            0b10 => {
                let rest = self.take(3)?;
                let value = u32::from_le_bytes([first, rest[0], rest[1], rest[2]]) >> 2;
                Ok(value as u64)
            }
            _ => {
                let length = (first >> 2) as usize + 4;
                let bytes = self.take(length)?;
                let mut array = [0u8; 8];
                array[..length].copy_from_slice(bytes);
                Ok(u64::from_le_bytes(array))
            }
        }
    }

    pub fn byte_string(&mut self) -> DecodeResult<Vec<u8>> {
        let length = self.compact()? as usize;
        Ok(self.take(length)?.to_vec())
    }

    pub fn u16_list(&mut self) -> DecodeResult<Vec<u16>> {
        let length = self.compact()? as usize;
        let mut values = Vec::with_capacity(length);
        for _ in 0..length {
            values.push(self.u16()?);
        }
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_integers_match_the_reference_vectors() {
        assert_eq!(compact_u64(0), vec![0x00]);
        assert_eq!(compact_u64(1), vec![0x04]);
        assert_eq!(compact_u64(63), vec![0xfc]);
        assert_eq!(compact_u64(64), vec![0x01, 0x01]);
        assert_eq!(compact_u64(16_383), vec![0xfd, 0xff]);
        assert_eq!(compact_u64(16_384), vec![0x02, 0x00, 0x01, 0x00]);
        assert_eq!(compact_u64(1_073_741_823), vec![0xfe, 0xff, 0xff, 0xff]);
        assert_eq!(
            compact_u64(1_073_741_824),
            vec![0x03, 0x00, 0x00, 0x00, 0x40]
        );
    }

    #[test]
    fn compact_round_trips_every_boundary() {
        for value in [
            0u64,
            1,
            62,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            u32::MAX as u64,
        ] {
            let encoded = compact_u64(value);
            let mut decoder = Decoder::new(&encoded);
            assert_eq!(decoder.compact().unwrap(), value, "value {}", value);
            assert!(decoder.is_empty());
        }
    }

    #[test]
    fn vectors_prefix_the_length() {
        assert_eq!(u16_vec(&[]), vec![0x00]);
        assert_eq!(u16_vec(&[7, 258]), vec![0x08, 0x07, 0x00, 0x02, 0x01]);
        assert_eq!(bytes(b"abc"), vec![0x0c, b'a', b'b', b'c']);
    }

    #[test]
    fn decoder_rejects_a_truncated_input() {
        let mut decoder = Decoder::new(&[0x08, 0x07]);
        assert!(decoder.u16_list().is_err());
    }

    #[test]
    fn encoder_builds_the_same_layout_as_the_helpers() {
        let encoded = Encoder::new().u16(1).u16_list(&[2, 3]).u64(9).finish();
        assert_eq!(encoded[..2], [0x01, 0x00]);
        assert_eq!(encoded[2], 0x08);
        assert_eq!(encoded[3..7], [0x02, 0x00, 0x03, 0x00]);
        assert_eq!(encoded[7..15], 9u64.to_le_bytes());
    }
}
