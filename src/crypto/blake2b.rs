//! BLAKE2b hash function
//!
//! Implementation of BLAKE2b as specified in RFC 7693. Used by Argon2 for its
//! variable-length hash H' and by the initial block derivation.

/// BLAKE2b block size in bytes
pub const BLAKE2B_BLOCK_SIZE: usize = 128;

/// BLAKE2b initialization vector (same constants as SHA-512's IV)
const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// Message schedule permutation, used 12 times (2 rounds per entry).
const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// BLAKE2b state
#[derive(Clone)]
pub struct Blake2b {
    h: [u64; 8],
    t: u128,
    buffer: [u8; BLAKE2B_BLOCK_SIZE],
    buffer_len: usize,
    out_len: usize,
}

impl Blake2b {
    /// Create a new BLAKE2b instance producing `out_len` bytes.
    ///
    /// `key` may be empty; when non-empty it is used as the BLAKE2b key
    /// (keyed hashing, as RFC 7693 section 3.3 describes).
    pub fn new(out_len: usize, key: &[u8]) -> Self {
        assert!(out_len > 0 && out_len <= 64, "BLAKE2b output must be 1..=64 bytes");
        assert!(key.len() <= 64, "BLAKE2b key must be at most 64 bytes");

        let mut h = IV;
        // Parameter block: digest length, key length, fanout 1, depth 1.
        h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ (out_len as u64);

        let mut state = Blake2b {
            h,
            t: 0,
            buffer: [0u8; BLAKE2B_BLOCK_SIZE],
            buffer_len: 0,
            out_len,
        };

        if !key.is_empty() {
            let mut block = [0u8; BLAKE2B_BLOCK_SIZE];
            block[..key.len()].copy_from_slice(key);
            state.update(&block);
        }

        state
    }

    /// Feed data into the hash.
    pub fn update(&mut self, data: &[u8]) {
        let mut data = data;

        while !data.is_empty() {
            // Keep at least one byte buffered so finalize can flag the last block.
            if self.buffer_len == BLAKE2B_BLOCK_SIZE {
                self.t += BLAKE2B_BLOCK_SIZE as u128;
                let block = self.buffer;
                self.compress(&block, false);
                self.buffer_len = 0;
            }

            let take = core::cmp::min(BLAKE2B_BLOCK_SIZE - self.buffer_len, data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
        }
    }

    /// Finish the hash and return the digest.
    pub fn finalize(mut self) -> Vec<u8> {
        self.t += self.buffer_len as u128;
        for i in self.buffer_len..BLAKE2B_BLOCK_SIZE {
            self.buffer[i] = 0;
        }
        let block = self.buffer;
        self.compress(&block, true);

        let mut out = Vec::with_capacity(self.out_len);
        for word in self.h.iter() {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.truncate(self.out_len);
        out
    }

    /// The BLAKE2b compression function F.
    fn compress(&mut self, block: &[u8; BLAKE2B_BLOCK_SIZE], last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }

        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);

        v[12] ^= self.t as u64;
        v[13] ^= (self.t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }

        for round in 0..12 {
            let s = &SIGMA[round];
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

/// The BLAKE2b mixing function G.
#[inline]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// Compute a BLAKE2b digest in one call.
pub fn blake2b(out_len: usize, data: &[u8]) -> Vec<u8> {
    let mut h = Blake2b::new(out_len, &[]);
    h.update(data);
    h.finalize()
}

/// Argon2's variable-length hash H' (RFC 9106 section 3.3).
///
/// Produces exactly `out_len` bytes from `input`, using BLAKE2b with the
/// 32-bit little-endian output length prepended.
pub fn blake2b_long(out_len: usize, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);

    if out_len <= 64 {
        let mut h = Blake2b::new(out_len, &[]);
        h.update(&(out_len as u32).to_le_bytes());
        h.update(input);
        return h.finalize();
    }

    // V1 = H^64(LE32(out_len) || input)
    let mut v = {
        let mut h = Blake2b::new(64, &[]);
        h.update(&(out_len as u32).to_le_bytes());
        h.update(input);
        h.finalize()
    };
    // A1..Ar are the first 32 bytes of V1..Vr, with r = ceil(T/32) - 2.
    out.extend_from_slice(&v[..32]);

    let r = (out_len + 31) / 32 - 2;
    for _ in 1..r {
        v = blake2b(64, &v);
        out.extend_from_slice(&v[..32]);
    }

    // Final block: V_{r+1} = H^(T - 32r)(Vr), length T - 32r.
    let last = blake2b(out_len - out.len(), &v);
    out.extend_from_slice(&last);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_encode(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    // RFC 7693 appendix A: BLAKE2b-512 of "abc"
    #[test]
    fn test_blake2b_abc() {
        assert_eq!(
            hex_encode(&blake2b(64, b"abc")),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    // BLAKE2b-512 of the empty string
    #[test]
    fn test_blake2b_empty() {
        assert_eq!(
            hex_encode(&blake2b(64, b"")),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
    }

    #[test]
    fn test_blake2b_incremental() {
        let mut h = Blake2b::new(64, &[]);
        h.update(b"a");
        h.update(b"bc");
        assert_eq!(h.finalize(), blake2b(64, b"abc"));
    }

    #[test]
    fn test_blake2b_block_boundary() {
        // Exercise exactly one full block, and one full block plus a byte.
        for len in [127usize, 128, 129, 255, 256, 257] {
            let data = vec![0x5au8; len];
            let one_shot = blake2b(64, &data);

            let mut h = Blake2b::new(64, &[]);
            for chunk in data.chunks(7) {
                h.update(chunk);
            }
            assert_eq!(h.finalize(), one_shot);
        }
    }

    #[test]
    fn test_blake2b_long_small() {
        let out = blake2b_long(32, b"input");
        assert_eq!(out.len(), 32);
        // For out_len <= 64 this is exactly BLAKE2b(LE32(len) || input).
        let mut h = Blake2b::new(32, &[]);
        h.update(&(32u32).to_le_bytes());
        h.update(b"input");
        assert_eq!(out, h.finalize());
    }

    #[test]
    fn test_blake2b_long_large() {
        for len in [65usize, 96, 128, 1024] {
            let out = blake2b_long(len, b"input");
            assert_eq!(out.len(), len);
        }
    }

    // Argon2 H' vectors, cross-checked against Python's hashlib BLAKE2b.
    #[test]
    fn test_blake2b_long_vectors() {
        assert_eq!(
            hex_encode(&blake2b_long(65, b"input")),
            "09a645c1744ef298cb054ed632aad71d9b8a5ef09c5533305fc5e759a9e6a332\
             bd35390f81c0b2c3269901ad3e102481519439cf2638d102cd6a1f26ea3d336d4b"
        );
        assert_eq!(
            &hex_encode(&blake2b_long(96, b"input"))[..64],
            "6f9b7ca716c1b8f556ce8a6aee635dfaa193e3ca5cff326c889e1e9c2eb04f7d"
        );
        assert_eq!(
            &hex_encode(&blake2b_long(1024, b"input"))[..64],
            "e5a5f03d4f6f69a68cdc8922d512bbd98ea5745a72719834e3fbe83794f1c38b"
        );
    }
}
