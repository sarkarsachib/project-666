//! Poly1305 message authentication code
//!
//! Implementation of Poly1305 as specified in RFC 8439 (which obsoletes
//! RFC 7539). Uses five 26-bit limbs in 64-bit words, the layout popularised
//! by poly1305-donna, so intermediate products stay well inside `u128`.

use crate::constants::{POLY1305_KEY_SIZE, POLY1305_TAG_SIZE};

/// Poly1305 MAC context.
pub struct Poly1305 {
    r: [u64; 5],
    h: [u64; 5],
    pad: [u64; 4],
    buffer: [u8; 16],
    buffer_len: usize,
}

impl Poly1305 {
    /// Create a new Poly1305 instance.
    ///
    /// # Arguments
    ///
    /// * `key` - 256-bit one-time key; first 16 bytes are r, last 16 are s
    pub fn new(key: &[u8; POLY1305_KEY_SIZE]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as u64;
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]) as u64;
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]) as u64;
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]) as u64;

        // r in the poly1305-donna 26-bit limb layout, with the RFC 8439 clamp
        // applied by the masks below.
        let r0 = t0 & 0x3ffffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
        let r4 = (t3 >> 8) & 0x00fffff;

        let r = [r0, r1, r2, r3, r4];

        let pad = [
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]) as u64,
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]) as u64,
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]) as u64,
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]) as u64,
        ];

        Poly1305 {
            r,
            h: [0u64; 5],
            pad,
            buffer: [0u8; 16],
            buffer_len: 0,
        }
    }

    /// Feed data into the MAC.
    pub fn update(&mut self, data: &[u8]) {
        let mut data = data;

        if self.buffer_len > 0 {
            let want = 16 - self.buffer_len;
            let take = core::cmp::min(want, data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];

            if self.buffer_len == 16 {
                let block = self.buffer;
                self.process_block(&block, true);
                self.buffer_len = 0;
            }
        }

        while data.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            self.process_block(&block, true);
            data = &data[16..];
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    /// Finish the MAC and return the 16-byte tag.
    pub fn finalize(&mut self) -> [u8; POLY1305_TAG_SIZE] {
        if self.buffer_len > 0 {
            let mut block = [0u8; 16];
            block[..self.buffer_len].copy_from_slice(&self.buffer[..self.buffer_len]);
            block[self.buffer_len] = 1;
            // The padded final block does not carry the 2^128 bit.
            self.process_block(&block, false);
        }

        // Fully carry h.
        let mut h = self.h;
        let mut c = h[1] >> 26;
        h[1] &= 0x3ffffff;
        h[2] += c;
        c = h[2] >> 26;
        h[2] &= 0x3ffffff;
        h[3] += c;
        c = h[3] >> 26;
        h[3] &= 0x3ffffff;
        h[4] += c;
        c = h[4] >> 26;
        h[4] &= 0x3ffffff;
        h[0] += c * 5;
        c = h[0] >> 26;
        h[0] &= 0x3ffffff;
        h[1] += c;

        // Compute h + -p
        let mut g0 = h[0].wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x3ffffff;
        let mut g1 = h[1].wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x3ffffff;
        let mut g2 = h[2].wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x3ffffff;
        let mut g3 = h[3].wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x3ffffff;
        let g4 = h[4].wrapping_add(c).wrapping_sub(1u64 << 26);

        // Select h if h < p, otherwise select g (constant time).
        let mut mask = (g4 >> 63).wrapping_sub(1);
        let g = [g0, g1, g2, g3, g4];
        for i in 0..5 {
            h[i] = (h[i] & !mask) | (g[i] & mask);
        }

        // h = h % 2^128
        let h0 = ((h[0]) | (h[1] << 26)) & 0xffffffff;
        let h1 = ((h[1] >> 6) | (h[2] << 20)) & 0xffffffff;
        let h2 = ((h[2] >> 12) | (h[3] << 14)) & 0xffffffff;
        let h3 = ((h[3] >> 18) | (h[4] << 8)) & 0xffffffff;

        // tag = (h + pad) % 2^128
        let mut f = h0 + self.pad[0];
        let mut tag0 = f as u32;
        f = h1 + self.pad[1] + (f >> 32);
        let tag1 = f as u32;
        f = h2 + self.pad[2] + (f >> 32);
        let tag2 = f as u32;
        f = h3 + self.pad[3] + (f >> 32);
        let tag3 = f as u32;

        let mut tag = [0u8; POLY1305_TAG_SIZE];
        tag[0..4].copy_from_slice(&tag0.to_le_bytes());
        tag[4..8].copy_from_slice(&tag1.to_le_bytes());
        tag[8..12].copy_from_slice(&tag2.to_le_bytes());
        tag[12..16].copy_from_slice(&tag3.to_le_bytes());
        tag
    }

    /// Absorb one 16-byte block into the accumulator.
    ///
    /// `full_block` is true for blocks that came from the message proper,
    /// which carry the implicit 2^128 bit. The padded final block does not.
    fn process_block(&mut self, block: &[u8; 16], full_block: bool) {
        let hibit: u64 = if full_block { 1 << 24 } else { 0 };

        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) as u64;
        let t1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]) as u64;
        let t2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) as u64;
        let t3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) as u64;

        self.h[0] += t0 & 0x3ffffff;
        self.h[1] += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
        self.h[2] += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
        self.h[3] += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
        self.h[4] += (t3 >> 8) | hibit;

        // h *= r mod 2^130 - 5
        let d0 = self.h[0] as u128 * self.r[0] as u128
            + self.h[1] as u128 * (5 * self.r[4]) as u128
            + self.h[2] as u128 * (5 * self.r[3]) as u128
            + self.h[3] as u128 * (5 * self.r[2]) as u128
            + self.h[4] as u128 * (5 * self.r[1]) as u128;
        let mut d1 = self.h[0] as u128 * self.r[1] as u128
            + self.h[1] as u128 * self.r[0] as u128
            + self.h[2] as u128 * (5 * self.r[4]) as u128
            + self.h[3] as u128 * (5 * self.r[3]) as u128
            + self.h[4] as u128 * (5 * self.r[2]) as u128;
        let mut d2 = self.h[0] as u128 * self.r[2] as u128
            + self.h[1] as u128 * self.r[1] as u128
            + self.h[2] as u128 * self.r[0] as u128
            + self.h[3] as u128 * (5 * self.r[4]) as u128
            + self.h[4] as u128 * (5 * self.r[3]) as u128;
        let mut d3 = self.h[0] as u128 * self.r[3] as u128
            + self.h[1] as u128 * self.r[2] as u128
            + self.h[2] as u128 * self.r[1] as u128
            + self.h[3] as u128 * self.r[0] as u128
            + self.h[4] as u128 * (5 * self.r[4]) as u128;
        let mut d4 = self.h[0] as u128 * self.r[4] as u128
            + self.h[1] as u128 * self.r[3] as u128
            + self.h[2] as u128 * self.r[2] as u128
            + self.h[3] as u128 * self.r[1] as u128
            + self.h[4] as u128 * self.r[0] as u128;

        // Carry propagation.
        let mut c = (d0 >> 26) as u128;
        self.h[0] = (d0 as u64) & 0x3ffffff;
        d1 += c;
        c = d1 >> 26;
        self.h[1] = (d1 as u64) & 0x3ffffff;
        d2 += c;
        c = d2 >> 26;
        self.h[2] = (d2 as u64) & 0x3ffffff;
        d3 += c;
        c = d3 >> 26;
        self.h[3] = (d3 as u64) & 0x3ffffff;
        d4 += c;
        c = d4 >> 26;
        self.h[4] = (d4 as u64) & 0x3ffffff;
        self.h[0] += (c as u64) * 5;
        c = (self.h[0] >> 26) as u128;
        self.h[0] &= 0x3ffffff;
        self.h[1] += c as u64;
    }
}

/// Compute a Poly1305 tag in one call.
pub fn tag(key: &[u8; POLY1305_KEY_SIZE], data: &[u8]) -> [u8; POLY1305_TAG_SIZE] {
    let mut mac = Poly1305::new(key);
    mac.update(data);
    mac.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex_encode(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    // RFC 8439 section 2.5.2
    #[test]
    fn test_rfc8439_vector_1() {
        let key: [u8; 32] =
            hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .try_into()
                .unwrap();
        let data = hex_decode("43727970746f6772617068696320466f72756d2052657365617263682047726f7570");
        assert_eq!(hex_encode(&tag(&key, &data)), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    // RFC 8439 appendix A.3, test vector #1: all-zero key and message
    #[test]
    fn test_rfc8439_zero_key() {
        let key = [0u8; 32];
        let data = [0u8; 64];
        assert_eq!(
            hex_encode(&tag(&key, &data)),
            "00000000000000000000000000000000"
        );
    }

    // RFC 8439 appendix A.3, test vector #2: r = 0, s nonzero
    #[test]
    fn test_rfc8439_r_zero() {
        let mut key = [0u8; 32];
        key[16..32].copy_from_slice(&hex_decode("36e5f6b5c5e06070f0efca96227a863e"));
        let data = hex_decode(
            "416e79207375626d697373696f6e20746f20746865204945544620696e74656e6465642062792074686520436f6e7472696275746f7220666f72207075626c69636174696f6e20617320616c6c206f722070617274206f6620616e204945544620496e7465726e65742d4472616674206f722052464320616e6420616e792073746174656d656e74206d6164652077697468696e2074686520636f6e74657874206f6620616e204945544620616374697669747920697320636f6e7369646572656420616e20224945544620436f6e747269627574696f6e222e20537563682073746174656d656e747320696e636c756465206f72616c2073746174656d656e747320696e20494554462073657373696f6e732c2061732077656c6c206173207772697474656e20616e6420656c656374726f6e696320636f6d6d756e69636174696f6e73206d61646520617420616e792074696d65206f7220706c6163652c207768696368206172652061646472657373656420746f",
        );
        assert_eq!(
            hex_encode(&tag(&key, &data)),
            "36e5f6b5c5e06070f0efca96227a863e"
        );
    }

    // RFC 8439 appendix A.3, test vector #3
    #[test]
    fn test_rfc8439_vector_3() {
        let key: [u8; 32] =
            hex_decode("36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000")
                .try_into()
                .unwrap();
        let data = hex_decode(
            "416e79207375626d697373696f6e20746f20746865204945544620696e74656e6465642062792074686520436f6e7472696275746f7220666f72207075626c69636174696f6e20617320616c6c206f722070617274206f6620616e204945544620496e7465726e65742d4472616674206f722052464320616e6420616e792073746174656d656e74206d6164652077697468696e2074686520636f6e74657874206f6620616e204945544620616374697669747920697320636f6e7369646572656420616e20224945544620436f6e747269627574696f6e222e20537563682073746174656d656e747320696e636c756465206f72616c2073746174656d656e747320696e20494554462073657373696f6e732c2061732077656c6c206173207772697474656e20616e6420656c656374726f6e696320636f6d6d756e69636174696f6e73206d61646520617420616e792074696d65206f7220706c6163652c207768696368206172652061646472657373656420746f",
        );
        assert_eq!(
            hex_encode(&tag(&key, &data)),
            "f3477e7cd95417af89a6b8794c310cf0"
        );
    }

    // RFC 8439 appendix A.3, test vector #11: 5*H+L reduction edge case
    #[test]
    fn test_rfc8439_vector_11() {
        let key: [u8; 32] =
            hex_decode("0100000000000000000000000000000000000000000000000000000000000000")
                .try_into()
                .unwrap();
        let data = hex_decode("fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000");
        assert_eq!(
            hex_encode(&tag(&key, &data)),
            "05000000000000000000000000000000"
        );
    }

    #[test]
    fn test_incremental() {
        let mut key = [0u8; 32];
        key[0] = 0x85;

        let mut mac = Poly1305::new(&key);
        mac.update(b"Hello, ");
        mac.update(b"World!");
        assert_eq!(mac.finalize(), tag(&key, b"Hello, World!"));
    }

    #[test]
    fn test_byte_by_byte_matches_oneshot() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let data: Vec<u8> = (0..75u8).collect();

        let mut mac = Poly1305::new(&key);
        for byte in &data {
            mac.update(&[*byte]);
        }
        assert_eq!(mac.finalize(), tag(&key, &data));
    }

    #[test]
    fn test_empty_message() {
        let key = [0u8; 32];
        assert_eq!(tag(&key, b""), [0u8; 16]);
    }
}
