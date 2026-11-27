//! ChaCha20 stream cipher
//!
//! Implementation of ChaCha20 as specified in RFC 8439 (obsoleting RFC 7539).
//! Uses a 256-bit key, a 96-bit nonce, and a 32-bit block counter.

use crate::constants::{CHACHA20_BLOCK_SIZE, CHACHA20_KEY_SIZE, CHACHA20_NONCE_SIZE};
use crate::crypto::utils::{little_endian_u32, rotl32, u32_to_little_endian};

/// ChaCha20 state constants ("expand 32-byte k")
const CONSTANTS: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

/// ChaCha20 stream cipher
pub struct ChaCha20 {
    key: [u8; 32],
    nonce: [u8; 12],
    counter: u32,
}

impl ChaCha20 {
    /// Create a new ChaCha20 instance with the counter set to zero.
    ///
    /// # Panics
    ///
    /// Panics if the key is not 32 bytes or the nonce is not 12 bytes.
    pub fn new(key: &[u8], nonce: &[u8]) -> Self {
        assert_eq!(key.len(), CHACHA20_KEY_SIZE, "Key must be 32 bytes");
        assert_eq!(nonce.len(), CHACHA20_NONCE_SIZE, "Nonce must be 12 bytes");

        let mut key_array = [0u8; 32];
        key_array.copy_from_slice(key);

        let mut nonce_array = [0u8; 12];
        nonce_array.copy_from_slice(nonce);

        ChaCha20 {
            key: key_array,
            nonce: nonce_array,
            counter: 0,
        }
    }

    /// Create a new ChaCha20 instance with an explicit initial block counter.
    pub fn with_counter(key: &[u8], nonce: &[u8], counter: u32) -> Self {
        let mut cipher = Self::new(key, nonce);
        cipher.counter = counter;
        cipher
    }

    /// Encrypt or decrypt data in place.
    ///
    /// ChaCha20 is symmetric, so encryption and decryption are identical.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        let mut offset = 0;
        while offset < data.len() {
            let keystream = self.encrypt_block();
            let chunk_len = core::cmp::min(CHACHA20_BLOCK_SIZE, data.len() - offset);

            for i in 0..chunk_len {
                data[offset + i] ^= keystream[i];
            }

            offset += chunk_len;
            self.counter = self.counter.wrapping_add(1);
        }
    }

    /// Generate one 64-byte block of keystream at the current counter.
    pub fn encrypt_block(&self) -> [u8; 64] {
        let mut state = self.initialize_state();
        let initial = state;
        self.quarter_rounds(&mut state);
        for i in 0..16 {
            state[i] = state[i].wrapping_add(initial[i]);
        }
        self.serialize_state(&state)
    }

    /// Return the current block counter.
    pub fn counter(&self) -> u32 {
        self.counter
    }

    /// Seek to a specific block counter.
    pub fn seek(&mut self, block_counter: u32) {
        self.counter = block_counter;
    }

    /// Initialize the ChaCha20 state.
    fn initialize_state(&self) -> [u32; 16] {
        let mut state = [0u32; 16];

        state[0..4].copy_from_slice(&CONSTANTS);

        for i in 0..8 {
            state[4 + i] = little_endian_u32(&self.key[i * 4..i * 4 + 4]);
        }

        state[12] = self.counter;

        for i in 0..3 {
            state[13 + i] = little_endian_u32(&self.nonce[i * 4..i * 4 + 4]);
        }

        state
    }

    /// Run the 20 rounds (10 double rounds) of ChaCha20.
    fn quarter_rounds(&self, state: &mut [u32; 16]) {
        for _ in 0..10 {
            // Column rounds
            quarter_round(state, 0, 4, 8, 12);
            quarter_round(state, 1, 5, 9, 13);
            quarter_round(state, 2, 6, 10, 14);
            quarter_round(state, 3, 7, 11, 15);

            // Diagonal rounds
            quarter_round(state, 0, 5, 10, 15);
            quarter_round(state, 1, 6, 11, 12);
            quarter_round(state, 2, 7, 8, 13);
            quarter_round(state, 3, 4, 9, 14);
        }
    }

    /// Serialize the state to 64 little-endian bytes.
    fn serialize_state(&self, state: &[u32; 16]) -> [u8; 64] {
        let mut out = [0u8; 64];
        for i in 0..16 {
            out[i * 4..i * 4 + 4].copy_from_slice(&u32_to_little_endian(state[i]));
        }
        out
    }
}

/// ChaCha20 quarter round operation (RFC 8439 section 2.1).
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = rotl32(state[d], 16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = rotl32(state[b], 12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = rotl32(state[d], 8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = rotl32(state[b], 7);
}

/// Encrypt data using ChaCha20 with a zero initial counter.
pub fn encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut cipher = ChaCha20::new(key, nonce);
    let mut ciphertext = plaintext.to_vec();
    cipher.apply_keystream(&mut ciphertext);
    ciphertext
}

/// Decrypt data using ChaCha20 (identical to encryption).
pub fn decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    encrypt(key, nonce, ciphertext)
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

    // RFC 8439 section 2.3.2: block function test vector
    #[test]
    fn test_rfc8439_block_vector() {
        let key = hex_decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = hex_decode("000000090000004a00000000");
        let cipher = ChaCha20::with_counter(&key, &nonce, 1);
        let block = cipher.encrypt_block();
        assert_eq!(
            hex_encode(&block),
            "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        );
    }

    // RFC 8439 section 2.4.2: encryption test vector
    #[test]
    fn test_rfc8439_encryption_vector() {
        let key = hex_decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = hex_decode("000000000000004a00000000");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = hex_decode(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42874d",
        );

        let mut cipher = ChaCha20::with_counter(&key, &nonce, 1);
        let mut buf = plaintext.to_vec();
        cipher.apply_keystream(&mut buf);
        assert_eq!(buf, expected);
    }

    #[test]
    fn test_round_trip() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let plaintext = b"Hello, Project 666!";
        let ciphertext = encrypt(&key, &nonce, plaintext);
        assert_eq!(decrypt(&key, &nonce, &ciphertext), plaintext.to_vec());
    }

    #[test]
    fn test_block_alignment() {
        let key = [1u8; 32];
        let nonce = [2u8; 12];
        for len in [0usize, 1, 63, 64, 65, 128, 129, 1000] {
            let plaintext = vec![0xa5u8; len];
            let ciphertext = encrypt(&key, &nonce, &plaintext);
            assert_eq!(decrypt(&key, &nonce, &ciphertext), plaintext);
        }
    }

    #[test]
    fn test_counter_advances_per_block() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let mut cipher = ChaCha20::new(&key, &nonce);
        assert_eq!(cipher.counter(), 0);
        let mut data = vec![0u8; 128];
        cipher.apply_keystream(&mut data);
        assert_eq!(cipher.counter(), 2);
    }

    #[test]
    fn test_partial_block_advances_counter_once() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let mut cipher = ChaCha20::new(&key, &nonce);
        let mut data = vec![0u8; 10];
        cipher.apply_keystream(&mut data);
        assert_eq!(cipher.counter(), 1);
    }

    #[test]
    fn test_keystream_blocks_differ() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let cipher = ChaCha20::new(&key, &nonce);
        let block0 = cipher.encrypt_block();
        let cipher1 = ChaCha20::with_counter(&key, &nonce, 1);
        let block1 = cipher1.encrypt_block();
        assert_ne!(block0, block1);
    }
}
