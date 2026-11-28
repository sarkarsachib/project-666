//! ChaCha20-Poly1305 Authenticated Encryption with Associated Data (AEAD)
//!
//! Implementation of the AEAD_CHACHA20_POLY1305 construction from RFC 8439
//! section 2.8. A one-time Poly1305 key is taken from block 0 of the
//! ChaCha20 keystream and the message is encrypted starting at block 1.

use crate::constants::{KEY_SIZE, NONCE_SIZE, POLY1305_TAG_SIZE};
use crate::crypto::chacha20::ChaCha20;
use crate::crypto::poly1305::Poly1305;
use crate::crypto::utils::{constant_time_compare, u64_to_little_endian};
use std::fmt;

/// AEAD encryption/decryption errors
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AeadError {
    /// Invalid tag length
    InvalidTagLength,
    /// Authentication failed (tag verification failed)
    AuthenticationFailed,
    /// Invalid input length
    InvalidInput,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AeadError::InvalidTagLength => write!(f, "Invalid tag length"),
            AeadError::AuthenticationFailed => write!(f, "Authentication failed"),
            AeadError::InvalidInput => write!(f, "Invalid input length"),
        }
    }
}

impl std::error::Error for AeadError {}

/// Derive the one-time Poly1305 key from block 0 of the ChaCha20 keystream.
fn poly1305_key(key: &[u8; KEY_SIZE], nonce: &[u8; NONCE_SIZE]) -> [u8; 32] {
    let cipher = ChaCha20::with_counter(key, nonce, 0);
    let block = cipher.encrypt_block();
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block[..32]);
    poly_key
}

/// Build the Poly1305 input for AEAD: AAD, pad, ciphertext, pad, lengths.
fn build_mac_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;

    let mut input = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    input.extend_from_slice(aad);
    input.extend(std::iter::repeat(0u8).take(aad_pad));
    input.extend_from_slice(ciphertext);
    input.extend(std::iter::repeat(0u8).take(ct_pad));
    input.extend_from_slice(&u64_to_little_endian(aad.len() as u64));
    input.extend_from_slice(&u64_to_little_endian(ciphertext.len() as u64));
    input
}

/// Compute the Poly1305 tag over AAD and ciphertext.
fn compute_tag(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; POLY1305_TAG_SIZE] {
    let poly_key = poly1305_key(key, nonce);
    let mut mac = Poly1305::new(&poly_key);
    let input = build_mac_input(aad, ciphertext);
    mac.update(&input);
    mac.finalize()
}

/// Encrypt data using ChaCha20-Poly1305 AEAD.
///
/// # Arguments
///
/// * `key` - 256-bit key (32 bytes)
/// * `nonce` - 96-bit nonce (12 bytes)
/// * `aad` - Additional authenticated data (can be empty)
/// * `plaintext` - Data to encrypt
///
/// # Returns
///
/// Tuple of (ciphertext, 16-byte tag)
pub fn encrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; POLY1305_TAG_SIZE]) {
    // Encrypt with the counter starting at 1, as RFC 8439 requires.
    let mut cipher = ChaCha20::with_counter(key, nonce, 1);
    let mut ciphertext = plaintext.to_vec();
    cipher.apply_keystream(&mut ciphertext);

    let tag = compute_tag(key, nonce, aad, &ciphertext);
    (ciphertext, tag)
}

/// Decrypt data using ChaCha20-Poly1305 AEAD.
///
/// # Errors
///
/// Returns `AeadError::AuthenticationFailed` when the tag does not match.
/// The plaintext is never returned in that case.
pub fn decrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; POLY1305_TAG_SIZE],
) -> Result<Vec<u8>, AeadError> {
    let expected_tag = compute_tag(key, nonce, aad, ciphertext);
    if !constant_time_compare(&expected_tag, tag) {
        return Err(AeadError::AuthenticationFailed);
    }

    let mut cipher = ChaCha20::with_counter(key, nonce, 1);
    let mut plaintext = ciphertext.to_vec();
    cipher.apply_keystream(&mut plaintext);
    Ok(plaintext)
}

/// ChaCha20-Poly1305 AEAD cipher context
pub struct AeadCipher {
    key: [u8; KEY_SIZE],
    nonce: [u8; NONCE_SIZE],
}

impl AeadCipher {
    /// Create a new AEAD cipher context.
    pub fn new(key: &[u8; KEY_SIZE], nonce: &[u8; NONCE_SIZE]) -> Self {
        AeadCipher {
            key: *key,
            nonce: *nonce,
        }
    }

    /// Encrypt in place, returning the authentication tag.
    pub fn encrypt_in_place(&self, aad: &[u8], plaintext: &mut [u8]) -> [u8; POLY1305_TAG_SIZE] {
        let (ciphertext, tag) = encrypt(&self.key, &self.nonce, aad, plaintext);
        plaintext.copy_from_slice(&ciphertext);
        tag
    }

    /// Decrypt in place, verifying the tag first.
    pub fn decrypt_in_place(
        &self,
        aad: &[u8],
        ciphertext: &mut [u8],
        tag: &[u8; POLY1305_TAG_SIZE],
    ) -> Result<(), AeadError> {
        let plaintext = decrypt(&self.key, &self.nonce, aad, ciphertext, tag)?;
        ciphertext.copy_from_slice(&plaintext);
        Ok(())
    }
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

    // RFC 8439 section 2.8.2
    #[test]
    fn test_rfc8439_aead_encrypt() {
        let key: [u8; 32] =
            hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("070000004041424344454647").try_into().unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let expected_ciphertext = hex_decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        );

        let (ciphertext, tag) = encrypt(&key, &nonce, &aad, plaintext);
        assert_eq!(ciphertext, expected_ciphertext);
        assert_eq!(hex_encode(&tag), "1ae10b594f09e26a7e902ecbd0600691");

        let decrypted = decrypt(&key, &nonce, &aad, &ciphertext, &tag).unwrap();
        assert_eq!(decrypted, plaintext.to_vec());
    }

    // RFC 8439 appendix A.5
    #[test]
    fn test_rfc8439_aead_decrypt_vector() {
        let key: [u8; 32] =
            hex_decode("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("000000000102030405060708").try_into().unwrap();
        let aad = hex_decode("f33388860000000000004e91");
        let ciphertext = hex_decode(
            "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2\
             4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf\
             332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855\
             9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4\
             b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e\
             af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a\
             0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10\
             49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29\
             a6ad5cb4022b02709b",
        );
        let tag: [u8; 16] = hex_decode("eead9d67890cbb22392336fea1851f38")
            .try_into()
            .unwrap();

        let plaintext = decrypt(&key, &nonce, &aad, &ciphertext, &tag).unwrap();
        assert_eq!(
            hex_encode(&plaintext),
            "496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f722061206d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c207265706c616365642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e792074696d652e20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d447261667473206173207265666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67726573732e2fe2809d"
        );
    }

    #[test]
    fn test_round_trip_various_lengths() {
        let key = [3u8; 32];
        let nonce = [4u8; 12];
        for aad_len in [0usize, 1, 15, 16, 17, 33] {
            for msg_len in [0usize, 1, 15, 16, 17, 63, 64, 65, 200] {
                let aad = vec![0xaa; aad_len];
                let plaintext = vec![0x55; msg_len];
                let (ct, tag) = encrypt(&key, &nonce, &aad, &plaintext);
                assert_eq!(ct.len(), plaintext.len());
                let pt = decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
                assert_eq!(pt, plaintext);
            }
        }
    }

    #[test]
    fn test_tampered_ciphertext_fails() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let aad = b"aad";
        let plaintext = b"secret payload";

        let (mut ciphertext, tag) = encrypt(&key, &nonce, aad, plaintext);
        ciphertext[0] ^= 0x01;

        assert_eq!(
            decrypt(&key, &nonce, aad, &ciphertext, &tag),
            Err(AeadError::AuthenticationFailed)
        );
    }

    #[test]
    fn test_tampered_tag_fails() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let (ciphertext, mut tag) = encrypt(&key, &nonce, &[], b"payload");
        tag[0] ^= 0x80;
        assert_eq!(
            decrypt(&key, &nonce, &[], &ciphertext, &tag),
            Err(AeadError::AuthenticationFailed)
        );
    }

    #[test]
    fn test_tampered_aad_fails() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let aad = b"Additional data";
        let (ciphertext, tag) = encrypt(&key, &nonce, aad, b"Hello, World!");

        assert_eq!(
            decrypt(&key, &nonce, b"Additional datX", &ciphertext, &tag),
            Err(AeadError::AuthenticationFailed)
        );
    }

    #[test]
    fn test_wrong_key_fails() {
        let key = [0u8; 32];
        let wrong = [1u8; 32];
        let nonce = [0u8; 12];
        let (ciphertext, tag) = encrypt(&key, &nonce, &[], b"payload");
        assert_eq!(
            decrypt(&wrong, &nonce, &[], &ciphertext, &tag),
            Err(AeadError::AuthenticationFailed)
        );
    }

    #[test]
    fn test_in_place_operations() {
        let key = [9u8; 32];
        let nonce = [8u8; 12];
        let aad = b"AAD";
        let mut data = b"Plaintext data".to_vec();

        let cipher = AeadCipher::new(&key, &nonce);
        let tag = cipher.encrypt_in_place(aad, &mut data);

        cipher.decrypt_in_place(aad, &mut data, &tag).unwrap();
        assert_eq!(data.as_slice(), b"Plaintext data");
    }
}
