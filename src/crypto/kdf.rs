//! Key Derivation Functions
//!
//! HKDF (RFC 5869) built on HMAC-SHA256. The extract-and-expand structure is
//! shared with `crypto::hmac`, so the outputs here match the RFC test vectors.

use crate::constants::HASH_SIZE;
use crate::crypto::hmac::{hkdf_expand, hkdf_extract};

/// Derive a key from input key material.
///
/// This is HKDF (RFC 5869) with SHA-256.
///
/// # Arguments
///
/// * `salt` - Optional salt (empty means a zero salt)
/// * `ikm` - Input key material
/// * `info` - Context/application-specific information
/// * `output_len` - Desired output length in bytes
///
/// # Returns
///
/// Derived key material
///
/// # Panics
///
/// Panics if `output_len` exceeds 255 * 32 bytes.
pub fn derive_key(salt: &[u8], ikm: &[u8], info: &[u8], output_len: usize) -> Vec<u8> {
    let prk = hkdf_extract(salt, ikm);
    hkdf_expand(&prk, info, output_len).expect("HKDF output length exceeds 255 * HashLen")
}

/// Derive multiple keys in sequence.
///
/// Each key uses `info || index`, so the keys are independent.
pub fn derive_keys(salt: &[u8], ikm: &[u8], info: &[u8], count: usize) -> Vec<Vec<u8>> {
    let mut keys = Vec::with_capacity(count);

    for i in 0..count {
        let mut info_with_index = info.to_vec();
        info_with_index.push(i as u8);

        let key = derive_key(salt, ikm, &info_with_index, HASH_SIZE);
        keys.push(key);
    }

    keys
}

/// Derive keys with different context strings.
pub fn derive_keys_with_contexts(
    salt: &[u8],
    ikm: &[u8],
    contexts: &[&[u8]],
) -> Vec<Vec<u8>> {
    contexts
        .iter()
        .map(|context| derive_key(salt, ikm, context, HASH_SIZE))
        .collect()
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

    // RFC 5869 test case 1
    #[test]
    fn test_hkdf_vector_1() {
        let ikm = hex_decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex_decode("000102030405060708090a0b0c");
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9");
        let expected = hex_decode(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865",
        );
        assert_eq!(derive_key(&salt, &ikm, &info, 42), expected);
    }

    // RFC 5869 test case 2
    #[test]
    fn test_hkdf_vector_2() {
        let ikm = hex_decode(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
             404142434445464748494a4b4c4d4e4f",
        );
        let salt = hex_decode(
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
             808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
             a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        );
        let info = hex_decode(
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
             d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef\
             f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        );
        let expected = hex_decode(
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
             59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
             cc30c58179ec3e87c14c01d5c1f3434f1d87",
        );
        assert_eq!(derive_key(&salt, &ikm, &info, 82), expected);
    }

    // RFC 5869 test case 3
    #[test]
    fn test_hkdf_vector_3() {
        let ikm = hex_decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let expected = hex_decode(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8",
        );
        assert_eq!(derive_key(&[], &ikm, &[], 42), expected);
    }

    #[test]
    fn test_deterministic() {
        let result1 = derive_key(b"salt", b"ikm", b"context", 32);
        let result2 = derive_key(b"salt", b"ikm", b"context", 32);
        assert_eq!(result1, result2);
    }

    #[test]
    fn test_different_salt() {
        assert_ne!(
            derive_key(b"salt1", b"ikm", b"context", 32),
            derive_key(b"salt2", b"ikm", b"context", 32)
        );
    }

    #[test]
    fn test_different_info() {
        assert_ne!(
            derive_key(b"salt", b"ikm", b"context1", 32),
            derive_key(b"salt", b"ikm", b"context2", 32)
        );
    }

    #[test]
    fn test_derive_multiple_keys() {
        let keys = derive_keys(b"salt", b"ikm", b"key", 5);
        assert_eq!(keys.len(), 5);
        for key in &keys {
            assert_eq!(key.len(), 32);
        }
        for i in 0..keys.len() {
            for j in (i + 1)..keys.len() {
                assert_ne!(keys[i], keys[j]);
            }
        }
    }

    #[test]
    fn test_derive_keys_with_contexts() {
        let contexts: Vec<&[u8]> = vec![b"encryption", b"authentication", b"signing"];
        let keys = derive_keys_with_contexts(b"salt", b"ikm", &contexts);
        assert_eq!(keys.len(), 3);
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[1], keys[2]);
        assert_ne!(keys[0], keys[2]);
    }

    #[test]
    fn test_output_length() {
        for len in [1, 16, 32, 48, 64, 100] {
            assert_eq!(derive_key(b"salt", b"ikm", b"context", len).len(), len);
        }
    }

    #[test]
    fn test_prefix_property() {
        // Shorter outputs are prefixes of longer ones, as HKDF requires.
        let short = derive_key(b"salt", b"ikm", b"ctx", 32);
        let long = derive_key(b"salt", b"ikm", b"ctx", 64);
        assert_eq!(short, long[..32]);
    }
}
