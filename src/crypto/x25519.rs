//! X25519 elliptic curve Diffie-Hellman
//!
//! Implementation of X25519 as specified in RFC 7748. The Montgomery ladder
//! below follows the pseudocode from section 5 of that document and uses the
//! shared 2^255 - 19 field arithmetic in `field25519`.

use crate::crypto::field25519::{
    add, cswap, from_bytes, invert, is_zero, mul, mul_small, square, sub, to_bytes, Fe, FE_ONE,
};

/// The Curve25519 base point (u = 9).
const BASE_POINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

/// Clamp a scalar as required by RFC 7748 section 5.
fn clamp_scalar(bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *bytes;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// The X25519 function: multiply the u-coordinate `u` by `scalar`.
///
/// Implements the constant-time Montgomery ladder from RFC 7748.
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let k = clamp_scalar(scalar);

    // Decode u, masking the top bit as the RFC requires.
    let mut u_bytes = *u;
    u_bytes[31] &= 127;
    let x1 = from_bytes(&u_bytes);

    let mut x2 = FE_ONE;
    let mut z2 = [0u64; 5];
    let mut x3 = x1;
    let mut z3 = FE_ONE;
    let mut swap: u64 = 0;

    // 121665 = (A - 2) / 4
    const A24: u64 = 121665;

    for t in (0..255).rev() {
        let k_t = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= k_t;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = k_t;

        let a = add(&x2, &z2);
        let aa = square(&a);
        let b = sub(&x2, &z2);
        let bb = square(&b);
        let e = sub(&aa, &bb);
        let c = add(&x3, &z3);
        let d = sub(&x3, &z3);
        let da = mul(&d, &a);
        let cb = mul(&c, &b);
        let sum = add(&da, &cb);
        let diff = sub(&da, &cb);
        x3 = square(&sum);
        z3 = mul(&x1, &square(&diff));
        x2 = mul(&aa, &bb);
        z2 = mul(&e, &add(&aa, &mul_small(&e, A24)));
    }

    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);

    // Return the u-coordinate: x2 * z2^-1, or all zero when z2 == 0.
    if is_zero(&z2) {
        return [0u8; 32];
    }
    let result = mul(&x2, &invert(&z2));
    to_bytes(&result)
}

/// X25519 Diffie-Hellman: derive a shared secret from a secret key and a
/// peer public key.
///
/// # Arguments
///
/// * `secret_key` - 32-byte secret scalar
/// * `public_key` - 32-byte peer public key (u-coordinate)
///
/// # Returns
///
/// 32-byte shared secret
pub fn diffie_hellman(secret_key: &[u8; 32], public_key: &[u8; 32]) -> [u8; 32] {
    x25519(secret_key, public_key)
}

/// Generate a keypair from a 32-byte seed.
///
/// The returned secret key is the clamped scalar, as RFC 7748 specifies.
pub fn generate_keypair(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let secret_key = clamp_scalar(seed);
    let public_key = x25519(&secret_key, &BASE_POINT);
    (secret_key, public_key)
}

/// Compute the public key corresponding to a secret scalar.
pub fn public_key(secret_key: &[u8; 32]) -> [u8; 32] {
    x25519(secret_key, &BASE_POINT)
}

/// Re-export the field element type for callers that need raw arithmetic.
pub type FieldElement = Fe;

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn arr(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    // RFC 7748 section 5.2, first vector.
    #[test]
    fn test_rfc7748_vector_1() {
        let scalar = arr("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = arr("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let expected = arr("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519(&scalar, &u), expected);
    }

    // RFC 7748 section 5.2, second vector.
    #[test]
    fn test_rfc7748_vector_2() {
        let scalar = arr("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u = arr("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let expected = arr("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        assert_eq!(x25519(&scalar, &u), expected);
    }

    // RFC 7748 section 6.1 Diffie-Hellman vectors.
    #[test]
    fn test_rfc7748_dh_vector() {
        let alice_secret = arr("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_public = arr("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_secret = arr("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_public = arr("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = arr("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        assert_eq!(x25519(&alice_secret, &BASE_POINT), alice_public);
        assert_eq!(x25519(&bob_secret, &BASE_POINT), bob_public);
        assert_eq!(x25519(&alice_secret, &bob_public), shared);
        assert_eq!(x25519(&bob_secret, &alice_public), shared);
    }

    // RFC 7748 iterated test: 1 iteration.
    #[test]
    fn test_rfc7748_iterated_1() {
        let mut k = arr("0900000000000000000000000000000000000000000000000000000000000000");
        let mut u = k;
        k = x25519(&k, &u);
        u = arr("0900000000000000000000000000000000000000000000000000000000000000");
        let _ = u;
        assert_eq!(
            k,
            arr("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        );
    }

    #[test]
    fn test_generate_keypair_clamps() {
        let seed = [0xffu8; 32];
        let (secret_key, public_key) = generate_keypair(&seed);
        assert_eq!(secret_key[0] & 0x07, 0);
        assert_eq!(secret_key[31] & 0x80, 0);
        assert_eq!(secret_key[31] & 0x40, 0x40);
        assert_eq!(public_key, x25519(&secret_key, &BASE_POINT));
    }

    #[test]
    fn test_dh_round_trip() {
        let (sk1, pk1) = generate_keypair(&[1u8; 32]);
        let (sk2, pk2) = generate_keypair(&[2u8; 32]);

        assert_eq!(diffie_hellman(&sk1, &pk2), diffie_hellman(&sk2, &pk1));
    }

    #[test]
    fn test_different_seeds_differ() {
        let (_, pk1) = generate_keypair(&[1u8; 32]);
        let (_, pk2) = generate_keypair(&[2u8; 32]);
        assert_ne!(pk1, pk2);
    }
}
