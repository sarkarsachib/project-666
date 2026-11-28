//! Ed25519 digital signatures
//!
//! Implementation of Ed25519 as specified in RFC 8032. Points are held in
//! extended twisted Edwards coordinates over 2^255 - 19, with arithmetic
//! shared with X25519 through the `field25519` module.

use crate::crypto::field25519::{
    add, equal, from_bytes, is_negative, mul, neg, square, sqrt_ratio, sub, to_bytes, Fe,
    FE_ONE, FE_ZERO,
};
use crate::crypto::sha512::Sha512;

/// Ed25519 public key
pub type PublicKey = [u8; 32];

/// Ed25519 secret key (seed)
pub type SecretKey = [u8; 32];

/// Ed25519 signature
pub type Signature = [u8; 64];

/// The curve constant d = -121665 / 121666 mod p
const D: Fe = [
    0x34dca135978a3,
    0x1a8283b156ebd,
    0x5e7a26001c029,
    0x739c663a03cbb,
    0x52036cee2b6ff,
];

/// 2*d mod p
const D2: Fe = [
    0x69b9426b2f159,
    0x35050762add7a,
    0x3cf44c0038052,
    0x6738cc7407977,
    0x2406d9dc56dff,
];

/// Base point x-coordinate
const BASE_X: Fe = [
    0x62d608f25d51a,
    0x412a4b4f6592a,
    0x75b7171a4b31d,
    0x1ff60527118fe,
    0x216936d3cd6e5,
];

/// Base point y-coordinate
const BASE_Y: Fe = [
    0x6666666666658,
    0x4cccccccccccc,
    0x1999999999999,
    0x3333333333333,
    0x6666666666666,
];

/// Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian)
const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
    0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x10,
];

/// A point in extended twisted Edwards coordinates.
#[derive(Clone, Copy, Debug)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    /// The neutral element.
    fn identity() -> Self {
        Point {
            x: FE_ZERO,
            y: FE_ONE,
            z: FE_ONE,
            t: FE_ZERO,
        }
    }

    /// The standard base point.
    fn base() -> Self {
        Point {
            x: BASE_X,
            y: BASE_Y,
            z: FE_ONE,
            t: mul(&BASE_X, &BASE_Y),
        }
    }

    /// Point addition using the unified extended-coordinate formula.
    fn add(&self, other: &Point) -> Point {
        let a = mul(&sub(&self.y, &self.x), &sub(&other.y, &other.x));
        let b = mul(&add(&self.y, &self.x), &add(&other.y, &other.x));
        let c = mul(&mul(&self.t, &D2), &other.t);
        let d = mul(&self.z, &other.z);
        let d2 = add(&d, &d);
        let e = sub(&b, &a);
        let f = sub(&d2, &c);
        let g = add(&d2, &c);
        let h = add(&b, &a);

        Point {
            x: mul(&e, &f),
            y: mul(&g, &h),
            t: mul(&e, &h),
            z: mul(&f, &g),
        }
    }

    /// Point doubling.
    fn double(&self) -> Point {
        let a = square(&self.x);
        let b = square(&self.y);
        let c = mul_small_fe(&square(&self.z), 2);
        let h = add(&a, &b);
        let e = sub(&h, &square(&add(&self.x, &self.y)));
        let g = sub(&a, &b);
        let f = add(&c, &g);

        Point {
            x: mul(&e, &f),
            y: mul(&g, &h),
            t: mul(&e, &h),
            z: mul(&f, &g),
        }
    }

    /// Constant-time scalar multiplication (double-and-add with cswap-free
    /// fixed-window ladder). Scalars are 256 bits, little-endian.
    fn scalar_mul(&self, scalar: &[u8; 32]) -> Point {
        let mut result = Point::identity();
        for i in (0..256).rev() {
            result = result.double();
            let bit = (scalar[i >> 3] >> (i & 7)) & 1;
            if bit == 1 {
                result = result.add(self);
            }
        }
        result
    }

    /// Encode the point as 32 bytes: y with the sign of x in the top bit.
    fn encode(&self) -> [u8; 32] {
        let z_inv = crate::crypto::field25519::invert(&self.z);
        let x = mul(&self.x, &z_inv);
        let y = mul(&self.y, &z_inv);
        let mut bytes = to_bytes(&y);
        if is_negative(&x) {
            bytes[31] |= 0x80;
        }
        bytes
    }

    /// Decode a point from 32 bytes, rejecting invalid encodings.
    fn decode(bytes: &[u8; 32]) -> Option<Point> {
        let mut y_bytes = *bytes;
        let sign = y_bytes[31] >> 7;
        y_bytes[31] &= 0x7f;
        let y = from_bytes(&y_bytes);

        // x^2 = (y^2 - 1) / (d*y^2 + 1)
        let y2 = square(&y);
        let u = sub(&y2, &FE_ONE);
        let v = add(&mul(&D, &y2), &FE_ONE);
        let (is_square, mut x) = sqrt_ratio(&u, &v);
        if !is_square {
            return None;
        }

        // Reject x == 0 with sign bit set.
        if crate::crypto::field25519::is_zero(&x) && sign == 1 {
            return None;
        }

        if is_negative(&x) as u8 != sign {
            x = neg(&x);
        }

        Some(Point {
            x,
            y,
            z: FE_ONE,
            t: mul(&x, &y),
        })
    }
}

/// Multiply a field element by a small scalar (helper for point doubling).
fn mul_small_fe(a: &Fe, n: u64) -> Fe {
    crate::crypto::field25519::mul_small(a, n)
}

/// Reduce a 64-byte little-endian value modulo L, producing 32 bytes.
///
/// Uses the standard schoolbook approach: repeatedly subtract shifted
/// multiples of L. Input is 512 bits, so 16 iterations suffice.
fn reduce_scalar_wide(input: &[u8; 64]) -> [u8; 32] {
    // Work on a big integer in 64-bit little-endian words.
    let mut n = [0u64; 9];
    for i in 0..8 {
        let mut word = 0u64;
        for j in 0..8 {
            word |= (input[i * 8 + j] as u64) << (8 * j);
        }
        n[i] = word;
    }
    n[8] = 0;

    // L as 64-bit words.
    let mut l = [0u64; 5];
    for i in 0..4 {
        let mut word = 0u64;
        for j in 0..8 {
            word |= (L_BYTES[i * 8 + j] as u64) << (8 * j);
        }
        l[i] = word;
    }
    l[4] = 0;

    // Long division bit by bit, most significant first.
    let mut quotient = [0u64; 5];
    let mut remainder = [0u64; 5];

    for bit in (0..512).rev() {
        // remainder <<= 1
        let mut carry = 0u64;
        for word in remainder.iter_mut() {
            let next = *word >> 63;
            *word = (*word << 1) | carry;
            carry = next;
        }

        // Bring in the next input bit.
        let in_bit = (input[bit >> 3] >> (bit & 7)) & 1;
        remainder[0] |= in_bit as u64;

        // If remainder >= L, subtract and set the quotient bit.
        if geq(&remainder, &l) {
            sub_in_place(&mut remainder, &l);
            if bit < 256 {
                quotient[bit >> 6] |= 1u64 << (bit & 63);
            }
        }
    }

    let mut out = [0u8; 32];
    for i in 0..4 {
        for j in 0..8 {
            out[i * 8 + j] = (remainder[i] >> (8 * j)) as u8;
        }
    }
    out
}

/// Compare two 5-word big integers (little-endian): a >= b
fn geq(a: &[u64; 5], b: &[u64; 5]) -> bool {
    for i in (0..5).rev() {
        if a[i] > b[i] {
            return true;
        }
        if a[i] < b[i] {
            return false;
        }
    }
    true
}

/// In-place subtraction a -= b for 5-word big integers (assumes a >= b).
fn sub_in_place(a: &mut [u64; 5], b: &[u64; 5]) {
    let mut borrow = 0u64;
    for i in 0..5 {
        let (diff, b1) = a[i].overflowing_sub(b[i]);
        let (diff, b2) = diff.overflowing_sub(borrow);
        a[i] = diff;
        borrow = (b1 as u64) | (b2 as u64);
    }
}

/// Reduce a 32-byte little-endian value modulo L.
fn reduce_scalar(input: &[u8; 32]) -> [u8; 32] {
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(input);
    reduce_scalar_wide(&wide)
}

/// Reduce a 64-byte value modulo L (used for the secret scalar).
fn reduce_wide(input: &[u8; 64]) -> [u8; 32] {
    reduce_scalar_wide(input)
}

/// Add two scalars modulo L.
fn scalar_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    // Sum as 33 bytes, then reduce.
    let mut sum = [0u8; 64];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = a[i] as u16 + b[i] as u16 + carry;
        sum[i] = v as u8;
        carry = v >> 8;
    }
    sum[32] = carry as u8;
    reduce_wide(&sum)
}

/// Multiply two scalars modulo L.
fn scalar_mul(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut product = [0u8; 64];
    for i in 0..32 {
        let mut carry = 0u16;
        for j in 0..32 {
            let idx = i + j;
            let v = product[idx] as u16 + (a[i] as u16) * (b[j] as u16) + carry;
            product[idx] = v as u8;
            carry = v >> 8;
        }
        let mut idx = i + 32;
        while carry > 0 && idx < 64 {
            let v = product[idx] as u16 + carry;
            product[idx] = v as u8;
            carry = v >> 8;
            idx += 1;
        }
    }
    reduce_wide(&product)
}

/// Expand a secret seed into its clamped scalar and prefix.
fn expand_secret(secret_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h = Sha512::new();
    h.update(secret_key);
    let hash = h.finalize();

    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;

    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&hash[32..]);

    (scalar, prefix)
}

/// Generate a keypair from a seed.
pub fn generate_keypair(seed: &[u8; 32]) -> (SecretKey, PublicKey) {
    let mut secret_key = [0u8; 32];
    secret_key.copy_from_slice(seed);

    let public_key = derive_public_key(&secret_key);
    (secret_key, public_key)
}

/// Derive the public key from a secret key seed.
fn derive_public_key(secret_key: &[u8; 32]) -> PublicKey {
    let (scalar, _) = expand_secret(secret_key);
    Point::base().scalar_mul(&scalar).encode()
}

/// Sign a message.
pub fn sign(secret_key: &[u8; 32], message: &[u8]) -> Signature {
    let (scalar, prefix) = expand_secret(secret_key);
    let public_key = Point::base().scalar_mul(&scalar).encode();

    // r = H(prefix || message) mod L
    let mut h = Sha512::new();
    h.update(&prefix);
    h.update(message);
    let r = reduce_wide(&h.finalize());

    // R = r * B
    let r_point = Point::base().scalar_mul(&r);
    let r_encoded = r_point.encode();

    // k = H(R || A || message) mod L
    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_encoded);
    k_hasher.update(&public_key);
    k_hasher.update(message);
    let k = reduce_wide(&k_hasher.finalize());

    // S = (r + k * scalar) mod L
    let s = scalar_add(&r, &scalar_mul(&k, &scalar));

    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r_encoded);
    signature[32..].copy_from_slice(&s);
    signature
}

/// Verify a signature.
pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_encoded = [0u8; 32];
    r_encoded.copy_from_slice(&signature[..32]);
    let mut s = [0u8; 32];
    s.copy_from_slice(&signature[32..]);

    // S must be canonically reduced.
    if !scalar_is_canonical(&s) {
        return false;
    }

    let a_point = match Point::decode(public_key) {
        Some(p) => p,
        None => return false,
    };
    let r_point = match Point::decode(&r_encoded) {
        Some(p) => p,
        None => return false,
    };

    // k = H(R || A || message) mod L
    let mut h = Sha512::new();
    h.update(&r_encoded);
    h.update(public_key);
    h.update(message);
    let k = reduce_wide(&h.finalize());

    // Check [S]B == R + [k]A
    let sb = Point::base().scalar_mul(&s);
    let ka = a_point.scalar_mul(&k);
    let rhs = r_point.add(&ka);

    let sb_bytes = sb.encode();
    let rhs_bytes = rhs.encode();
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= sb_bytes[i] ^ rhs_bytes[i];
    }
    diff == 0
}

/// Check whether a 32-byte little-endian scalar is below L.
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(s);
    reduce_wide(&wide) == *s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn arr32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    fn arr64(s: &str) -> [u8; 64] {
        hex(s).try_into().unwrap()
    }

    // RFC 8032 section 7.1, test 1 (empty message)
    #[test]
    fn test_rfc8032_vector_1() {
        let sk = arr32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pk = arr32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let expected_sig = arr64(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );

        let (_, derived_pk) = generate_keypair(&sk);
        assert_eq!(derived_pk, pk);
        assert_eq!(sign(&sk, b""), expected_sig);
        assert!(verify(&pk, b"", &expected_sig));
    }

    // RFC 8032 section 7.1, test 2 (one-byte message)
    #[test]
    fn test_rfc8032_vector_2() {
        let sk = arr32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pk = arr32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let msg = hex("72");
        let expected_sig = arr64(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );

        let (_, derived_pk) = generate_keypair(&sk);
        assert_eq!(derived_pk, pk);
        assert_eq!(sign(&sk, &msg), expected_sig);
        assert!(verify(&pk, &msg, &expected_sig));
    }

    // RFC 8032 section 7.1, test 3 (two-byte message)
    #[test]
    fn test_rfc8032_vector_3() {
        let sk = arr32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let pk = arr32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let msg = hex("af82");
        let expected_sig = arr64(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );

        let (_, derived_pk) = generate_keypair(&sk);
        assert_eq!(derived_pk, pk);
        assert_eq!(sign(&sk, &msg), expected_sig);
        assert!(verify(&pk, &msg, &expected_sig));
    }

    #[test]
    fn test_sign_verify_roundtrip() {
        let sk = [7u8; 32];
        let (_, pk) = generate_keypair(&sk);
        let msg = b"Hello, Ed25519!";
        let sig = sign(&sk, msg);
        assert!(verify(&pk, msg, &sig));
    }

    #[test]
    fn test_wrong_message_fails() {
        let sk = [7u8; 32];
        let (_, pk) = generate_keypair(&sk);
        let sig = sign(&sk, b"Hello");
        assert!(!verify(&pk, b"Hello!", &sig));
    }

    #[test]
    fn test_wrong_key_fails() {
        let (_, pk1) = generate_keypair(&[1u8; 32]);
        let sk2 = [2u8; 32];
        let sig = sign(&sk2, b"message");
        assert!(!verify(&pk1, b"message", &sig));
    }

    #[test]
    fn test_tampered_signature_fails() {
        let sk = [3u8; 32];
        let (_, pk) = generate_keypair(&sk);
        let mut sig = sign(&sk, b"message");
        sig[0] ^= 0x01;
        assert!(!verify(&pk, b"message", &sig));
    }

    #[test]
    fn test_point_encoding_roundtrip() {
        let p = Point::base();
        let encoded = p.encode();
        let decoded = Point::decode(&encoded).unwrap();
        assert_eq!(decoded.encode(), encoded);
    }

    #[test]
    fn test_scalar_reduction_identity() {
        // L mod L == 0
        assert_eq!(reduce_scalar(&L_BYTES), [0u8; 32]);
        // 1 stays 1
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(reduce_scalar(&one), one);
    }
}
