//! Field arithmetic modulo 2^255 - 19
//!
//! Shared implementation used by X25519 (Montgomery form) and Ed25519
//! (twisted Edwards form). Elements are stored as five 51-bit limbs in
//! `u64` words, which keeps every product inside `u128`.

/// A field element modulo 2^255 - 19, five limbs of 51 bits.
pub type Fe = [u64; 5];

/// Limb mask (2^51 - 1)
const MASK51: u64 = (1u64 << 51) - 1;

/// The field modulus p = 2^255 - 19 as little-endian bytes.
pub const P_BYTES: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// The field element zero.
pub const FE_ZERO: Fe = [0, 0, 0, 0, 0];

/// The field element one.
pub const FE_ONE: Fe = [1, 0, 0, 0, 0];

/// Load a field element from 32 little-endian bytes.
///
/// The most significant bit is ignored, matching RFC 7748 decoding.
pub fn from_bytes(bytes: &[u8; 32]) -> Fe {
    let load = |offset: usize, bits: u32| -> u64 {
        let mut acc = 0u64;
        let mut got = 0u32;
        let mut byte = offset / 8;
        let mut bit = offset % 8;
        while got < bits {
            if byte < 32 {
                acc |= ((bytes[byte] as u64) >> bit) << got;
            }
            got += 8 - bit as u32;
            bit = 0;
            byte += 1;
        }
        acc & ((1u64 << bits) - 1)
    };

    [
        load(0, 51),
        load(51, 51),
        load(102, 51),
        load(153, 51),
        load(204, 51),
    ]
}

/// Serialize a field element to 32 little-endian bytes (canonical form).
pub fn to_bytes(h: &Fe) -> [u8; 32] {
    let mut t = *h;

    // Carry chain to bring all limbs below 2^51.
    let mut c = t[0] >> 51;
    t[1] += c;
    t[0] &= MASK51;
    c = t[1] >> 51;
    t[2] += c;
    t[1] &= MASK51;
    c = t[2] >> 51;
    t[3] += c;
    t[2] &= MASK51;
    c = t[3] >> 51;
    t[4] += c;
    t[3] &= MASK51;
    c = t[4] >> 51;
    t[4] &= MASK51;
    t[0] += c * 19;
    c = t[0] >> 51;
    t[0] &= MASK51;
    t[1] += c;

    // Compute whether the value is >= p and fold it back if so.
    let mut q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    t[0] += 19 * q;

    c = t[0] >> 51;
    t[0] &= MASK51;
    t[1] += c;
    c = t[1] >> 51;
    t[1] &= MASK51;
    t[2] += c;
    c = t[2] >> 51;
    t[2] &= MASK51;
    t[3] += c;
    c = t[3] >> 51;
    t[3] &= MASK51;
    t[4] += c;
    t[4] &= MASK51;

    let mut out = [0u8; 32];
    out[0] = t[0] as u8;
    out[1] = (t[0] >> 8) as u8;
    out[2] = (t[0] >> 16) as u8;
    out[3] = (t[0] >> 24) as u8;
    out[4] = (t[0] >> 32) as u8;
    out[5] = (t[0] >> 40) as u8;
    out[6] = ((t[0] >> 48) | (t[1] << 3)) as u8;
    out[7] = (t[1] >> 5) as u8;
    out[8] = (t[1] >> 13) as u8;
    out[9] = (t[1] >> 21) as u8;
    out[10] = (t[1] >> 29) as u8;
    out[11] = (t[1] >> 37) as u8;
    out[12] = ((t[1] >> 45) | (t[2] << 6)) as u8;
    out[13] = (t[2] >> 2) as u8;
    out[14] = (t[2] >> 10) as u8;
    out[15] = (t[2] >> 18) as u8;
    out[16] = (t[2] >> 26) as u8;
    out[17] = (t[2] >> 34) as u8;
    out[18] = (t[2] >> 42) as u8;
    out[19] = ((t[2] >> 50) | (t[3] << 1)) as u8;
    out[20] = (t[3] >> 7) as u8;
    out[21] = (t[3] >> 15) as u8;
    out[22] = (t[3] >> 23) as u8;
    out[23] = (t[3] >> 31) as u8;
    out[24] = (t[3] >> 39) as u8;
    out[25] = ((t[3] >> 47) | (t[4] << 4)) as u8;
    out[26] = (t[4] >> 4) as u8;
    out[27] = (t[4] >> 12) as u8;
    out[28] = (t[4] >> 20) as u8;
    out[29] = (t[4] >> 28) as u8;
    out[30] = (t[4] >> 36) as u8;
    out[31] = (t[4] >> 44) as u8;

    out
}

/// Propagate carries so every limb is below 2^51.
#[inline]
pub fn carry_reduce(h: &mut Fe) {
    let mut c = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c;
    c = h[1] >> 51;
    h[1] &= MASK51;
    h[2] += c;
    c = h[2] >> 51;
    h[2] &= MASK51;
    h[3] += c;
    c = h[3] >> 51;
    h[3] &= MASK51;
    h[4] += c;
    c = h[4] >> 51;
    h[4] &= MASK51;
    h[0] += c * 19;
    c = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c;
}

/// Field addition. Limbs are kept below 2^51 on output so that long chains of
/// additions and subtractions never overflow.
pub fn add(a: &Fe, b: &Fe) -> Fe {
    let mut r = [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ];
    carry_reduce(&mut r);
    r
}

/// Field subtraction. Both inputs have limbs below 2^51, so adding 2p keeps
/// every limb non-negative.
pub fn sub(a: &Fe, b: &Fe) -> Fe {
    // 2p in the 51-bit limb layout: limb 0 is 2*(2^51 - 19), the rest 2*(2^51 - 1).
    const TWO_P0: u64 = (1u64 << 52) - 38;
    const TWO_P1234: u64 = (1u64 << 52) - 2;
    let mut r = [
        a[0] + TWO_P0 - b[0],
        a[1] + TWO_P1234 - b[1],
        a[2] + TWO_P1234 - b[2],
        a[3] + TWO_P1234 - b[3],
        a[4] + TWO_P1234 - b[4],
    ];
    carry_reduce(&mut r);
    carry_reduce(&mut r);
    r
}

/// Field negation.
pub fn neg(a: &Fe) -> Fe {
    sub(&FE_ZERO, a)
}

/// Field multiplication.
pub fn mul(a: &Fe, b: &Fe) -> Fe {
    let a0 = a[0] as u128;
    let a1 = a[1] as u128;
    let a2 = a[2] as u128;
    let a3 = a[3] as u128;
    let a4 = a[4] as u128;

    let b0 = b[0] as u128;
    let b1 = b[1] as u128;
    let b2 = b[2] as u128;
    let b3 = b[3] as u128;
    let b4 = b[4] as u128;

    let b1_19 = b1 * 19;
    let b2_19 = b2 * 19;
    let b3_19 = b3 * 19;
    let b4_19 = b4 * 19;

    let mut r0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let mut r1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let mut r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let mut r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let mut r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    let mut c: u128 = r0 >> 51;
    r0 &= MASK51 as u128;
    r1 += c;
    c = r1 >> 51;
    r1 &= MASK51 as u128;
    r2 += c;
    c = r2 >> 51;
    r2 &= MASK51 as u128;
    r3 += c;
    c = r3 >> 51;
    r3 &= MASK51 as u128;
    r4 += c;
    c = r4 >> 51;
    r4 &= MASK51 as u128;
    r0 += c * 19;
    c = r0 >> 51;
    r0 &= MASK51 as u128;
    r1 += c;

    [
        r0 as u64,
        r1 as u64,
        r2 as u64,
        r3 as u64,
        r4 as u64,
    ]
}

/// Field squaring.
pub fn square(a: &Fe) -> Fe {
    mul(a, a)
}

/// Multiply by a small constant.
pub fn mul_small(a: &Fe, scalar: u64) -> Fe {
    let s = scalar as u128;
    let mut r0 = a[0] as u128 * s;
    let mut r1 = a[1] as u128 * s;
    let mut r2 = a[2] as u128 * s;
    let mut r3 = a[3] as u128 * s;
    let mut r4 = a[4] as u128 * s;

    let mut c = r0 >> 51;
    r0 &= MASK51 as u128;
    r1 += c;
    c = r1 >> 51;
    r1 &= MASK51 as u128;
    r2 += c;
    c = r2 >> 51;
    r2 &= MASK51 as u128;
    r3 += c;
    c = r3 >> 51;
    r3 &= MASK51 as u128;
    r4 += c;
    c = r4 >> 51;
    r4 &= MASK51 as u128;
    r0 += c * 19;
    c = r0 >> 51;
    r0 &= MASK51 as u128;
    r1 += c;

    [r0 as u64, r1 as u64, r2 as u64, r3 as u64, r4 as u64]
}

/// Exponentiation with a little-endian exponent.
pub fn pow(base: &Fe, exponent: &[u8; 32]) -> Fe {
    let mut result = FE_ONE;
    for i in (0..32).rev() {
        for bit in (0..8).rev() {
            result = square(&result);
            if (exponent[i] >> bit) & 1 == 1 {
                result = mul(&result, base);
            }
        }
    }
    result
}

/// Multiplicative inverse (a^(p-2)).
pub fn invert(a: &Fe) -> Fe {
    // p - 2 = 2^255 - 21
    let mut exp = [0xffu8; 32];
    exp[0] = 0xeb;
    exp[31] = 0x7f;
    pow(a, &exp)
}

/// Compute the square root of `u / v`.
///
/// Returns `(true, sqrt)` when the ratio is a square, `(false, _)` otherwise.
/// This follows the RFC 8032 decoding procedure.
pub fn sqrt_ratio(u: &Fe, v: &Fe) -> (bool, Fe) {
    let v3 = mul(&square(v), v);
    let v7 = mul(&square(&v3), v);
    let mut r = mul(&mul(u, &v3), &pow(&mul(u, &v7), &P_MINUS_5_DIV_8));
    let check = mul(&square(&r), v);

    if equal(&check, u) {
        return (true, r);
    }

    let neg_u = neg(u);
    if equal(&check, &neg_u) {
        r = mul(&r, &SQRT_M1);
        return (true, r);
    }

    (false, r)
}

/// (p - 5) / 8 = 2^252 - 3
const P_MINUS_5_DIV_8: [u8; 32] = {
    let mut e = [0xffu8; 32];
    e[0] = 0xfd;
    e[31] = 0x0f;
    e
};

/// sqrt(-1) mod 2^255 - 19
pub const SQRT_M1: Fe = [
    0x61b274a0ea0b0,
    0x0d5a5fc8f189d,
    0x7ef5e9cbd0c60,
    0x78595a6804c9e,
    0x2b8324804fc1d,
];

/// Constant-time equality check.
pub fn equal(a: &Fe, b: &Fe) -> bool {
    let ab = to_bytes(a);
    let bb = to_bytes(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

/// Return true when the element is zero.
pub fn is_zero(a: &Fe) -> bool {
    equal(a, &FE_ZERO)
}

/// Return the least significant bit of the canonical encoding.
pub fn is_negative(a: &Fe) -> bool {
    to_bytes(a)[0] & 1 == 1
}

/// Constant-time conditional swap of two field elements.
pub fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for i in 0..5 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

/// Conditional negate: negates `a` in place when `cond` is 1.
pub fn conditional_negate(a: &mut Fe, cond: u64) {
    let neg = neg(a);
    let mask = 0u64.wrapping_sub(cond & 1);
    for i in 0..5 {
        a[i] = (a[i] & !mask) | (neg[i] & mask);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        bytes[31] &= 0x7f;
        let fe = from_bytes(&bytes);
        assert_eq!(to_bytes(&fe), bytes);
    }

    #[test]
    fn test_modulus_is_zero() {
        let p = from_bytes(&P_BYTES);
        assert!(is_zero(&p));
    }

    #[test]
    fn test_addition_and_subtraction() {
        let a = from_bytes(&{
            let mut b = [0u8; 32];
            b[0] = 5;
            b
        });
        let b = from_bytes(&{
            let mut b = [0u8; 32];
            b[0] = 7;
            b
        });
        let sum = add(&a, &b);
        assert_eq!(to_bytes(&sum)[0], 12);
        let diff = sub(&b, &a);
        assert_eq!(to_bytes(&diff)[0], 2);
        let neg_diff = sub(&a, &b);
        assert_eq!(to_bytes(&neg_diff), to_bytes(&neg(&diff)));
    }

    #[test]
    fn test_multiplication() {
        let a = from_bytes(&{
            let mut b = [0u8; 32];
            b[0] = 6;
            b
        });
        let b = from_bytes(&{
            let mut b = [0u8; 32];
            b[0] = 7;
            b
        });
        assert_eq!(to_bytes(&mul(&a, &b))[0], 42);
    }

    #[test]
    fn test_inverse() {
        let a = from_bytes(&{
            let mut b = [0u8; 32];
            b[0] = 9;
            b
        });
        let inv = invert(&a);
        assert_eq!(to_bytes(&mul(&a, &inv)), {
            let mut one = [0u8; 32];
            one[0] = 1;
            one
        });
    }

    #[test]
    fn test_sqrt_ratio() {
        // 4 is a square: sqrt(4/1) = 2 or p-2
        let four = from_bytes(&{
            let mut b = [0u8; 32];
            b[0] = 4;
            b
        });
        let (ok, root) = sqrt_ratio(&four, &FE_ONE);
        assert!(ok);
        let check = square(&root);
        assert!(equal(&check, &four));
    }

    #[test]
    fn test_sqrt_m1_is_sqrt_of_minus_one() {
        let sq = square(&SQRT_M1);
        let minus_one = neg(&FE_ONE);
        assert!(equal(&sq, &minus_one));
    }

    #[test]
    fn test_cswap() {
        let mut a = FE_ONE;
        let mut b = from_bytes(&{
            let mut x = [0u8; 32];
            x[0] = 2;
            x
        });
        cswap(0, &mut a, &mut b);
        assert_eq!(to_bytes(&a)[0], 1);
        assert_eq!(to_bytes(&b)[0], 2);
        cswap(1, &mut a, &mut b);
        assert_eq!(to_bytes(&a)[0], 2);
        assert_eq!(to_bytes(&b)[0], 1);
    }
}
