//! Argon2 key derivation function
//!
//! Implementation of Argon2 as specified in RFC 9106, supporting the Argon2d,
//! Argon2i and Argon2id variants. All hashing inside Argon2 uses BLAKE2b, as
//! the RFC requires; the initial digest is BLAKE2b-512 and the variable-length
//! hash H' is built from BLAKE2b with a 32-bit length prefix.

use crate::constants::{ARGON2_BLOCK_SIZE, ARGON2_PASS, ARGON2_P_COST, ARGON2_SALT_SIZE};
use crate::crypto::blake2b::{blake2b, blake2b_long};

/// Argon2 parameters
#[derive(Debug, Clone, Copy)]
pub struct Argon2Params {
    /// Time cost (number of passes)
    pub t_cost: u32,
    /// Memory cost in KiB
    pub m_cost: u32,
    /// Parallelism (number of lanes)
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Argon2Params {
            t_cost: ARGON2_PASS,
            m_cost: 65540, // 64 MiB
            p_cost: ARGON2_P_COST,
        }
    }
}

/// Argon2 variant
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Argon2Variant {
    /// Argon2d - data-dependent addressing, fastest
    Argon2d = 0,
    /// Argon2i - data-independent addressing, side-channel resistant
    Argon2i = 1,
    /// Argon2id - hybrid: Argon2i for the first half of the first pass
    Argon2id = 2,
}

/// Argon2 context
#[derive(Debug, Clone)]
pub struct Argon2 {
    params: Argon2Params,
    variant: Argon2Variant,
}

impl Default for Argon2 {
    fn default() -> Self {
        Argon2 {
            params: Argon2Params::default(),
            variant: Argon2Variant::Argon2id,
        }
    }
}

/// One 1024-byte Argon2 block, viewed as 128 little-endian 64-bit words.
type Block = [u64; 128];

/// Number of pseudo-random addresses produced per generated address block.
const ADDRESSES_IN_BLOCK: usize = 128;

/// Number of slices per lane (synchronisation points).
const SYNC_POINTS: usize = 4;

/// Argon2 version 1.3, as fixed by RFC 9106.
const VERSION: u32 = 0x13;

impl Argon2 {
    /// Create a new Argon2 instance.
    ///
    /// The variant defaults to Argon2id, the recommendation in RFC 9106.
    pub fn new(t_cost: u32, m_cost: u32, p_cost: u32) -> Self {
        Argon2 {
            params: Argon2Params {
                t_cost,
                m_cost,
                p_cost,
            },
            variant: Argon2Variant::Argon2id,
        }
    }

    /// Select the Argon2 variant.
    pub fn with_variant(mut self, variant: Argon2Variant) -> Self {
        self.variant = variant;
        self
    }

    /// The configured parameters.
    pub fn params(&self) -> Argon2Params {
        self.params
    }

    /// The configured variant.
    pub fn variant(&self) -> Argon2Variant {
        self.variant
    }

    /// Hash a password, producing 32 bytes.
    pub fn hash(&self, password: &[u8], salt: &[u8]) -> Vec<u8> {
        self.hash_with_output_len(password, salt, 32)
    }

    /// Hash a password with a custom output length.
    pub fn hash_with_output_len(&self, password: &[u8], salt: &[u8], output_len: usize) -> Vec<u8> {
        self.hash_with_secret_and_data(password, salt, &[], &[], output_len)
    }

    /// Hash with an optional secret value K and associated data X.
    ///
    /// RFC 9106 allows both; they are folded into the initial digest H0.
    pub fn hash_with_secret_and_data(
        &self,
        password: &[u8],
        salt: &[u8],
        secret: &[u8],
        associated_data: &[u8],
        output_len: usize,
    ) -> Vec<u8> {
        assert!(output_len >= 4, "Argon2 output must be at least 4 bytes");
        assert!(!salt.is_empty(), "Argon2 salt must not be empty");
        assert!(self.params.p_cost >= 1, "Argon2 needs at least one lane");
        assert!(self.params.t_cost >= 1, "Argon2 needs at least one pass");

        let lanes = self.params.p_cost as usize;
        let m_cost = self.params.m_cost as usize;

        // m' = 4 * p * floor(m / (4 * p)); the RFC requires at least 8p blocks.
        let segment_length = core::cmp::max(m_cost / (SYNC_POINTS * lanes), 2);
        let lane_length = segment_length * SYNC_POINTS;
        let memory_blocks = lane_length * lanes;

        // 1. Compute the initial 64-byte digest H0.
        let h0 = self.initial_hash(password, salt, secret, associated_data, output_len);

        // 2. Allocate and seed the memory matrix.
        let mut memory: Vec<Block> = vec![[0u64; 128]; memory_blocks];

        for lane in 0..lanes {
            let block0 = self.expand_block(&h0, 0, lane);
            memory[lane * lane_length] = block0;

            let block1 = self.expand_block(&h0, 1, lane);
            memory[lane * lane_length + 1] = block1;
        }

        // 3. Fill memory, pass by pass, slice by slice.
        for pass in 0..self.params.t_cost as usize {
            for slice in 0..SYNC_POINTS {
                for lane in 0..lanes {
                    self.fill_segment(
                        &mut memory,
                        pass,
                        slice,
                        lane,
                        lanes,
                        lane_length,
                        segment_length,
                        memory_blocks,
                    );
                }
            }
        }

        // 4. XOR the last block of every lane, then run the variable-length hash.
        let mut final_block = memory[lane_length - 1];
        for lane in 1..lanes {
            let last = memory[lane * lane_length + lane_length - 1];
            for i in 0..128 {
                final_block[i] ^= last[i];
            }
        }

        let mut final_bytes = [0u8; 1024];
        for i in 0..128 {
            final_bytes[i * 8..i * 8 + 8].copy_from_slice(&final_block[i].to_le_bytes());
        }

        blake2b_long(output_len, &final_bytes)
    }

    /// Compute H0, the 64-byte initial digest.
    fn initial_hash(
        &self,
        password: &[u8],
        salt: &[u8],
        secret: &[u8],
        associated_data: &[u8],
        output_len: usize,
    ) -> Vec<u8> {
        let mut input = Vec::with_capacity(
            40 + password.len() + salt.len() + secret.len() + associated_data.len(),
        );

        input.extend_from_slice(&self.params.p_cost.to_le_bytes());
        input.extend_from_slice(&(output_len as u32).to_le_bytes());
        input.extend_from_slice(&self.params.m_cost.to_le_bytes());
        input.extend_from_slice(&self.params.t_cost.to_le_bytes());
        input.extend_from_slice(&VERSION.to_le_bytes());
        input.extend_from_slice(&(self.variant as u32).to_le_bytes());

        for field in [password, salt, secret, associated_data] {
            input.extend_from_slice(&(field.len() as u32).to_le_bytes());
            input.extend_from_slice(field);
        }

        blake2b(64, &input)
    }

    /// Build the block at (column, lane) for the first two columns of memory.
    fn expand_block(&self, h0: &[u8], column: u32, lane: usize) -> Block {
        let mut input = Vec::with_capacity(64 + 8);
        input.extend_from_slice(h0);
        input.extend_from_slice(&column.to_le_bytes());
        input.extend_from_slice(&(lane as u32).to_le_bytes());

        let bytes = blake2b_long(ARGON2_BLOCK_SIZE, &input);
        bytes_to_block(&bytes)
    }

    /// Fill one segment of memory.
    #[allow(clippy::too_many_arguments)]
    fn fill_segment(
        &self,
        memory: &mut [Block],
        pass: usize,
        slice: usize,
        lane: usize,
        lanes: usize,
        lane_length: usize,
        segment_length: usize,
        memory_blocks: usize,
    ) {
        // Argon2i always uses data-independent addressing. Argon2id uses it for
        // the first two slices of the first pass only.
        let data_independent = match self.variant {
            Argon2Variant::Argon2i => true,
            Argon2Variant::Argon2id => pass == 0 && slice < 2,
            Argon2Variant::Argon2d => false,
        };

        let mut address_block: Block = [0u64; 128];
        let mut input_block: Block = [0u64; 128];
        let zero_block: Block = [0u64; 128];

        if data_independent {
            input_block[0] = pass as u64;
            input_block[1] = lane as u64;
            input_block[2] = slice as u64;
            input_block[3] = memory_blocks as u64;
            input_block[4] = self.params.t_cost as u64;
            input_block[5] = self.variant as u64;
        }

        // The first two blocks of each lane were written during setup, so the
        // very first segment starts at index 2.
        let starting_index = if pass == 0 && slice == 0 { 2 } else { 0 };

        // Argon2i-style addressing is generated inside the loop whenever
        // `index % 128 == 0`. The very first segment starts at index 2, so that
        // condition never fires there and the first address block has to be
        // generated up front, exactly as the reference implementation does.
        if data_independent && starting_index > 0 {
            next_addresses(&mut address_block, &mut input_block, &zero_block);
        }

        for index in starting_index..segment_length {
            let curr_offset = lane * lane_length + slice * segment_length + index;

            // At the start of a lane the previous block wraps to the lane's
            // last block; everywhere else it is simply the preceding block.
            let prev_offset = if curr_offset % lane_length == 0 {
                curr_offset + lane_length - 1
            } else {
                curr_offset - 1
            };

            // Obtain the pseudo-random value that selects the reference block.
            let pseudo_rand = if data_independent {
                if index % ADDRESSES_IN_BLOCK == 0 {
                    next_addresses(&mut address_block, &mut input_block, &zero_block);
                }
                address_block[index % ADDRESSES_IN_BLOCK]
            } else {
                memory[prev_offset][0]
            };

            // Choose the reference lane. The first slice of the first pass is
            // restricted to the current lane.
            let mut ref_lane = ((pseudo_rand >> 32) as usize) % lanes;
            if pass == 0 && slice == 0 {
                ref_lane = lane;
            }

            let ref_index = index_alpha(
                pass,
                slice,
                index,
                segment_length,
                lane_length,
                (pseudo_rand & 0xffff_ffff) as u32,
                ref_lane == lane,
            );

            let ref_offset = ref_lane * lane_length + ref_index;

            // Combine: new = G(prev, ref), or XOR into the existing block on
            // later passes.
            let mut block_r = [0u64; 128];
            for i in 0..128 {
                block_r[i] = memory[prev_offset][i] ^ memory[ref_offset][i];
            }

            let mut block_tmp = block_r;
            if pass != 0 {
                for i in 0..128 {
                    block_tmp[i] ^= memory[curr_offset][i];
                }
            }

            apply_rounds(&mut block_r);

            for i in 0..128 {
                memory[curr_offset][i] = block_tmp[i] ^ block_r[i];
            }
        }
    }
}

/// Generate the next block of pseudo-random addresses for Argon2i.
fn next_addresses(address_block: &mut Block, input_block: &mut Block, zero_block: &Block) {
    input_block[6] += 1;

    // address_block = G(zero, input_block)
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = zero_block[i] ^ input_block[i];
    }
    apply_rounds(&mut r);
    for i in 0..128 {
        address_block[i] = zero_block[i] ^ input_block[i] ^ r[i];
    }

    // address_block = G(zero, address_block)
    let previous = *address_block;
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = zero_block[i] ^ previous[i];
    }
    apply_rounds(&mut r);
    for i in 0..128 {
        address_block[i] = zero_block[i] ^ previous[i] ^ r[i];
    }
}

/// Map a 32-bit pseudo-random value to a reference index within the lane.
fn index_alpha(
    pass: usize,
    slice: usize,
    index: usize,
    segment_length: usize,
    lane_length: usize,
    pseudo_rand: u32,
    same_lane: bool,
) -> usize {
    let reference_area_size: usize = if pass == 0 {
        if slice == 0 {
            index - 1
        } else if same_lane {
            slice * segment_length + index - 1
        } else {
            slice * segment_length - if index == 0 { 1 } else { 0 }
        }
    } else if same_lane {
        lane_length - segment_length + index - 1
    } else {
        lane_length - segment_length - if index == 0 { 1 } else { 0 }
    };

    let relative_position = pseudo_rand as u64;
    let relative_position = (relative_position * relative_position) >> 32;
    let relative_position =
        reference_area_size as u64 - 1 - ((reference_area_size as u64 * relative_position) >> 32);

    let start_position = if pass != 0 && slice != SYNC_POINTS - 1 {
        (slice + 1) * segment_length
    } else {
        0
    };

    ((start_position as u64 + relative_position) % lane_length as u64) as usize
}

/// Interpret 1024 bytes as 128 little-endian 64-bit words.
fn bytes_to_block(bytes: &[u8]) -> Block {
    let mut block = [0u64; 128];
    for i in 0..128 {
        block[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    }
    block
}

/// The Argon2 compression function G, applied in place to R.
///
/// R is 128 words treated as an 8x8 matrix of 16-word rows. The permutation
/// runs over the eight rows, then over the eight columns.
fn apply_rounds(r: &mut Block) {
    // Rows: consecutive groups of 16 words.
    for i in 0..8 {
        let base = i * 16;
        let mut row = [
            r[base], r[base + 1], r[base + 2], r[base + 3], r[base + 4], r[base + 5],
            r[base + 6], r[base + 7], r[base + 8], r[base + 9], r[base + 10], r[base + 11],
            r[base + 12], r[base + 13], r[base + 14], r[base + 15],
        ];
        round_on(&mut row);
        for j in 0..16 {
            r[base + j] = row[j];
        }
    }

    // Columns: 16 words taken as pairs with stride 16, starting at 2*i:
    // (2i, 2i+1), (2i+16, 2i+17), ... (2i+112, 2i+113).
    for i in 0..8 {
        let base = 2 * i;
        let mut col = [0u64; 16];
        for j in 0..16 {
            col[j] = r[base + 16 * (j / 2) + (j % 2)];
        }
        round_on(&mut col);
        for j in 0..16 {
            r[base + 16 * (j / 2) + (j % 2)] = col[j];
        }
    }
}

/// Apply one BLAKE2b-style round to 16 words (the Argon2 permutation P).
fn round_on(v: &mut [u64; 16]) {
    gb(v, 0, 4, 8, 12);
    gb(v, 1, 5, 9, 13);
    gb(v, 2, 6, 10, 14);
    gb(v, 3, 7, 11, 15);
    gb(v, 0, 5, 10, 15);
    gb(v, 1, 6, 11, 12);
    gb(v, 2, 7, 8, 13);
    gb(v, 3, 4, 9, 14);
}

/// Argon2's modified BLAKE2b mixing function, with the 32x32 multiplication.
#[inline]
fn gb(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
    v[a] = fblamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = fblamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = fblamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = fblamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// fBlaMka(x, y) = x + y + 2 * low32(x) * low32(y), all wrapping.
#[inline]
fn fblamka(x: u64, y: u64) -> u64 {
    let lx = x & 0xffff_ffff;
    let ly = y & 0xffff_ffff;
    x.wrapping_add(y)
        .wrapping_add(2u64.wrapping_mul(lx).wrapping_mul(ly))
}

/// Hash a password with Argon2id and default parameters (one-shot helper).
pub fn hash(password: &[u8], salt: &[u8; ARGON2_SALT_SIZE]) -> [u8; 32] {
    let argon2 = Argon2::default();
    let result = argon2.hash(password, salt);
    let mut output = [0u8; 32];
    output.copy_from_slice(&result[..32]);
    output
}

/// Hash a password with custom parameters (one-shot helper).
pub fn hash_with_params(
    password: &[u8],
    salt: &[u8],
    t_cost: u32,
    m_cost: u32,
    p_cost: u32,
) -> Vec<u8> {
    Argon2::new(t_cost, m_cost, p_cost).hash(password, salt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_encode(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    /// Shared inputs for the RFC 9106 section 5 vectors.
    fn rfc_inputs() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let password = vec![0x01u8; 32];
        let salt = vec![0x02u8; 16];
        let secret = vec![0x03u8; 8];
        let ad = vec![0x04u8; 12];
        (password, salt, secret, ad)
    }

    // RFC 9106 section 5.1: Argon2d
    #[test]
    fn test_rfc9106_argon2d() {
        let (password, salt, secret, ad) = rfc_inputs();
        let argon2 = Argon2::new(3, 32, 4).with_variant(Argon2Variant::Argon2d);
        let tag = argon2.hash_with_secret_and_data(&password, &salt, &secret, &ad, 32);
        assert_eq!(
            hex_encode(&tag),
            "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"
        );
    }

    // RFC 9106 section 5.2: Argon2i
    #[test]
    fn test_rfc9106_argon2i() {
        let (password, salt, secret, ad) = rfc_inputs();
        let argon2 = Argon2::new(3, 32, 4).with_variant(Argon2Variant::Argon2i);
        let tag = argon2.hash_with_secret_and_data(&password, &salt, &secret, &ad, 32);
        assert_eq!(
            hex_encode(&tag),
            "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"
        );
    }

    // RFC 9106 section 5.3: Argon2id
    #[test]
    fn test_rfc9106_argon2id() {
        let (password, salt, secret, ad) = rfc_inputs();
        let argon2 = Argon2::new(3, 32, 4).with_variant(Argon2Variant::Argon2id);
        let tag = argon2.hash_with_secret_and_data(&password, &salt, &secret, &ad, 32);
        assert_eq!(
            hex_encode(&tag),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn test_argon2_deterministic() {
        let argon2 = Argon2::new(2, 64, 2);
        let a = argon2.hash(b"password", b"somesalt");
        let b = argon2.hash(b"password", b"somesalt");
        assert_eq!(a, b);
    }

    #[test]
    fn test_argon2_different_passwords() {
        let argon2 = Argon2::new(1, 32, 1);
        assert_ne!(
            argon2.hash(b"password1", b"somesalt"),
            argon2.hash(b"password2", b"somesalt")
        );
    }

    #[test]
    fn test_argon2_different_salts() {
        let argon2 = Argon2::new(1, 32, 1);
        assert_ne!(
            argon2.hash(b"password", b"salt-one"),
            argon2.hash(b"password", b"salt-two")
        );
    }

    #[test]
    fn test_argon2_different_params() {
        let a = Argon2::new(2, 64, 2).hash(b"password", b"somesalt");
        let b = Argon2::new(3, 64, 2).hash(b"password", b"somesalt");
        assert_ne!(a, b);
    }

    #[test]
    fn test_argon2_variants_differ() {
        let d = Argon2::new(1, 32, 1)
            .with_variant(Argon2Variant::Argon2d)
            .hash(b"password", b"somesalt");
        let i = Argon2::new(1, 32, 1)
            .with_variant(Argon2Variant::Argon2i)
            .hash(b"password", b"somesalt");
        let id = Argon2::new(1, 32, 1)
            .with_variant(Argon2Variant::Argon2id)
            .hash(b"password", b"somesalt");
        assert_ne!(d, i);
        assert_ne!(i, id);
        assert_ne!(d, id);
    }

    #[test]
    fn test_argon2_output_length() {
        let argon2 = Argon2::new(1, 32, 1);
        assert_eq!(argon2.hash_with_output_len(b"pw", b"salt", 16).len(), 16);
        assert_eq!(argon2.hash_with_output_len(b"pw", b"salt", 32).len(), 32);
        assert_eq!(argon2.hash_with_output_len(b"pw", b"salt", 64).len(), 64);
        assert_eq!(argon2.hash_with_output_len(b"pw", b"salt", 100).len(), 100);
    }

    #[test]
    fn test_argon2_empty_password() {
        let argon2 = Argon2::new(1, 32, 1);
        let a = argon2.hash(b"", b"somesalt");
        let b = argon2.hash(b"", b"somesalt");
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn test_argon2_secret_and_ad_change_output() {
        let argon2 = Argon2::new(1, 32, 1);
        let plain = argon2.hash_with_output_len(b"pw", b"salt", 32);
        let with_secret = argon2.hash_with_secret_and_data(b"pw", b"salt", b"k", &[], 32);
        let with_ad = argon2.hash_with_secret_and_data(b"pw", b"salt", &[], b"x", 32);
        assert_ne!(plain, with_secret);
        assert_ne!(plain, with_ad);
        assert_ne!(with_secret, with_ad);
    }

    #[test]
    fn test_default_parameters_are_argon2id() {
        let argon2 = Argon2::default();
        assert_eq!(argon2.variant(), Argon2Variant::Argon2id);
        assert_eq!(argon2.params().t_cost, ARGON2_PASS);
        assert_eq!(argon2.params().p_cost, ARGON2_P_COST);
    }
}
