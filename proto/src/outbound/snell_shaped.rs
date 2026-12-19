//! Snell v6 default ("shaped") profile: the PSK-derived
//! record shaping of official sing-snell `snellv6/`
//! (profile.go / shaped.go / salt.go / mixing.go, itself
//! reverse-engineered from Surge). Wire compatibility
//! requires the derivation to match exactly: profile secret
//! is BLAKE2b-256(seed || psk), seven namespaces feed a
//! SplitMix64 PRF family, and every record carries a shaped
//! prefix (header AEAD AAD), shaped padding (payload AEAD
//! AAD) with padding/payload byte mixing; the first record
//! prepends a salt block with the 16-byte salt shuffled and
//! masked into shaped filler. Chunk sizes, padding lengths
//! and write targets all come from the profile so both ends
//! agree on record boundaries without negotiation.

use blake2::{Blake2b, Digest};

const GOLDEN_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
const DOMAIN_MUL: u64 = 0xd6e8_feb8_6659_fd93;
const NAMESPACE_ADD: u64 = 0xa076_1d64_78bd_642f;
const COEF_B: u64 = 0x5899_65cc_7537_4cc3;
const ADD_B: u64 = 0x33a2_13ec_50ff_e2e9;
const COEF_A: u64 = 0xe703_7ed1_a0b4_28db;
const ADD_A: u64 = 0x8f39_07f7_b2b8_0c35;
const MAX_EXTRA_PADDING: i64 = 0x02da;
const SALT_NS_XOR: u64 = 0xdaa6_6d2c_7ddf_743f;

const HANDSHAKE_DOMAIN: u32 = 0x7053;
const MIX_HANDSHAKE_DOMAIN: u32 = 0x51a7;
const CHUNK_INITIAL_DOMAIN: u32 = 0xf17c;

// PRF labels (profile.go).
const LABEL_PADDING: u32 = 0;
const LABEL_BIT_PERCENT: u32 = 1;
const LABEL_MOTIF: u32 = 2;
const LABEL_MIX_OFFSET: u32 = 3;
const LABEL_SALT: u32 = 3;
const LABEL_PROFILE_ID: u32 = 5;
const LABEL_GENERATOR: u32 = 6;
const LABEL_PAD_MIN: u32 = 7;
const LABEL_PAD_MAX: u32 = 8;
const LABEL_PAD_COUNT: u32 = 9;
const LABEL_PAD_INTERVAL: u32 = 10;
const LABEL_SMALL_LIMIT: u32 = 11;
const LABEL_BIT_MIN: u32 = 12;
const LABEL_BIT_MAX: u32 = 13;
const LABEL_PREFIX_MIN: u32 = 14;
const LABEL_PREFIX_MAX: u32 = 15;
const LABEL_MIX_MODE: u32 = 16;
const LABEL_MIX_ROUNDS: u32 = 17;
const LABEL_MIX_STRIDE: u32 = 18;
const LABEL_MIX_OFFSET_BASE: u32 = 19;
const LABEL_MIX_BLOCK: u32 = 20;
const LABEL_CHUNK_POLICY: u32 = 21;
const LABEL_CHUNK_INITIAL: u32 = 22;
const LABEL_CHUNK_FIRST_CAP: u32 = 22;
const LABEL_CHUNK_MAX: u32 = 23;
const LABEL_CHUNK_STEP: u32 = 24;
const LABEL_CHUNK_JITTER: u32 = 25;
const LABEL_CHUNK_BUCKET: u32 = 26;
const LABEL_IDLE_RESET: u32 = 27;
const LABEL_WRITE_POLICY: u32 = 28;
const LABEL_WRITE_FIRST: u32 = 29;
const LABEL_WRITE_BUCKET: u32 = 30;
const LABEL_WRITE_SEQ: u32 = 31;
const LABEL_WRITE_JITTER: u32 = 32;
const LABEL_RECORD_PREFIX: u32 = 33;
const LABEL_PAYLOAD_PAD: u32 = 34;
const LABEL_WRITE_TARGET: u32 = 35;
const LABEL_WRITE_JITTER_V: u32 = 36;
const LABEL_WRITE_NEXT: u32 = 37;
const LABEL_CHUNK_SIZE: u32 = 38;
const LABEL_CHUNK_JITTER_V: u32 = 39;

const PROFILE_SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];

/// Generator 0 low-nibble bit-rotation table (profile.go).
const BIT_ROTATE_TABLE: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
];

fn splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

fn prf32_fold(namespace: u64, label: u32, a: u64, b: u64) -> u32 {
    let x = namespace
        ^ (b.wrapping_mul(COEF_B).wrapping_add(ADD_B))
        ^ (u64::from(label).wrapping_mul(GOLDEN_GAMMA))
        ^ (a.wrapping_mul(COEF_A).wrapping_add(ADD_A));
    let y = splitmix64(x);
    (y ^ (y >> 32)) as u32
}

fn pick(raw: u32, lo: i64, hi: i64) -> i64 {
    debug_assert!(hi >= lo);
    lo + (u64::from(raw) % ((hi - lo + 1) as u64)) as i64
}

fn pick_u32(raw: u32, lo: u32, hi: u32) -> u32 {
    debug_assert!(hi >= lo);
    lo + raw % (hi - lo + 1)
}

#[derive(Clone, Copy)]
struct Namespaces {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mix: u64,
    chunk: u64,
    write: u64,
}

fn derive_namespace(secret: &[u8; 32], label: u32, seed_const: u64) -> u64 {
    let s = |offset: usize| u64::from_le_bytes(secret[offset..offset + 8].try_into().unwrap());
    let mixed = u64::from(label).wrapping_mul(DOMAIN_MUL)
        ^ seed_const.wrapping_add(NAMESPACE_ADD)
        ^ s(0)
        ^ s(8).wrapping_add(GOLDEN_GAMMA)
        ^ s(16).rotate_left(17)
        ^ s(24).rotate_right(11);
    splitmix64(mixed)
}

impl Namespaces {
    fn new(secret: &[u8; 32]) -> Self {
        Self {
            profile: derive_namespace(secret, LABEL_PROFILE_ID, 0xb46c_2e7d_9a15_38f1),
            prefix: derive_namespace(secret, LABEL_PADDING, 0x5d92_17c0_83e6_4ab9),
            motif: derive_namespace(secret, LABEL_MOTIF, 0xa71f_0c54_d839_6e2b),
            salt: derive_namespace(secret, LABEL_SALT, 0x3e8a_91b5_2740_f6cd),
            mix: derive_namespace(secret, LABEL_MIX_MODE, 0xc9f4_260b_7d1e_835a),
            chunk: derive_namespace(secret, LABEL_CHUNK_POLICY, 0x62d0_b5e1_9c4a_783f),
            write: derive_namespace(secret, LABEL_WRITE_POLICY, 0x917b_3c48_e6a2_05d4),
        }
    }

    fn for_label(&self, label: u32) -> u64 {
        match label {
            LABEL_PADDING | LABEL_BIT_PERCENT | LABEL_PREFIX_MIN | LABEL_PREFIX_MAX
            | LABEL_RECORD_PREFIX | LABEL_PAYLOAD_PAD => self.prefix,
            LABEL_MOTIF => self.motif,
            LABEL_MIX_OFFSET
            | LABEL_MIX_MODE
            | LABEL_MIX_ROUNDS
            | LABEL_MIX_STRIDE
            | LABEL_MIX_OFFSET_BASE
            | LABEL_MIX_BLOCK => self.mix,
            LABEL_CHUNK_POLICY | LABEL_CHUNK_INITIAL | LABEL_CHUNK_MAX | LABEL_CHUNK_STEP
            | LABEL_CHUNK_JITTER | LABEL_CHUNK_BUCKET | LABEL_CHUNK_SIZE | LABEL_CHUNK_JITTER_V => {
                self.chunk
            }
            LABEL_WRITE_POLICY | LABEL_WRITE_FIRST | LABEL_WRITE_BUCKET | LABEL_WRITE_SEQ
            | LABEL_WRITE_JITTER | LABEL_WRITE_TARGET | LABEL_WRITE_JITTER_V | LABEL_WRITE_NEXT => {
                self.write
            }
            _ => self.profile,
        }
    }

    fn prf32(&self, label: u32, a: u32, b: u32) -> u32 {
        prf32_fold(self.for_label(label), label, u64::from(a), u64::from(b))
    }

    fn prf_static(&self, label: u32, domain: u32) -> u32 {
        prf32_fold(self.for_label(label), label, 0, u64::from(domain))
    }

    fn prf_bytes(&self, label: u32, a: u32, output: &mut [u8]) {
        let mut seed = self.for_label(label)
            ^ (u64::from(a)
                .wrapping_mul(DOMAIN_MUL)
                .wrapping_add(0xb57d_e1f3_f82c_b33f))
            ^ (u64::from(label).wrapping_mul(0xa24b_aed4_963e_e407))
            ^ ((output.len() as u64)
                .wrapping_mul(0x1656_67b1_9e37_79f9)
                .wrapping_add(0x0d4c_d3e7_b14a_36d7));
        let mut offset = 0;
        while offset < output.len() {
            seed = seed.wrapping_add(GOLDEN_GAMMA);
            let block = splitmix64(seed).to_le_bytes();
            let take = (output.len() - offset).min(8);
            output[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
        }
    }
}

/// PSK-derived shaped profile (profile.go NewProfile).
#[derive(Clone)]
pub struct ShapedProfile {
    namespaces: Namespaces,
    generator: u32,
    pad_min: i64,
    pad_max: i64,
    pad_count: u32,
    pad_interval: u32,
    small_limit: i64,
    bit_min: u32,
    bit_max: u32,
    prefix_min_record: i64,
    prefix_max_record: i64,
    mix_mode: u32,
    mix_rounds: u32,
    mix_stride: i64,
    mix_offset_base: i64,
    mix_block: i64,
    chunk_policy: u32,
    pub chunk_initial: i64,
    first_record_cap: i64,
    chunk_max: i64,
    chunk_step: i64,
    chunk_jitter: i64,
    pub idle_reset_sec: i64,
    write_policy: u32,
    write_first: u32,
    chunk_buckets: [i64; 8],
    write_buckets: [i64; 8],
    write_seq: [i64; 8],
    write_jitter: i64,
    write_jitter_pct: i64,
    g: [i64; 6],
    pub salt_block_len: usize,
    mix_stride_handshake: i64,
    mix_rounds_handshake: u32,
}

impl ShapedProfile {
    pub fn new(psk: &[u8]) -> Self {
        let mut hasher = Blake2b::<blake2::digest::consts::U32>::new();
        hasher.update(PROFILE_SEED);
        hasher.update(psk);
        let secret: [u8; 32] = hasher.finalize().into();
        let ns = Namespaces::new(&secret);

        let pad_min = pick(ns.prf_static(LABEL_PAD_MIN, 0), 0x18, 0xa0);
        let pad_max =
            (pad_min + pick(ns.prf_static(LABEL_PAD_MAX, 0), 0xa0, 0x3c0)).min(MAX_EXTRA_PADDING);

        let prefix_min_hs = pick(
            ns.prf_static(LABEL_PREFIX_MIN, HANDSHAKE_DOMAIN),
            0x10,
            0x60,
        );
        let prefix_max_hs = (prefix_min_hs
            + pick(
                ns.prf_static(LABEL_PREFIX_MAX, HANDSHAKE_DOMAIN),
                0x10,
                0xa0,
            ))
        .min(0x80);
        let prefix_min_hs = prefix_min_hs.min(prefix_max_hs);
        let salt_prefix_len = pick(
            ns.prf_static(LABEL_RECORD_PREFIX, HANDSHAKE_DOMAIN),
            prefix_min_hs,
            prefix_max_hs,
        );
        let salt_block_len = (16 + salt_prefix_len) as usize;

        let mix_rounds_handshake =
            pick_u32(ns.prf_static(LABEL_MIX_ROUNDS, MIX_HANDSHAKE_DOMAIN), 1, 4);
        let mix_stride_handshake = pick(
            ns.prf_static(LABEL_MIX_STRIDE, MIX_HANDSHAKE_DOMAIN),
            0x11,
            0xfb,
        );

        let prefix_min_record = pick(ns.prf_static(LABEL_PREFIX_MIN, 0), 0x08, 0x50);
        let prefix_max_record =
            (prefix_min_record + pick(ns.prf_static(LABEL_PREFIX_MAX, 0), 0x10, 0xa0)).min(0x80);
        let prefix_min_record = prefix_min_record.min(prefix_max_record);

        let chunk_initial =
            pick(ns.prf_static(LABEL_CHUNK_INITIAL, 0), 0x200, 0x05b4).clamp(0x60, 0x05b4);
        let first_record_cap = pick(
            ns.prf_static(LABEL_CHUNK_FIRST_CAP, CHUNK_INITIAL_DOMAIN),
            0x100,
            0x300,
        )
        .min(chunk_initial.min(0x300))
        .max(0x100);
        let chunk_max = pick(ns.prf_static(LABEL_CHUNK_MAX, 0), 0x2000, 0x3fff).max(chunk_initial);

        let mut profile = Self {
            namespaces: ns,
            generator: ns.prf_static(LABEL_GENERATOR, 0) & 3,
            pad_min,
            pad_max,
            pad_count: pick_u32(ns.prf_static(LABEL_PAD_COUNT, 0), 2, 8),
            pad_interval: pick_u32(ns.prf_static(LABEL_PAD_INTERVAL, 0), 2, 0x0b),
            small_limit: pick(ns.prf_static(LABEL_SMALL_LIMIT, 0), 0x60, 0x300),
            bit_min: pick_u32(ns.prf_static(LABEL_BIT_MIN, 0), 0x18, 0x29),
            bit_max: pick_u32(ns.prf_static(LABEL_BIT_MAX, 0), 0x3a, 0x4c),
            prefix_min_record,
            prefix_max_record,
            mix_mode: ns.prf_static(LABEL_MIX_MODE, 0) % 3,
            mix_rounds: pick_u32(ns.prf_static(LABEL_MIX_ROUNDS, 0), 1, 3),
            mix_stride: pick(ns.prf_static(LABEL_MIX_STRIDE, 0), 2, 13),
            mix_offset_base: pick(ns.prf_static(LABEL_MIX_OFFSET_BASE, 0), 0, 15),
            mix_block: pick(ns.prf_static(LABEL_MIX_BLOCK, 0), 8, 0x40),
            chunk_policy: ns.prf_static(LABEL_CHUNK_POLICY, 0) % 3,
            chunk_initial,
            first_record_cap,
            chunk_max,
            chunk_step: pick(ns.prf_static(LABEL_CHUNK_STEP, 0), 0x400, 0x1000).min(0x0b68),
            chunk_jitter: pick(ns.prf_static(LABEL_CHUNK_JITTER, 0), 0x10, 0xc0).min(0x0b6),
            idle_reset_sec: pick(ns.prf_static(LABEL_IDLE_RESET, 0), 0x0c, 0x5a),
            write_policy: ns.prf_static(LABEL_WRITE_POLICY, 0) % 3,
            write_first: pick_u32(ns.prf_static(LABEL_WRITE_FIRST, 0), 4, 8),
            chunk_buckets: [0; 8],
            write_buckets: [0; 8],
            write_seq: [0; 8],
            write_jitter: pick(ns.prf_static(LABEL_WRITE_JITTER, 0), 0x08, 0x60),
            write_jitter_pct: pick(ns.prf_static(LABEL_WRITE_POLICY, 0x504c), 8, 0x30),
            g: [
                pick(ns.prf_static(LABEL_GENERATOR, 1), 0x18, 0x80),
                pick(ns.prf_static(LABEL_GENERATOR, 2), 0x10, 0x60),
                pick(ns.prf_static(LABEL_GENERATOR, 3), 0x10, 0x60),
                pick(ns.prf_static(LABEL_GENERATOR, 4), 0x00, 0x09),
                pick(ns.prf_static(LABEL_GENERATOR, 5), 0x01, 0x08),
                pick(ns.prf_static(LABEL_GENERATOR, 6), 0x07, 0x17),
            ],
            salt_block_len,
            mix_stride_handshake,
            mix_rounds_handshake,
        };
        for index in 0..8 {
            profile.chunk_buckets[index] = pick(
                ns.prf_static(LABEL_CHUNK_BUCKET, index as u32),
                0x1000,
                chunk_max,
            );
            profile.write_buckets[index] = pick(
                ns.prf_static(LABEL_WRITE_BUCKET, index as u32),
                0x140,
                0x05b4,
            );
            profile.write_seq[index] =
                pick(ns.prf_static(LABEL_WRITE_SEQ, index as u32), 0x168, 0x05b4);
        }
        profile
    }

    pub fn record_prefix_len(&self, seq: u32) -> usize {
        pick(
            self.namespaces.prf32(LABEL_RECORD_PREFIX, seq, 0),
            self.prefix_min_record,
            self.prefix_max_record,
        ) as usize
    }

    /// profile.go chunkPayloadLimit.
    pub fn chunk_payload_limit(&self, seq: u32, mut chunk_size: i64) -> i64 {
        if chunk_size == 0 {
            chunk_size = self.chunk_initial;
        }
        match self.chunk_policy {
            1 => {
                let index = (self
                    .namespaces
                    .prf32(LABEL_CHUNK_SIZE, seq, chunk_size as u32)
                    % 8) as usize;
                chunk_size = self.chunk_buckets[index];
            }
            2 => {
                let raw = self
                    .namespaces
                    .prf32(LABEL_CHUNK_JITTER_V, seq, chunk_size as u32);
                chunk_size +=
                    i64::from(raw % ((self.chunk_jitter * 2 + 1) as u32)) - self.chunk_jitter;
            }
            _ => {}
        }
        chunk_size.clamp(0x40, self.chunk_max)
    }

    pub fn next_chunk_size(&self, chunk_size: i64) -> i64 {
        if chunk_size == 0 {
            self.chunk_initial
        } else {
            (chunk_size + self.chunk_step).min(self.chunk_max)
        }
    }

    pub fn first_record_cap(&self) -> i64 {
        self.first_record_cap
    }

    /// profile.go paddingLen. `total_len` is the salt block
    /// length on the first record, else 0.
    pub fn padding_len(
        &self,
        seq: u32,
        payload_len: i64,
        prefix_len: i64,
        salt_prefix_len: i64,
        total_len: i64,
    ) -> usize {
        let mut padding_len = 0i64;
        if seq < self.pad_count
            || (payload_len > 0 && payload_len <= self.small_limit)
            || (self.pad_interval > 0 && seq.is_multiple_of(self.pad_interval))
        {
            padding_len = pick(
                self.namespaces
                    .prf32(LABEL_PAYLOAD_PAD, seq, payload_len as u32),
                self.pad_min,
                self.pad_max,
            );
        }
        let payload_tag_len = if payload_len > 0 { 16 } else { 0 };
        // HeaderCipherLen = 7-byte header + 16-byte tag.
        let frame_len = total_len + prefix_len + 23 + padding_len + payload_len + payload_tag_len;
        let target_len = self.write_target(seq, frame_len);
        if target_len > frame_len {
            padding_len += (target_len - frame_len).min(MAX_EXTRA_PADDING);
        }
        if total_len > 0 {
            padding_len = self.first_record_padding_len(
                padding_len,
                prefix_len,
                salt_prefix_len,
                payload_len,
            );
        }
        padding_len.min(0xffff) as usize
    }

    fn write_target(&self, seq: u32, frame_len: i64) -> i64 {
        if frame_len > 0x05b3 {
            return frame_len.min(0xffff);
        }
        let mut target_len = if seq < self.write_first {
            self.write_seq[seq as usize]
        } else {
            let index = (self
                .namespaces
                .prf32(LABEL_WRITE_TARGET, seq, frame_len as u32)
                % 8) as usize;
            self.write_buckets[index]
        };
        if self.write_policy == 2 {
            let raw = self.namespaces.prf32(LABEL_WRITE_JITTER_V, seq, 0);
            let jitter = i64::from(raw % ((self.write_jitter * 2 + 1) as u32)) - self.write_jitter;
            target_len = (target_len + jitter).max(1);
        }
        let spread =
            MAX_EXTRA_PADDING.min((frame_len as u64 * self.write_jitter_pct as u64 / 100) as i64);
        if self
            .namespaces
            .prf32(LABEL_WRITE_TARGET, seq, spread as u32)
            & 1
            == 0
        {
            if target_len + spread <= 0xffff {
                target_len += spread;
            } else {
                target_len = 0xffff;
            }
        } else {
            let half_spread = spread >> 1;
            if target_len > half_spread {
                target_len -= half_spread;
            }
        }
        while target_len >= 0 && frame_len > target_len {
            let index = (self
                .namespaces
                .prf32(LABEL_WRITE_NEXT, seq, target_len as u32)
                % 8) as usize;
            let mut next_len = self.write_buckets[index];
            if next_len <= target_len {
                next_len = target_len + self.pad_max;
                if next_len > 0xffff {
                    return 0xffff;
                }
            }
            target_len = next_len;
        }
        target_len
    }

    fn first_record_padding_len(
        &self,
        padding_len: i64,
        prefix_len: i64,
        salt_prefix_len: i64,
        payload_len: i64,
    ) -> i64 {
        let overhead_len = salt_prefix_len + prefix_len + padding_len;
        let threshold_input = payload_len + if payload_len == 0 { 0x27 } else { 0x37 };
        let threshold = ((threshold_input * 25 + 0x4a) / 75).max(0xc0);
        if overhead_len >= threshold {
            return padding_len;
        }
        let mut target_padding_len = threshold - salt_prefix_len - prefix_len;
        let max_padding_len = self.pad_max + MAX_EXTRA_PADDING;
        if max_padding_len <= target_padding_len {
            target_padding_len = max_padding_len;
        }
        if target_padding_len > 0xfffe {
            return padding_len;
        }
        target_padding_len
    }

    /// profile.go fillPadding: deterministic shaped filler.
    pub fn fill_padding(&self, seq: u32, output: &mut [u8]) {
        if output.is_empty() {
            return;
        }
        self.namespaces.prf_bytes(LABEL_PADDING, seq, output);
        match self.generator {
            0 => {
                let bit_count = pick_u32(
                    self.namespaces.prf32(LABEL_BIT_PERCENT, seq, 0),
                    self.bit_min,
                    self.bit_max,
                );
                let scaled = i64::from(bit_count) * 8;
                let mut rotate = 1i64;
                if scaled > 0x31 {
                    rotate = 7;
                    if scaled <= 0x02ed {
                        rotate = (scaled + 0x32) / 100;
                    }
                }
                for (index, value) in output.iter_mut().enumerate() {
                    let original = *value;
                    let raw = (i64::from(original) + index as i64) as u8;
                    let table_row = rotate.max(1) as usize;
                    let table_value =
                        BIT_ROTATE_TABLE[table_row * 16 + usize::from((raw ^ original) & 0x0f)];
                    *value = table_value.rotate_left(u32::from((raw ^ (original >> 4)) & 7));
                }
            }
            1 => {
                let (g1, g2, g3) = (self.g[0], self.g[1], self.g[2]);
                for (index, value) in output.iter_mut().enumerate() {
                    let original = *value;
                    let bucket = i64::from(original) % (g1 + g2 + g3);
                    *value = if bucket < g1 {
                        pick(
                            u32::from((i64::from(original) + index as i64) as u8),
                            0x20,
                            0x7e,
                        ) as u8
                    } else if bucket < g1 + g2 {
                        pick(
                            u32::from((i64::from(original) ^ index as i64) as u8),
                            0x80,
                            0xbf,
                        ) as u8
                    } else {
                        pick(
                            u32::from((i64::from(original) + index as i64 * 7) as u8),
                            0xc0,
                            0xff,
                        ) as u8
                    };
                }
            }
            2 => {
                for (index, value) in output.iter_mut().enumerate() {
                    let original = i64::from(*value);
                    let low = ((original & 0x0f) + self.g[3] + (index as i64 & 1)) % 10;
                    let high = (original + ((index as i64 & 3) << 4) + 0x30) & 0xf0;
                    *value = (high | low) as u8;
                }
            }
            _ => {
                let mut motif = [0u8; 32];
                self.namespaces.prf_bytes(LABEL_MOTIF, seq, &mut motif);
                let mut motif_len = (self.g[4] * 4) as usize;
                if motif_len == 0 {
                    motif_len = 4;
                }
                let period = self.g[5].max(5) as usize;
                let mut block_offset = 0usize;
                let mut motif_offset = 0usize;
                for (index, value) in output.iter_mut().enumerate() {
                    if block_offset < period - 3 {
                        *value = (((self.g[4] + 3) * index as i64) as u8)
                            ^ motif[motif_offset % motif.len()];
                    } else if block_offset < period - 1 {
                        *value = 0x30 | (*value % 10);
                    }
                    block_offset += 1;
                    if block_offset == period {
                        block_offset = 0;
                    }
                    motif_offset += 1;
                    if motif_offset == motif_len {
                        motif_offset = 0;
                    }
                }
            }
        }
    }

    /// mixing.go mixPaddingPayload (its own inverse).
    pub fn mix_padding_payload(&self, seq: u32, padding: &mut [u8], payload_cipher: &mut [u8]) {
        let n = padding.len().min(payload_cipher.len());
        if n == 0 {
            return;
        }
        for round in 0..self.mix_rounds {
            match self.mix_mode {
                0 => self.mix_fixed_stride(round, padding, payload_cipher, n),
                1 => self.mix_alternating_block(round, padding, payload_cipher, n),
                _ => self.mix_prf_stride(seq, round, padding, payload_cipher, n),
            }
        }
    }

    fn mix_fixed_stride(&self, round: u32, padding: &mut [u8], cipher: &mut [u8], n: usize) {
        let stride = (self.mix_stride + i64::from(round % 3)).max(1) as usize;
        if stride == 1 {
            padding[..n].swap_with_slice(&mut cipher[..n]);
            return;
        }
        let mut off = (self.mix_offset_base as usize) % stride;
        while off < n {
            std::mem::swap(&mut padding[off], &mut cipher[off]);
            off += stride;
        }
    }

    fn mix_alternating_block(&self, round: u32, padding: &mut [u8], cipher: &mut [u8], n: usize) {
        let block = self.mix_block as usize;
        let mut off = (round as usize & 1) * block;
        while off + block <= n {
            padding[off..off + block].swap_with_slice(&mut cipher[off..off + block]);
            off += block * 2;
        }
    }

    fn mix_prf_stride(
        &self,
        seq: u32,
        round: u32,
        padding: &mut [u8],
        cipher: &mut [u8],
        n: usize,
    ) {
        let stride = (self.mix_stride + i64::from(round % 3)).max(1) as usize;
        if stride == 1 {
            padding[..n].swap_with_slice(&mut cipher[..n]);
            return;
        }
        let raw = self.namespaces.prf32(LABEL_MIX_OFFSET, seq, round);
        let mut off = ((u64::from(raw) + self.mix_offset_base as u64) % stride as u64) as usize;
        while off < n {
            std::mem::swap(&mut padding[off], &mut cipher[off]);
            off += stride;
        }
    }

    fn shuffle_perm(&self, length: usize) -> Vec<u8> {
        let mut out: Vec<u8> = (0..length).map(|i| i as u8).collect();
        if length == 0 {
            return out;
        }
        let rounds = if self.mix_rounds_handshake == 0 {
            1
        } else {
            self.mix_rounds_handshake
        };
        for round in 0..rounds {
            let domain = MIX_HANDSHAKE_DOMAIN + round;
            for i in 0..length {
                let span = (length - i) as u64;
                let raw = salt_shuffle_prf(self.namespaces.salt, domain, i as u32);
                let j = i + (u64::from(raw) % span) as usize;
                out.swap(i, j);
            }
        }
        out
    }

    fn salt_mask(&self, index: u32) -> u8 {
        let prf = prf32_fold(
            self.namespaces.salt,
            LABEL_MOTIF,
            u64::from(MIX_HANDSHAKE_DOMAIN),
            u64::from(index),
        );
        (index as u8).wrapping_mul(self.mix_stride_handshake as u8) ^ (prf as u8)
    }

    /// salt.go extractSalt.
    pub fn extract_salt(&self, block: &[u8]) -> [u8; 16] {
        let perm = self.shuffle_perm(block.len());
        let mut out = [0u8; 16];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = self.salt_mask(i as u32) ^ block[usize::from(perm[i])];
        }
        out
    }

    /// salt.go writeSaltBlock.
    pub fn write_salt_block(&self, salt: &[u8; 16], block: &mut [u8]) {
        let perm = self.shuffle_perm(block.len());
        for (i, byte) in salt.iter().enumerate() {
            block[usize::from(perm[i])] = self.salt_mask(i as u32) ^ byte;
        }
    }
}

fn salt_shuffle_prf(ns_salt: u64, domain: u32, index: u32) -> u32 {
    let rdx = u64::from(index).wrapping_mul(COEF_B).wrapping_add(ADD_B);
    let rdi = ns_salt ^ SALT_NS_XOR;
    let rsi = u64::from(domain).wrapping_mul(COEF_A).wrapping_add(ADD_A);
    let y = splitmix64((rdx ^ rdi) ^ rsi);
    (y ^ (y >> 32)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_is_deterministic_and_salt_round_trips() {
        for psk in [
            &b"snell-psk-123456"[..],
            b"another-password-0123456789",
            b"x",
        ] {
            let a = ShapedProfile::new(psk);
            let b = ShapedProfile::new(psk);
            assert_eq!(a.salt_block_len, b.salt_block_len);
            assert!((32..=144).contains(&a.salt_block_len));
            assert_eq!(a.record_prefix_len(0), b.record_prefix_len(0));
            assert_eq!(
                a.padding_len(0, 40, 16, 32, 48),
                b.padding_len(0, 40, 16, 32, 48)
            );
            let salt = [7u8; 16];
            let mut block = vec![0u8; a.salt_block_len];
            a.fill_padding(0xffffffff, &mut block);
            a.write_salt_block(&salt, &mut block);
            assert_eq!(b.extract_salt(&block), salt);
            // Mixing is an involution.
            let mut padding: Vec<u8> = (0..200).map(|i| i as u8).collect();
            let mut cipher: Vec<u8> = (0..180).map(|i| (255 - i) as u8).collect();
            let (p0, c0) = (padding.clone(), cipher.clone());
            a.mix_padding_payload(3, &mut padding, &mut cipher);
            a.mix_padding_payload(3, &mut padding, &mut cipher);
            assert_eq!(padding, p0);
            assert_eq!(cipher, c0);
            // Padding filler is deterministic per seq.
            let mut x = vec![0u8; 64];
            let mut y = vec![0u8; 64];
            a.fill_padding(5, &mut x);
            b.fill_padding(5, &mut y);
            assert_eq!(x, y);
        }
    }
}
