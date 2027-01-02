//! Internal loopback AES-128-GCM tunnel bench, same shape as the Clash
//! Core post: packet payload 4064 bytes, 1/4/8/32 connections, up/down.
//!
//! 口径 (what is actually measured):
//! - Data never leaves the process: no TUN, no socket, no network.
//! - Per packet: copy the 4064-byte template into a work buffer, then
//!   AES-128-GCM in-place (detached tag) with the same `aes-gcm` 0.10
//!   crate the kernel uses. Template stays hot in cache, so this is a
//!   hot-cache internal ceiling, not real-network throughput.
//! - Up (mode 0) = encrypt (sending side), nonce increments per packet.
//! - Down (mode 1) = decrypt+verify (receiving side). The template is a
//!   pre-encrypted packet, so the nonce is fixed across packets; nonce
//!   reuse is bench-only and does not change the crypto cost.
//! - Throughput counts payload bits only (4064 * 8 per packet), tag
//!   bytes excluded, matching the post's Gbit/s payload figure.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

pub const PACKET: usize = 4064;

fn template() -> Vec<u8> {
    // Deterministic pseudo-random fill (xorshift), incompressible-ish.
    let mut v = vec![0u8; PACKET];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for chunk in v.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_le_bytes()[..chunk.len()]);
    }
    v
}

fn worker(decrypt: bool, deadline: Instant, barrier: Arc<Barrier>, seed: u8) -> u64 {
    let key = [0x42u8 ^ seed; 16];
    let cipher = Aes128Gcm::new_from_slice(&key).expect("key");
    let plain = template();
    let mut buf = vec![0u8; PACKET];
    // For decrypt mode the template must be a valid ciphertext + tag.
    let (src, fixed_tag) = if decrypt {
        buf.copy_from_slice(&plain);
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&[7u8; 12]), b"", &mut buf)
            .expect("pre-encrypt");
        (buf.clone(), tag)
    } else {
        (plain, Tag::default())
    };

    barrier.wait();
    let mut packets: u64 = 0;
    let mut checksum: u8 = 0;
    let mut nonce = [0u8; 12];
    nonce[11] = seed;
    'outer: loop {
        // Check the clock every 256 packets; Instant::now() per packet
        // would measurably tax a ~1-3 us packet.
        for _ in 0..256 {
            buf.copy_from_slice(&src);
            if decrypt {
                cipher
                    .decrypt_in_place_detached(
                        Nonce::from_slice(&[7u8; 12]),
                        b"",
                        &mut buf,
                        &fixed_tag,
                    )
                    .expect("decrypt");
            } else {
                // Increment nonce (little-endian counter in last 8 bytes).
                let mut c = u64::from_le_bytes(nonce[4..12].try_into().unwrap());
                c = c.wrapping_add(1);
                nonce[4..12].copy_from_slice(&c.to_le_bytes());
                let tag = cipher
                    .encrypt_in_place_detached(Nonce::from_slice(&nonce), b"", &mut buf)
                    .expect("encrypt");
                checksum ^= tag[0];
            }
            checksum ^= buf[0] ^ buf[PACKET - 1];
            packets += 1;
        }
        if Instant::now() >= deadline {
            break 'outer;
        }
    }
    black_box(checksum);
    packets
}

/// Run one phase. Returns payload throughput in Gbit/s.
pub fn run_phase(connections: usize, decrypt: bool, warmup: Duration, measure: Duration) -> f64 {
    let run = |dur: Duration| -> (u64, Duration) {
        let barrier = Arc::new(Barrier::new(connections + 1));
        let start = Instant::now() + Duration::from_millis(50);
        let deadline = start + dur;
        let mut handles = Vec::with_capacity(connections);
        for i in 0..connections {
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                worker(decrypt, deadline, b, i as u8)
            }));
        }
        barrier.wait();
        let t0 = Instant::now();
        let packets: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        (packets, t0.elapsed())
    };
    if !warmup.is_zero() {
        let _ = run(warmup);
    }
    let (packets, elapsed) = run(measure);
    // Workers run until `deadline` measured from barrier release +50ms
    // offset; elapsed from barrier release is the honest denominator.
    packets as f64 * PACKET as f64 * 8.0 / elapsed.as_secs_f64() / 1e9
}

/// JNI entry: nativeRun(connections, mode, warmupMs, measureMs) -> Gbit/s.
/// mode 0 = up/encrypt, 1 = down/decrypt.
#[no_mangle]
pub extern "C" fn Java_com_rsbox_loopbench_MainActivity_nativeRun(
    _env: *mut std::ffi::c_void,
    _this: *mut std::ffi::c_void,
    connections: i32,
    mode: i32,
    warmup_ms: i32,
    measure_ms: i32,
) -> f64 {
    run_phase(
        connections.max(1) as usize,
        mode == 1,
        Duration::from_millis(warmup_ms.max(0) as u64),
        Duration::from_millis(measure_ms.max(1) as u64),
    )
}
