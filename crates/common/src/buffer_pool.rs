//! Global bounded buffer pool (detail batch 4).
//!
//! Official sing uses sync.Pool (common/buf/alloc.go).
//! Here checked-out and idle slabs are separate: three size
//! classes, a hard per-class cap so a burst cannot pin
//! unbounded resident memory, idle expiry down to a
//! low-water mark so peak buffers are released after the
//! burst instead of being held for the process lifetime,
//! and oversized (grown) buffers are dropped on return
//! rather than pooled. Contents are not zeroed on return
//! (same trade-off as Go's sync.Pool; buffers only ever
//! hold relay/sniff bytes inside this process).

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Size classes in bytes.
const CLASSES: [usize; 3] = [4 * 1024, 16 * 1024, 64 * 1024];
/// Keep small slabs for short relays and sniffing. Eight desktop
/// (four Android) bulk slabs cover four (two) full-duplex relays.
/// Idle payload caps are 1280 KiB and 640 KiB respectively. These
/// limits never constrain checked-out buffers or connection counts.
#[cfg(target_os = "android")]
const CAPS: [usize; 3] = [32, 16, 4];
#[cfg(not(target_os = "android"))]
const CAPS: [usize; 3] = [64, 32, 8];
/// Entries idle longer than this are evicted down to the
/// low-water mark (cap/4) on the next acquire/return, so a
/// peak burst releases its buffers without a timer task.
const IDLE_EXPIRY: Duration = Duration::from_secs(30);

struct Pool {
    entries: [Vec<(Vec<u8>, Instant)>; 3],
    caps: [usize; 3],
    /// Buffers dropped on return because the class was at
    /// cap or the buffer had grown past its class (peak
    /// release evidence; also asserted in tests).
    dropped_peak: u64,
    reused: u64,
}

impl Pool {
    fn new(caps: [usize; 3]) -> Self {
        Pool {
            entries: [Vec::new(), Vec::new(), Vec::new()],
            caps,
            dropped_peak: 0,
            reused: 0,
        }
    }

    fn class_of(capacity: usize) -> Option<usize> {
        CLASSES.iter().position(|&class| capacity <= class)
    }

    fn low_water(&self, class: usize) -> usize {
        (self.caps[class] / 4).max(1)
    }

    /// Evict expired entries beyond the low-water mark,
    /// oldest first. Returns how many were released.
    fn evict_expired(&mut self, now: Instant) -> usize {
        let mut released = 0;
        for class in 0..CLASSES.len() {
            let low = self.low_water(class);
            let entries = &mut self.entries[class];
            if entries.len() <= low {
                continue;
            }
            // Stop at the first fresh entry. Drain the expired prefix
            // together so the newer buffers only move once under the lock.
            let expired = entries[..entries.len() - low]
                .iter()
                .take_while(|(_, at)| now.duration_since(*at) >= IDLE_EXPIRY)
                .count();
            if expired != 0 {
                entries.drain(..expired);
                released += expired;
            }
        }
        released
    }

    fn acquire(&mut self, min_capacity: usize, now: Instant) -> (Vec<u8>, Option<usize>) {
        self.evict_expired(now);
        let Some(class) = Self::class_of(min_capacity) else {
            // Above the largest class: exact allocation,
            // never pooled.
            return (Vec::with_capacity(min_capacity), None);
        };
        if let Some((mut buf, _)) = self.entries[class].pop() {
            buf.clear();
            self.reused += 1;
            (buf, Some(class))
        } else {
            (Vec::with_capacity(CLASSES[class]), Some(class))
        }
    }

    fn release(&mut self, mut buf: Vec<u8>, class: Option<usize>, now: Instant) {
        self.evict_expired(now);
        let Some(class) = class else {
            self.dropped_peak += 1;
            return;
        };
        // The caller can grow, shrink or replace the Vec. Only a
        // class-sized allocation can satisfy the next checkout and
        // keep the byte accounting accurate.
        if buf.capacity() != CLASSES[class] || self.entries[class].len() >= self.caps[class] {
            self.dropped_peak += 1;
            return;
        }
        buf.clear();
        self.entries[class].push((buf, now));
    }

    /// Graded trim (detail batch 6): Moderate keeps the
    /// low-water marks so the next burst still reuses
    /// buffers; Low/Critical empty the pool entirely —
    /// under real pressure the retained ≤640KiB (Android
    /// caps) matters more than one reallocation round.
    fn trim_level(&mut self, level: crate::memory_trim::MemoryTrimLevel) -> usize {
        use crate::memory_trim::MemoryTrimLevel;
        let mut released = 0;
        for class in 0..CLASSES.len() {
            let keep = match level {
                MemoryTrimLevel::Moderate => self.low_water(class),
                MemoryTrimLevel::Low | MemoryTrimLevel::Critical => 0,
            };
            let entries = &mut self.entries[class];
            if entries.len() > keep {
                let count = entries.len() - keep;
                entries.drain(..count);
                released += count;
            }
        }
        released
    }

    fn pooled(&self) -> (usize, usize) {
        let mut count = 0;
        let mut bytes = 0;
        for class in 0..CLASSES.len() {
            count += self.entries[class].len();
            bytes += self.entries[class].len() * CLASSES[class];
        }
        (count, bytes)
    }
}

fn global() -> &'static Mutex<Pool> {
    static POOL: OnceLock<Mutex<Pool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(Pool::new(CAPS)))
}

/// A buffer checked out of the global pool. Derefs to the
/// inner `Vec<u8>` (length 0 on checkout, capacity at
/// least the requested class); dropping returns it to the
/// pool subject to the cap/growth rules above.
pub struct PooledBuffer {
    buf: Option<Vec<u8>>,
    class: Option<usize>,
}

impl std::ops::Deref for PooledBuffer {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        self.buf.as_ref().expect("pooled buffer present")
    }
}

impl std::ops::DerefMut for PooledBuffer {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        self.buf.as_mut().expect("pooled buffer present")
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            // A poisoned lock only loses the buffer.
            if let Ok(mut pool) = global().lock() {
                pool.release(buf, self.class, Instant::now());
            }
        }
    }
}

/// Check out a buffer with at least `min_capacity`
/// capacity from the global pool.
pub fn acquire_buffer(min_capacity: usize) -> PooledBuffer {
    let (buf, class) = global()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .acquire(min_capacity, Instant::now());
    PooledBuffer {
        buf: Some(buf),
        class,
    }
}

/// (pooled count, pooled bytes, hard cap bytes) of the
/// global pool. Pooled bytes never exceed the cap.
pub fn buffer_pool_stats() -> (usize, usize, usize) {
    let cap_bytes: usize = CLASSES
        .iter()
        .zip(CAPS.iter())
        .map(|(class, cap)| class * cap)
        .sum();
    let (count, bytes) = global()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .pooled();
    (count, bytes, cap_bytes)
}

/// Release pooled buffers down to the low-water marks
/// immediately; returns how many were released.
pub fn trim_buffer_pool() -> usize {
    trim_buffer_pool_level(crate::memory_trim::MemoryTrimLevel::Moderate)
}

/// Graded pool trim for host memory-pressure signals;
/// returns how many buffers were released.
pub fn trim_buffer_pool_level(level: crate::memory_trim::MemoryTrimLevel) -> usize {
    global()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .trim_level(level)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_cap_peak_release_and_reuse() {
        let mut pool = Pool::new([2, 2, 2]);
        let now = Instant::now();
        // Burst: check out 6 of the 64KiB class, return all;
        // only the cap (2) is retained, the peak is dropped.
        let held: Vec<(Vec<u8>, Option<usize>)> =
            (0..6).map(|_| pool.acquire(64 * 1024, now)).collect();
        for (buf, class) in held {
            pool.release(buf, class, now);
        }
        assert_eq!(pool.pooled(), (2, 2 * 64 * 1024));
        assert_eq!(pool.dropped_peak, 4);
        // Reuse: next acquire takes a pooled buffer.
        let (buf, class) = pool.acquire(32 * 1024, now);
        assert_eq!(pool.reused, 1);
        assert!(buf.capacity() >= 64 * 1024);
        // Grown past its class: dropped, not pooled.
        let mut grown = buf;
        grown.reserve(128 * 1024);
        pool.release(grown, class, now);
        assert_eq!(pool.pooled().0, 1);
        assert_eq!(pool.dropped_peak, 5);
        // Oversized request: exact, unpooled.
        let (buf, class) = pool.acquire(256 * 1024, now);
        assert_eq!(class, None);
        pool.release(buf, class, now);
        assert_eq!(pool.dropped_peak, 6);
    }

    #[test]
    fn pool_rejects_replaced_storage_and_bounds_idle_payload() {
        let now = Instant::now();
        let mut pool = Pool::new(CAPS);
        let (mut buf, class) = pool.acquire(4096, now);
        // A PooledBuffer dereferences to a Vec, so a caller can take it.
        let _taken = std::mem::take(&mut buf);
        pool.release(buf, class, now);
        assert_eq!(pool.pooled(), (0, 0));
        for (i, size) in CLASSES.iter().copied().enumerate() {
            let held: Vec<_> = (0..=CAPS[i]).map(|_| pool.acquire(size, now)).collect();
            for (buf, class) in held {
                assert!(buf.capacity() >= size);
                pool.release(buf, class, now);
            }
        }
        let max = if cfg!(target_os = "android") {
            640
        } else {
            1280
        } * 1024;
        assert_eq!(pool.pooled().1, max);
        assert_eq!(pool.dropped_peak, 1 + CLASSES.len() as u64);
        pool.trim_level(crate::memory_trim::MemoryTrimLevel::Moderate);
        assert_eq!(pool.pooled().1, max / 4);
    }

    #[test]
    fn pool_idle_expiry_and_trim_to_low_water() {
        let mut pool = Pool::new([8, 8, 8]);
        let start = Instant::now();
        let held: Vec<_> = (0..8).map(|_| pool.acquire(4096, start)).collect();
        for (buf, class) in held {
            pool.release(buf, class, start);
        }
        assert_eq!(pool.pooled().0, 8);
        // Before expiry nothing is evicted on acquire.
        let (buf, class) = pool.acquire(4096, start + Duration::from_secs(10));
        pool.release(buf, class, start + Duration::from_secs(10));
        assert_eq!(pool.pooled().0, 8);
        // After expiry, eviction keeps only low-water (2)
        // plus the buffer just returned.
        let later = start + IDLE_EXPIRY + Duration::from_secs(1);
        let (buf, class) = pool.acquire(4096, later);
        assert!(pool.pooled().0 <= 2, "pooled={}", pool.pooled().0);
        pool.release(buf, class, later);
        // Explicit trim shrinks to low-water immediately.
        let held: Vec<_> = (0..6).map(|_| pool.acquire(4096, later)).collect();
        for (buf, class) in held {
            pool.release(buf, class, later);
        }
        assert!(pool.pooled().0 > 2);
        pool.trim_level(crate::memory_trim::MemoryTrimLevel::Moderate);
        assert_eq!(pool.pooled().0, 2);
    }

    #[test]
    fn pool_trim_levels_are_graded() {
        use crate::memory_trim::MemoryTrimLevel;
        let mut pool = Pool::new([8, 8, 8]);
        let now = Instant::now();
        let held: Vec<_> = (0..8).map(|_| pool.acquire(4096, now)).collect();
        for (buf, class) in held {
            pool.release(buf, class, now);
        }
        assert_eq!(pool.pooled().0, 8);
        // Moderate: down to low-water (8/4=2), reuse kept.
        assert_eq!(pool.trim_level(MemoryTrimLevel::Moderate), 6);
        assert_eq!(pool.pooled().0, 2);
        // Low/Critical: pool emptied.
        assert_eq!(pool.trim_level(MemoryTrimLevel::Low), 2);
        assert_eq!(pool.pooled().0, 0);
        let held: Vec<_> = (0..4).map(|_| pool.acquire(4096, now)).collect();
        for (buf, class) in held {
            pool.release(buf, class, now);
        }
        assert_eq!(pool.trim_level(MemoryTrimLevel::Critical), 4);
        assert_eq!(pool.pooled().0, 0);
    }

    #[test]
    fn global_pool_stays_within_cap() {
        let held: Vec<PooledBuffer> = (0..40).map(|_| acquire_buffer(64 * 1024)).collect();
        drop(held);
        let (count, bytes, cap_bytes) = buffer_pool_stats();
        assert!(bytes <= cap_bytes, "bytes={bytes} cap={cap_bytes}");
        assert!(count <= CAPS.iter().sum::<usize>());
        let _ = trim_buffer_pool();
    }
}
