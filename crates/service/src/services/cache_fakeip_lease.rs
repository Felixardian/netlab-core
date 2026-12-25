// FakeIP durable lease, batch 1: consistency core.
//
// Replaces the former pending-queue persistence (allocate
// in memory, queue, flush up to 250ms later, answer the
// DNS query before anything was durable). With
// store_fakeip enabled an allocation is now a lease:
//
// - The address is chosen inside the write transaction
//   (existing domain mapping wins, otherwise the cursor
//   advances past occupied addresses), never in memory
//   first, so a failed commit cannot leave a phantom
//   mapping that a later hit would return unpersisted.
// - Both index directions (official fakeip_address /
//   fakeip_domain4 / fakeip_domain6 buckets), the
//   allocation cursors, the official fakeip_metadata,
//   and the lease metadata (generation, config
//   fingerprint, per-address lease record) commit in
//   ONE bbolt transaction through CacheFile::transact.
// - Requests group-commit: a bounded queue (4096
//   waiters), batches of at most 128 leases / 256KiB
//   estimated, a 2ms collection window, one transaction
//   per batch. Every waiter gets a commit_ack only
//   after apply+fsync; the DNS layer answers only after
//   the ack, and a commit failure or a full queue is a
//   SERVFAIL, never an unpersisted address.
// - Single-flight: concurrent requests for the same
//   (domain, family) join one queued lease and share
//   its ack, including while its batch is committing.
// - The cursor never wraps and never reuses an occupied
//   address; a full pool fails the request (stated
//   deviation from official wrap-reuse; ownership /
//   safe recycling is batch 2, startup recovery barrier
//   and corruption handling batch 3, performance
//   acceptance batch 4).
//
// Compatibility: the official buckets and metadata keep
// their exact shape, so an official/older kernel reads
// the mappings and cursors as before. Lease state lives
// in the extra top-level `fakeip_lease` bucket (the
// unknown-bucket cleanup preserves the fakeip_ prefix);
// a kernel that does not know it may drop it, losing
// only generation/fingerprint/lease records, never the
// mappings. A pre-lease database needs no migration
// transaction up front: load_fakeip stamps lease meta
// (generation 1, current fingerprint, cursors from the
// official metadata) when ranges match, existing
// mappings are adopted as-is, and a lease record is
// backfilled the first time a legacy mapping is leased
// again. A fingerprint mismatch inside a lease
// transaction fails closed (SERVFAIL) instead of
// allocating into a range the persisted state was not
// built for; the range-change reset itself stays in
// load_fakeip, which bumps the generation.
//
// Cost accounting (batch 4 measures on device; nothing
// here claims to be faster): group commit trades a
// fixed 2ms collection window plus one fsync wait on
// the query path for at most one transaction per 128
// allocations instead of one per allocation (write
// amplification ~1/128 of per-query sync commits in a
// burst, identical for an isolated query). The queue
// bound caps waiter memory at 4096 x (domain <= 255B +
// overhead) ~ 1.5MiB worst case. Fsync count, hence
// flash wear and wakeups, is bounded by batches, not
// queries; an idle kernel commits nothing.

#[allow(unused_imports)]
use super::*;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64};

/// Group-commit bounds (batch 1 parameters).
pub(crate) const LEASE_BATCH_MAX: usize = 128;
pub(crate) const LEASE_BATCH_BYTES: usize = 256 * 1024;
pub(crate) const LEASE_QUEUE_MAX: usize = 4096;
pub(crate) const LEASE_WINDOW: Duration = Duration::from_millis(2);

pub(crate) const LEASE_META_KEY: &[u8] = b"lease_meta";
const LEASE_META_MAGIC: &[u8; 4] = b"FLS1";
const LEASE_RECORD_MAGIC: &[u8; 4] = b"FLR1";

#[derive(Debug, Clone)]
pub(crate) struct LeaseRequest {
    pub(crate) domain: String,
    pub(crate) v6: bool,
    pub(crate) base: u128,
    pub(crate) prefix: u32,
    pub(crate) bits: u32,
}

impl LeaseRequest {
    fn estimated_bytes(&self) -> usize {
        // Domain plus index/record overhead, for the
        // 256KiB batch cap.
        self.domain.len() + 96
    }
}

type LeaseAck = Result<std::net::IpAddr, String>;
type LeaseWaiters = Arc<Mutex<Vec<tokio::sync::oneshot::Sender<LeaseAck>>>>;

struct LeaseEntry {
    request: LeaseRequest,
    waiters: LeaseWaiters,
}

#[derive(Default)]
struct LeaseQueueState {
    pending: VecDeque<LeaseEntry>,
    pending_bytes: usize,
    /// (domain, v6) -> waiters of the queued or
    /// committing lease; the single-flight join point.
    in_flight: HashMap<(String, bool), LeaseWaiters>,
    /// Total waiters (queued + committing): the 4096
    /// bound is on memory, so duplicates count too.
    waiters: usize,
    leader_active: bool,
}

pub(crate) struct LeaseQueue {
    state: Mutex<LeaseQueueState>,
    /// Wakes the leader early when a batch fills.
    full_notify: Arc<tokio::sync::Notify>,
    /// Committed batches (evidence for tests/metrics).
    commits: AtomicU64,
    /// Test hooks: fail the next batch commit, or delay
    /// it. Inert in production (never set outside tests).
    fail_next_commit: AtomicBool,
    commit_delay_ms: AtomicU64,
}

impl LeaseQueue {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(LeaseQueueState::default()),
            full_notify: Arc::new(tokio::sync::Notify::new()),
            commits: AtomicU64::new(0),
            fail_next_commit: AtomicBool::new(false),
            commit_delay_ms: AtomicU64::new(0),
        }
    }
}

/// Persisted lease metadata (fakeip_lease/lease_meta).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LeaseMeta {
    pub(crate) generation: u64,
    pub(crate) fingerprint: u64,
    pub(crate) cursor4: u128,
    pub(crate) cursor6: u128,
}

impl LeaseMeta {
    fn encode(&self, updated_ms: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(60);
        out.extend_from_slice(LEASE_META_MAGIC);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.fingerprint.to_be_bytes());
        out.extend_from_slice(&self.cursor4.to_be_bytes());
        out.extend_from_slice(&self.cursor6.to_be_bytes());
        out.extend_from_slice(&updated_ms.to_be_bytes());
        out
    }

    pub(crate) fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != 60 || &data[..4] != LEASE_META_MAGIC {
            return None;
        }
        Some(Self {
            generation: u64::from_be_bytes(data[4..12].try_into().ok()?),
            fingerprint: u64::from_be_bytes(data[12..20].try_into().ok()?),
            cursor4: u128::from_be_bytes(data[20..36].try_into().ok()?),
            cursor6: u128::from_be_bytes(data[36..52].try_into().ok()?),
        })
    }
}

/// Config fingerprint over everything that changes
/// allocation semantics: both ranges (base + prefix +
/// presence). FNV-1a; a change detector, not a MAC.
pub(crate) fn lease_fingerprint(range4: Option<(u128, u32)>, range6: Option<(u128, u32)>) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for range in [range4, range6] {
        match range {
            None => mix(&[0]),
            Some((base, prefix)) => {
                mix(&[1]);
                mix(&base.to_be_bytes());
                mix(&prefix.to_be_bytes());
            }
        }
    }
    hash
}

fn lease_record(generation: u64, fingerprint: u64, allocated_ms: u64, domain: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(25 + domain.len());
    out.extend_from_slice(LEASE_RECORD_MAGIC);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&fingerprint.to_be_bytes());
    out.extend_from_slice(&allocated_ms.to_be_bytes());
    // Flags byte reserved for batch 2 ownership state.
    out.push(0);
    out.extend_from_slice(domain.as_bytes());
    out
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl CacheFile {
    /// Lease one durable fake address for `domain`
    /// (qtype A/AAAA, range base/prefix/bits as parsed
    /// by the DNS layer). Resolves only after the group
    /// commit containing this lease is applied and
    /// fsynced; Err means the caller must SERVFAIL and
    /// must not answer with any address.
    pub fn lease_fakeip(
        self: &Arc<Self>,
        domain: &str,
        qtype: u16,
        base: u128,
        prefix: u32,
        bits: u32,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<std::net::IpAddr, CoreError>> + Send>,
    > {
        let request = LeaseRequest {
            domain: domain.trim_end_matches('.').to_string(),
            v6: qtype != 1,
            base,
            prefix,
            bits,
        };
        match self.enqueue_lease(request) {
            Err(error) => Box::pin(async move { Err(msg(error)) }),
            Ok((receiver, leader)) => {
                if leader {
                    let cache = self.clone();
                    if tokio::runtime::Handle::try_current().is_ok() {
                        // Detached: cancelling the leader's
                        // DNS query must not strand the
                        // batch's other waiters.
                        tokio::spawn(async move { cache.drive_lease_queue().await });
                    } else {
                        // No runtime (sync embedder): drive
                        // inline rather than strand waiters.
                        std::thread::sleep(LEASE_WINDOW);
                        self.drive_lease_queue_blocking();
                    }
                }
                Box::pin(async move {
                    receiver
                        .await
                        .map_err(|_| msg("fakeip lease dropped before commit"))?
                        .map_err(msg)
                })
            }
        }
    }

    /// Enqueue one lease (or join its single-flight).
    /// Returns the ack receiver and whether the caller
    /// became the group-commit leader.
    pub(crate) fn enqueue_lease(
        &self,
        request: LeaseRequest,
    ) -> Result<(tokio::sync::oneshot::Receiver<LeaseAck>, bool), String> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let queue = &self.fakeip_lease;
        let (leader, batch_full) = {
            let mut state = queue.state.lock().unwrap();
            if state.waiters >= LEASE_QUEUE_MAX {
                return Err(format!(
                    "fakeip lease queue full ({LEASE_QUEUE_MAX}); refusing unpersisted allocation"
                ));
            }
            state.waiters += 1;
            let key = (request.domain.clone(), request.v6);
            if let Some(waiters) = state.in_flight.get(&key) {
                waiters.lock().unwrap().push(sender);
                (false, false)
            } else {
                let waiters: LeaseWaiters = Arc::new(Mutex::new(vec![sender]));
                state.in_flight.insert(key, waiters.clone());
                state.pending_bytes += request.estimated_bytes();
                state.pending.push_back(LeaseEntry { request, waiters });
                let batch_full = state.pending.len() >= LEASE_BATCH_MAX
                    || state.pending_bytes >= LEASE_BATCH_BYTES;
                let leader = !state.leader_active;
                state.leader_active = true;
                (leader, batch_full)
            }
        };
        if batch_full {
            queue.full_notify.notify_waiters();
        }
        Ok((receiver, leader))
    }

    async fn drive_lease_queue(self: Arc<Self>) {
        // Collection window: give a burst 2ms to coalesce
        // into one transaction; a full batch commits now.
        let full = {
            let state = self.fakeip_lease.state.lock().unwrap();
            state.pending.len() >= LEASE_BATCH_MAX || state.pending_bytes >= LEASE_BATCH_BYTES
        };
        if !full {
            let notify = self.fakeip_lease.full_notify.clone();
            let _ = tokio::time::timeout(LEASE_WINDOW, notify.notified()).await;
        }
        loop {
            let batch = self.drain_lease_batch();
            if batch.is_empty() {
                if self.finish_lease_leader() {
                    return;
                }
                continue;
            }
            let cache = self.clone();
            let requests: Vec<LeaseRequest> =
                batch.iter().map(|entry| entry.request.clone()).collect();
            // Commit (apply+fsync) off the async worker.
            let results = tokio::task::spawn_blocking(move || cache.commit_lease_batch(&requests))
                .await
                .unwrap_or_else(|_| {
                    batch
                        .iter()
                        .map(|_| Err("fakeip lease commit task failed".to_string()))
                        .collect()
                });
            self.deliver_lease_batch(batch, results);
        }
    }

    fn drive_lease_queue_blocking(&self) {
        loop {
            let batch = self.drain_lease_batch();
            if batch.is_empty() {
                if self.finish_lease_leader() {
                    return;
                }
                continue;
            }
            let requests: Vec<LeaseRequest> =
                batch.iter().map(|entry| entry.request.clone()).collect();
            let results = self.commit_lease_batch(&requests);
            self.deliver_lease_batch(batch, results);
        }
    }

    /// Leader exit check, atomic with enqueue: clear
    /// leader_active only if nothing is pending, so an
    /// enqueue racing the exit either is seen here or
    /// becomes the next leader itself. Entries arriving
    /// during a commit do not spawn a second driver.
    fn finish_lease_leader(&self) -> bool {
        let mut state = self.fakeip_lease.state.lock().unwrap();
        if state.pending.is_empty() {
            state.leader_active = false;
            true
        } else {
            false
        }
    }

    /// Take the next batch (<=128 leases, <=256KiB
    /// estimated).
    fn drain_lease_batch(&self) -> Vec<LeaseEntry> {
        let mut state = self.fakeip_lease.state.lock().unwrap();
        let mut batch = Vec::new();
        let mut bytes = 0usize;
        while let Some(entry) = state.pending.front() {
            let entry_bytes = entry.request.estimated_bytes();
            if !batch.is_empty()
                && (batch.len() >= LEASE_BATCH_MAX || bytes + entry_bytes > LEASE_BATCH_BYTES)
            {
                break;
            }
            bytes += entry_bytes;
            let entry = state.pending.pop_front().unwrap();
            state.pending_bytes -= entry_bytes;
            batch.push(entry);
        }
        batch
    }

    fn deliver_lease_batch(&self, batch: Vec<LeaseEntry>, results: Vec<LeaseAck>) {
        // Remove single-flight keys before acking: a
        // duplicate arriving after this point enqueues a
        // fresh lease, whose transaction sees the
        // committed mapping and returns the same address.
        {
            let mut state = self.fakeip_lease.state.lock().unwrap();
            for entry in &batch {
                state
                    .in_flight
                    .remove(&(entry.request.domain.clone(), entry.request.v6));
            }
        }
        for (entry, result) in batch.into_iter().zip(results) {
            let waiters = std::mem::take(&mut *entry.waiters.lock().unwrap());
            {
                let mut state = self.fakeip_lease.state.lock().unwrap();
                state.waiters -= waiters.len();
            }
            for waiter in waiters {
                let _ = waiter.send(result.clone());
            }
        }
    }

    /// Fail every queued (not yet committing) lease:
    /// clear/reset paths. A batch already inside its
    /// transaction is serialized by the commit lock
    /// against the reset transaction instead.
    pub(crate) fn fail_queued_leases(&self, reason: &str) {
        let entries: Vec<LeaseEntry> = {
            let mut state = self.fakeip_lease.state.lock().unwrap();
            let entries: Vec<LeaseEntry> = state.pending.drain(..).collect();
            state.pending_bytes = 0;
            for entry in &entries {
                state
                    .in_flight
                    .remove(&(entry.request.domain.clone(), entry.request.v6));
            }
            entries
        };
        for entry in entries {
            let waiters = std::mem::take(&mut *entry.waiters.lock().unwrap());
            {
                let mut state = self.fakeip_lease.state.lock().unwrap();
                state.waiters -= waiters.len();
            }
            for waiter in waiters {
                let _ = waiter.send(Err(reason.to_string()));
            }
        }
    }

    /// One group commit: allocate/adopt every request in
    /// a single transaction and return per-request acks.
    /// Synchronous (apply+fsync inside transact).
    pub(crate) fn commit_lease_batch(&self, batch: &[LeaseRequest]) -> Vec<LeaseAck> {
        let queue = &self.fakeip_lease;
        let delay = queue.commit_delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        if queue.fail_next_commit.swap(false, Ordering::SeqCst) {
            return batch
                .iter()
                .map(|_| Err("fakeip lease commit failed (injected)".to_string()))
                .collect();
        }
        let batch: Vec<LeaseRequest> = batch.to_vec();
        let outcome = self.transact(|tx, state| {
            let fingerprint = lease_fingerprint(state.fakeip_range4, state.fakeip_range6);
            let existing_meta = tx
                .get_path(&[BUCKET_FAKEIP_LEASE], LEASE_META_KEY)?
                .and_then(|data| LeaseMeta::decode(&data));
            if let Some(meta) = existing_meta {
                if meta.fingerprint != fingerprint {
                    // Persisted leases were built for a
                    // different range config and load_fakeip
                    // has not reset them: fail closed.
                    return Ok(batch
                        .iter()
                        .map(|_| {
                            Err(
                                "fakeip lease config fingerprint mismatch; refusing allocation"
                                    .to_string(),
                            )
                        })
                        .collect::<Vec<LeaseAck>>());
                }
            }
            // Cursor floor: lease meta, in-memory counters,
            // and the official metadata current addresses
            // (a pre-lease database carries only the last).
            let (mut cursor4, mut cursor6) = match existing_meta {
                Some(meta) => (meta.cursor4, meta.cursor6),
                None => (0, 0),
            };
            cursor4 = cursor4.max(state.fakeip_next4 as u128);
            cursor6 = cursor6.max(state.fakeip_next6);
            if let Some((_, _, current4, current6)) = tx
                .get_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA)?
                .and_then(|data| Self::parse_fakeip_metadata(&data))
            {
                if let (Some((base, _)), Some(current)) = (state.fakeip_range4, current4) {
                    cursor4 = cursor4.max(current.saturating_sub(base));
                }
                if let (Some((base, _)), Some(current)) = (state.fakeip_range6, current6) {
                    cursor6 = cursor6.max(current.saturating_sub(base));
                }
            }
            let generation = existing_meta.map(|meta| meta.generation).unwrap_or(1);
            let allocated_ms = now_ms();
            let mut results: Vec<LeaseAck> = Vec::with_capacity(batch.len());
            for request in &batch {
                results.push(Self::lease_one(
                    tx,
                    request,
                    generation,
                    fingerprint,
                    allocated_ms,
                    &mut cursor4,
                    &mut cursor6,
                )?);
            }
            let meta = LeaseMeta {
                generation,
                fingerprint,
                cursor4,
                cursor6,
            };
            tx.put_path(
                &[BUCKET_FAKEIP_LEASE],
                LEASE_META_KEY,
                &meta.encode(allocated_ms),
            )?;
            // Official metadata in the same transaction:
            // counters only move forward. (If apply then
            // fails, the in-memory counters keep the gap;
            // addresses are never reused either way.)
            state.fakeip_next4 = state.fakeip_next4.max(cursor4.min(u32::MAX as u128) as u32);
            state.fakeip_next6 = state.fakeip_next6.max(cursor6);
            let metadata = Self::fakeip_metadata_bytes(state);
            tx.put_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA, &metadata)?;
            Ok(results)
        });
        queue.commits.fetch_add(1, Ordering::SeqCst);
        match outcome {
            Ok(Some(results)) => results,
            Ok(None) => batch
                .iter()
                .map(|_| {
                    Err("cache_file corrupted and reset; fakeip lease not persisted".to_string())
                })
                .collect(),
            Err(error) => batch
                .iter()
                .map(|_| Err(format!("fakeip lease commit failed: {error}")))
                .collect(),
        }
    }

    /// Allocate or adopt one lease inside `tx`. Per-
    /// request failures (pool exhausted) do not abort
    /// the batch transaction.
    #[allow(clippy::too_many_arguments)]
    fn lease_one(
        tx: &mut crate::bbolt_db::WriteTx,
        request: &LeaseRequest,
        generation: u64,
        fingerprint: u64,
        allocated_ms: u64,
        cursor4: &mut u128,
        cursor6: &mut u128,
    ) -> Result<LeaseAck, String> {
        let domain_bucket = if request.v6 {
            BUCKET_FAKEIP_DOMAIN6
        } else {
            BUCKET_FAKEIP_DOMAIN4
        };
        // Adopt an existing consistent mapping (restart,
        // single-flight loser, pre-lease database),
        // backfilling its lease record in this commit.
        if let Some(address) = tx.get_path(&[domain_bucket], request.domain.as_bytes())? {
            let want_len = if request.v6 { 16 } else { 4 };
            if address.len() == want_len
                && tx.get_path(&[BUCKET_FAKEIP], &address)?.as_deref()
                    == Some(request.domain.as_bytes())
            {
                if tx.get_path(&[BUCKET_FAKEIP_LEASE], &address)?.is_none() {
                    tx.put_path(
                        &[BUCKET_FAKEIP_LEASE],
                        &address,
                        &lease_record(generation, fingerprint, allocated_ms, &request.domain),
                    )?;
                }
                let ip = if request.v6 {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                        <[u8; 16]>::try_from(address.as_slice()).unwrap(),
                    ))
                } else {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                        <[u8; 4]>::try_from(address.as_slice()).unwrap(),
                    ))
                };
                return Ok(Ok(ip));
            }
        }
        let host_bits = request.bits.saturating_sub(request.prefix);
        let range_size: u128 = if host_bits >= 128 {
            u128::MAX
        } else {
            1u128 << host_bits
        };
        let network = if host_bits >= 128 {
            0
        } else {
            request.base & !(range_size - 1)
        };
        // Usable offsets 2..=range_size-2 (network,
        // network+1 and broadcast/last reserved, as
        // official). No wrap, no reuse: past the end the
        // request fails instead of evicting an owner.
        let max_offset = range_size.saturating_sub(2);
        let cursor = if request.v6 { cursor6 } else { cursor4 };
        let mut offset = (*cursor).max(1) + 1;
        let ip = loop {
            if offset > max_offset {
                return Ok(Err(format!(
                    "fakeip pool exhausted for {}; refusing to reuse an address",
                    request.domain
                )));
            }
            let value = network + offset;
            let address: Vec<u8> = if request.v6 {
                value.to_be_bytes().to_vec()
            } else {
                (value as u32).to_be_bytes().to_vec()
            };
            // Skip addresses already owned (legacy wrap
            // allocations can sit ahead of the cursor).
            // The metadata key shares this bucket; its
            // length never collides with an address key.
            if tx.get_path(&[BUCKET_FAKEIP], &address)?.is_none() {
                *cursor = offset;
                break if request.v6 {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(value))
                } else {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(value as u32))
                };
            }
            offset += 1;
        };
        put_fakeip(tx, ip, &request.domain)?;
        let address: Vec<u8> = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        tx.put_path(
            &[BUCKET_FAKEIP_LEASE],
            &address,
            &lease_record(generation, fingerprint, allocated_ms, &request.domain),
        )?;
        Ok(Ok(ip))
    }

    /// Stamp lease meta for a pre-lease database whose
    /// ranges match (load_fakeip): generation 1, current
    /// fingerprint, cursors from the official metadata.
    /// Existing mappings are adopted untouched. No-op
    /// when lease meta already exists.
    pub(crate) fn stamp_lease_meta_if_absent(&self, next4: u32, next6: u128) {
        let _ = self.transact(|tx, state| {
            if tx
                .get_path(&[BUCKET_FAKEIP_LEASE], LEASE_META_KEY)?
                .is_some()
            {
                return Ok(());
            }
            let meta = LeaseMeta {
                generation: 1,
                fingerprint: lease_fingerprint(state.fakeip_range4, state.fakeip_range6),
                cursor4: (state.fakeip_next4.max(next4)) as u128,
                cursor6: state.fakeip_next6.max(next6),
            };
            tx.put_path(
                &[BUCKET_FAKEIP_LEASE],
                LEASE_META_KEY,
                &meta.encode(now_ms()),
            )?;
            Ok(())
        });
    }

    /// Reset all fakeip storage in one transaction
    /// (clash flush / range-change reset): official
    /// buckets and lease bucket drop together, and the
    /// new lease meta carries generation+1 under the
    /// current fingerprint so stale lease records from
    /// before the reset are distinguishable.
    pub(crate) fn reset_fakeip_storage(&self) {
        self.fail_queued_leases("fakeip reset before lease commit");
        let _ = self.transact(|tx, state| {
            let generation = tx
                .get_path(&[BUCKET_FAKEIP_LEASE], LEASE_META_KEY)?
                .and_then(|data| LeaseMeta::decode(&data))
                .map(|meta| meta.generation + 1)
                .unwrap_or(1);
            tx.delete_bucket_path(&[BUCKET_FAKEIP])?;
            tx.delete_bucket_path(&[BUCKET_FAKEIP_DOMAIN4])?;
            tx.delete_bucket_path(&[BUCKET_FAKEIP_DOMAIN6])?;
            tx.delete_bucket_path(&[BUCKET_FAKEIP_LEASE])?;
            state.fakeip_next4 = 0;
            state.fakeip_next6 = 0;
            if state.fakeip_range4.is_some() || state.fakeip_range6.is_some() {
                let meta = LeaseMeta {
                    generation,
                    fingerprint: lease_fingerprint(state.fakeip_range4, state.fakeip_range6),
                    cursor4: 0,
                    cursor6: 0,
                };
                tx.put_path(
                    &[BUCKET_FAKEIP_LEASE],
                    LEASE_META_KEY,
                    &meta.encode(now_ms()),
                )?;
            }
            Ok(())
        });
    }

    #[cfg(test)]
    pub(crate) fn lease_meta(&self) -> Option<LeaseMeta> {
        self.with_db(|db| db.get_path(&[BUCKET_FAKEIP_LEASE], LEASE_META_KEY))?
            .and_then(|data| LeaseMeta::decode(&data))
    }

    #[cfg(test)]
    pub(crate) fn lease_commits(&self) -> u64 {
        self.fakeip_lease.commits.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cache(name: &str) -> (Arc<CacheFile>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "netlab-fakeip-lease-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let logger = Arc::new(common::Logger::new(true, None, None, false, false).unwrap());
        let cache = CacheFile::open(
            dir.join("cache.db").to_string_lossy().into_owned(),
            String::new(),
            true,
            false,
            false,
            Duration::from_secs(60),
            0,
            Duration::ZERO,
            logger,
        )
        .unwrap();
        // 198.18.0.0/15 and fd00::/64-ish test ranges.
        cache.set_fakeip_ranges(
            Some((0xc612_0000, 15)),
            Some((0xfd00_0000_0000_0000_0000_0000_0000_0000, 64)),
        );
        (Arc::new(cache), dir)
    }

    fn request(domain: &str) -> LeaseRequest {
        LeaseRequest {
            domain: domain.to_string(),
            v6: false,
            base: 0xc612_0000,
            prefix: 15,
            bits: 32,
        }
    }

    #[tokio::test]
    async fn concurrent_same_domain_single_flight() {
        let (cache, dir) = test_cache("single-flight");
        // Deterministic single-flight: 32 raw enqueues for
        // one domain collapse into one queued lease before
        // any driver runs (the async burst shape is covered
        // by the group-commit test below).
        let mut receivers = Vec::new();
        for _ in 0..32 {
            let (receiver, _) = cache.enqueue_lease(request("same.example")).unwrap();
            receivers.push(receiver);
        }
        {
            let state = cache.fakeip_lease.state.lock().unwrap();
            assert_eq!(state.pending.len(), 1);
            assert_eq!(state.waiters, 32);
        }
        cache.drive_lease_queue_blocking();
        let mut ips = Vec::new();
        for receiver in receivers {
            ips.push(receiver.await.unwrap().unwrap());
        }
        assert!(ips.iter().all(|ip| *ip == ips[0]), "{ips:?}");
        assert_eq!(ips[0].to_string(), "198.18.0.2");
        // One lease, one commit for the whole burst.
        assert_eq!(cache.lease_commits(), 1);
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 1);
        assert_eq!(map["same.example#4"], "198.18.0.2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn group_commit_batch_atomic_and_failure_invisible() {
        let (cache, dir) = test_cache("batch-atomic");
        // A batch dropped before commit (crash before the
        // transaction) leaves nothing visible.
        let dropped: Vec<LeaseRequest> = (0..8)
            .map(|i| request(&format!("drop{i}.example")))
            .collect();
        drop(dropped);
        let (map, _, _) = cache.load_fakeip();
        assert!(map.is_empty());
        // Injected commit failure: every waiter errors,
        // nothing persists, the cursor is not consumed.
        cache
            .fakeip_lease
            .fail_next_commit
            .store(true, Ordering::SeqCst);
        let err = cache
            .lease_fakeip("fail.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("commit failed"), "{err}");
        let (map, _, _) = cache.load_fakeip();
        assert!(map.is_empty(), "failed commit leaked {map:?}");
        // A 64-lease burst commits as one batch; all
        // mappings and both index directions survive.
        let mut joins = Vec::new();
        for i in 0..64 {
            let cache = cache.clone();
            joins.push(tokio::spawn(async move {
                cache
                    .lease_fakeip(&format!("host{i}.example"), 1, 0xc612_0000, 15, 32)
                    .await
                    .unwrap()
            }));
        }
        let mut seen = std::collections::HashSet::new();
        for join in joins {
            assert!(seen.insert(join.await.unwrap()));
        }
        assert_eq!(seen.len(), 64);
        assert!(
            seen.contains(&"198.18.0.2".parse::<std::net::IpAddr>().unwrap()),
            "cursor consumed by failed commit: {seen:?}"
        );
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map.len(), 64);
        assert_eq!(next4, 65);
        let meta = cache.lease_meta().expect("lease meta persisted");
        assert_eq!(meta.generation, 1);
        assert_eq!(meta.cursor4, 65);
        assert_eq!(
            meta.fingerprint,
            lease_fingerprint(
                Some((0xc612_0000, 15)),
                Some((0xfd00_0000_0000_0000_0000_0000_0000_0000, 64))
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn queue_full_refuses_and_batch_caps() {
        let (cache, dir) = test_cache("queue-full");
        // Raw enqueues never drive the leader, so the
        // queue fills deterministically.
        let mut receivers = Vec::new();
        for i in 0..LEASE_QUEUE_MAX {
            let (receiver, _) = cache
                .enqueue_lease(request(&format!("q{i}.example")))
                .unwrap();
            receivers.push(receiver);
        }
        let err = cache
            .enqueue_lease(request("overflow.example"))
            .unwrap_err();
        assert!(err.contains("queue full"), "{err}");
        // Duplicates count toward the bound too.
        assert!(cache.enqueue_lease(request("q0.example")).is_err());
        // Batch drain caps at 128.
        let batch = cache.drain_lease_batch();
        assert_eq!(batch.len(), LEASE_BATCH_MAX);
        cache.fail_queued_leases("test cleanup");
        drop(receivers);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pool_exhaustion_fails_without_reuse() {
        let (cache, dir) = test_cache("pool-full");
        // /30: usable offsets {2} only.
        cache.set_fakeip_ranges(Some((0xc612_0000, 30)), None);
        let first = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap();
        assert_eq!(first.to_string(), "198.18.0.2");
        let err = cache
            .lease_fakeip("b.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("pool exhausted"), "{err}");
        // The owner keeps its address; no eviction.
        let again = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap();
        assert_eq!(again, first);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn legacy_database_adopted_and_backfilled() {
        let (cache, dir) = test_cache("legacy");
        // Pre-lease shape: official buckets + metadata
        // only, cursor at offset 2, no lease bucket.
        cache
            .transact(|tx, state| {
                put_fakeip(tx, "198.18.0.2".parse().unwrap(), "old.example")?;
                state.fakeip_next4 = 2;
                let metadata = CacheFile::fakeip_metadata_bytes(state);
                tx.put_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA, &metadata)?;
                Ok(())
            })
            .unwrap()
            .unwrap();
        assert!(cache.lease_meta().is_none());
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map["old.example#4"], "198.18.0.2");
        assert_eq!(next4, 2);
        // load stamps lease meta (generation 1) without
        // touching the mapping.
        let meta = cache.lease_meta().expect("stamped at load");
        assert_eq!(meta.generation, 1);
        assert_eq!(meta.cursor4, 2);
        // Re-leasing the legacy domain adopts the address
        // and backfills its lease record; a new domain
        // continues past the cursor.
        let adopted = cache
            .lease_fakeip("old.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(adopted.to_string(), "198.18.0.2");
        let record = cache
            .with_db(|db| db.get_path(&[BUCKET_FAKEIP_LEASE], &[198, 18, 0, 2]))
            .flatten()
            .expect("lease record backfilled");
        assert_eq!(&record[..4], LEASE_RECORD_MAGIC);
        let fresh = cache
            .lease_fakeip("new.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(fresh.to_string(), "198.18.0.3");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fingerprint_mismatch_fails_closed_then_reset_bumps_generation() {
        let (cache, dir) = test_cache("fingerprint");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(cache.lease_meta().unwrap().generation, 1);
        // Range config changes without load_fakeip reset:
        // allocation refuses rather than mixing ranges.
        cache.set_fakeip_ranges(Some((0xc614_0000, 15)), None);
        let err = cache
            .lease_fakeip("b.example", 1, 0xc614_0000, 15, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("fingerprint mismatch"), "{err}");
        // load_fakeip performs the official range reset
        // and bumps the generation under the new config.
        let (map, _, _) = cache.load_fakeip();
        assert!(map.is_empty());
        let meta = cache.lease_meta().expect("meta after reset");
        assert_eq!(meta.generation, 2);
        assert_eq!(meta.cursor4, 0);
        let ip = cache
            .lease_fakeip("b.example", 1, 0xc614_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(ip.to_string(), "198.20.0.2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v6_lease_and_bidirectional_consistency() {
        let (cache, dir) = test_cache("v6");
        let ip6 = cache
            .lease_fakeip(
                "dual.example",
                28,
                0xfd00_0000_0000_0000_0000_0000_0000_0000,
                64,
                128,
            )
            .await
            .unwrap();
        assert_eq!(ip6.to_string(), "fd00::2");
        let ip4 = cache
            .lease_fakeip("dual.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(ip4.to_string(), "198.18.0.2");
        // load_fakeip only returns mappings whose two
        // index directions agree.
        let (map, _, next6) = cache.load_fakeip();
        assert_eq!(map.len(), 2);
        assert_eq!(map["dual.example#6"], "fd00::2");
        assert_eq!(next6, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
