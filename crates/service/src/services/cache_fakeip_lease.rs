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
// - The cursor never wraps; a full pool fails the
//   request unless batch 2 recycling can reassign an
//   expired, unreferenced lease (stated deviation from
//   official wrap-reuse; startup recovery barrier and
//   corruption handling batch 3, performance acceptance
//   batch 4).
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
// Batch 2 (ownership / safe recycling) builds on the
// batch 1 core below:
//
// - A lease expires FAKEIP_LEASE_TTL_MS (7d) after its
//   last renewal. Renewal is allocation, re-lease/adopt
//   (the adopt path rewrites allocated_ms), and a DNS
//   hit past the half-TTL threshold (dns layer re-leases
//   once per threshold period; hits otherwise write
//   nothing). An actively resolved domain therefore
//   never expires.
// - Active connections hold the lease: dial / packet /
//   TUN-flow setup that reverse-maps a fake address
//   acquires a FakeIpLeaseHold (refcount in the
//   ownership registry) and keeps it for the session
//   lifetime (stream/packet-conn wrapper, flow verdict).
//   Acquisition verifies the persisted ip->domain
//   mapping under the registry lock; recycling holds
//   the same lock across candidate selection and its
//   commit, so a hold either lands before the recycle
//   decision (and blocks it) or observes the new owner
//   and fails explicitly instead of dialing a stale
//   mapping. After the last hold drops, a grace period
//   (the 600s DNS answer TTL) must pass before the
//   address is recyclable, covering clients reconnecting
//   from a cached answer.
// - Recycling happens only under pool pressure (cursor
//   exhausted): the batch first commits normally, then
//   exhausted requests retry in a second transaction
//   under the registry lock. A candidate must be
//   expired, unreferenced, past grace, generation- and
//   fingerprint-consistent with lease meta, and
//   bidirectionally consistent; the oldest such lease
//   in the requested range is reassigned in that same
//   transaction (old domain index deleted, both index
//   directions, lease record and meta/cursor rewritten
//   together). No candidate means SERVFAIL: an active
//   or unexpired lease is never reused. The cursor
//   never wraps or moves backward; recycled addresses
//   sit behind it.
// - Cost: one hashmap entry per fake address with a
//   live or recently released hold (pruned in the
//   recycle pass), one snapshot read per fake-IP
//   connection setup, and an O(lease-bucket) candidate
//   scan only in a recycle transaction (pool already
//   exhausted; one scan serves the whole batch).
//   Registered in docs/parity; batch 4 measures.
//
// Batch 3 (startup recovery barrier / corruption)
// builds on the batch 1+2 core below; the recovery
// validation/repair itself lives in cache_fakeip.rs
// (load_fakeip), this file carries the barrier:
//
// - The barrier starts closed: no lease or hold is
//   served until load_fakeip recovery has validated
//   (or repaired / safely reset) the persisted state
//   and proved cursor/index/lease consistency. A query
//   arriving before that SERVFAILs explicitly instead
//   of allocating ephemerally or adopting an unverified
//   mapping. Recovery and clear re-close the barrier
//   and bump an in-process epoch; queued leases fail,
//   a batch already committing checks the epoch inside
//   its transaction (a lease that started before a
//   clear can never land after it), and the ack path
//   re-checks the epoch before the DNS layer may
//   answer/insert the mapping.
// - Inside a lease transaction, a missing or corrupt
//   lease meta after recovery is corruption, not a
//   fresh database: allocation fails closed instead of
//   silently restarting the generation at 1 (which
//   could resurrect stale-generation records as
//   current). Adopt validates the mapping is in the
//   requested range at a usable offset, deletes a
//   dangling domain index without touching another
//   owner's address index, and rewrites a stale /
//   corrupt / future-dated lease record instead of
//   leaving it unrenewable and unrecyclable forever.
//
// Batch 4 (performance / compatibility acceptance)
// closes three registered residuals with small fixes
// and measures the rest (docs/parity addendum):
//
// - Release grace is a monotonic deadline, not wall
//   clock: a forward wall-clock jump can still expire
//   a lease early (persisted allocated_ms must be wall
//   time to survive restarts), but it can no longer
//   also cancel the 600s post-release grace that
//   protects a client reconnecting from a cached
//   answer; active holds were already jump-proof.
// - A mapping epoch bumps whenever persisted mappings
//   are recycled, cleared, or dropped/reset by
//   recovery repair. The DNS layer records the epoch
//   at insert and revalidates a hit through the lease
//   path once the epoch has moved, closing the
//   recycle-commit -> in-memory-eviction window (and
//   the second-engine stale-table variant) instead of
//   answering a recycled address until renewal.
// - A lease whose range is not the durable store's
//   configured range for its family fails closed:
//   the official three buckets + one metadata carry
//   exactly one range pair, so a second distinct
//   range previously allocated into shared-cursor
//   space that recovery then deleted as out-of-range.
//   Ephemeral mode is unchanged (official wrap).
//
// Cost accounting (batch 4 measures locally, Android
// UNVERIFIED; nothing here claims to be faster):
// group commit trades a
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

/// After the last active hold on an address drops, this
/// long must pass before it may be recycled (the 600s
/// TTL of a fakeip DNS answer: a client may still
/// reconnect from its cached answer).
pub(crate) const LEASE_RELEASE_GRACE_MS: u64 = 600_000;

/// Active-ownership registry entry (batch 2): live
/// connection references plus when the last one dropped
/// (grace accounting). Entries with no references are
/// pruned in the recycle pass once past grace.
#[derive(Default)]
pub(crate) struct OwnershipEntry {
    pub(crate) refs: u32,
    /// Monotonic release-grace deadline (batch 4):
    /// wall-clock jumps must not shorten the grace.
    /// None while referenced (or never released).
    pub(crate) grace_until: Option<Instant>,
}

pub(crate) type OwnershipRegistry = Arc<Mutex<HashMap<std::net::IpAddr, OwnershipEntry>>>;

/// One active connection's hold on a fakeip lease
/// (batch 2 ownership). While any hold on an address
/// lives, that lease is never recycled, expired or not.
/// Dropping the last hold starts the release grace.
/// Engine wrappers keep this for the TCP stream / UDP
/// session / TUN flow lifetime.
pub struct FakeIpLeaseHold {
    ip: std::net::IpAddr,
    registry: OwnershipRegistry,
}

impl FakeIpLeaseHold {
    pub fn ip(&self) -> std::net::IpAddr {
        self.ip
    }
}

impl Drop for FakeIpLeaseHold {
    fn drop(&mut self) {
        if let Ok(mut registry) = self.registry.lock() {
            if let Some(entry) = registry.get_mut(&self.ip) {
                entry.refs = entry.refs.saturating_sub(1);
                if entry.refs == 0 {
                    entry.grace_until =
                        Some(Instant::now() + Duration::from_millis(LEASE_RELEASE_GRACE_MS));
                }
            }
        }
    }
}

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

/// Per-request outcome inside a lease transaction:
/// cursor exhaustion is distinct so the batch can retry
/// those requests in the recycle pass (batch 2).
enum LeaseOne {
    Ack(LeaseAck),
    Exhausted,
}

/// One recyclable lease candidate (batch 2): expired,
/// unreferenced, generation/fingerprint-consistent at
/// scan time; revalidated when popped.
struct RecycleCandidate {
    allocated_ms: u64,
    address: Vec<u8>,
    domain: String,
}

/// Recycle candidates for one transaction, oldest
/// first per family.
#[derive(Default)]
struct RecyclePool {
    v4: VecDeque<RecycleCandidate>,
    v6: VecDeque<RecycleCandidate>,
}
type LeaseWaiters = Arc<Mutex<Vec<tokio::sync::oneshot::Sender<LeaseAck>>>>;

struct LeaseEntry {
    request: LeaseRequest,
    waiters: LeaseWaiters,
    /// Barrier epoch at enqueue (batch 3): a clear or
    /// recovery re-run bumps the epoch, and a batch from
    /// an older epoch must never commit or ack.
    epoch: u64,
}

/// Startup recovery barrier (batch 3): closed until
/// load_fakeip recovery proves the persisted fakeip
/// state consistent (or repairs / safely resets it).
/// `epoch` bumps on every barrier close (recovery,
/// clear) so in-flight leases from before the close
/// are distinguishable from leases requested after it.
struct BarrierState {
    ready: bool,
    epoch: u64,
    reason: String,
}

#[derive(Default)]
struct LeaseQueueState {
    pending: VecDeque<LeaseEntry>,
    pending_bytes: usize,
    /// (domain, v6) -> (epoch, waiters) of the queued
    /// or committing lease; the single-flight join
    /// point. The epoch keeps a post-clear request from
    /// joining a pre-clear committing lease (batch 3).
    in_flight: HashMap<(String, bool), (u64, LeaseWaiters)>,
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
    /// Mapping epoch (batch 4): bumps when persisted
    /// mappings are recycled, cleared, or dropped by
    /// recovery repair, so DNS in-memory tables can
    /// revalidate hits recorded under an older epoch.
    mapping_epoch: AtomicU64,
    /// Active-connection ownership (batch 2): refcount
    /// per fake address. Lock order: ownership ->
    /// commit -> state; the recycle pass holds it across
    /// candidate selection and commit, hold acquisition
    /// verifies the persisted mapping under it.
    ownership: OwnershipRegistry,
    /// Recovery barrier (batch 3). Leaf lock: never held
    /// while taking the queue/commit/state locks.
    barrier: Mutex<BarrierState>,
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
            mapping_epoch: AtomicU64::new(0),
            ownership: Arc::new(Mutex::new(HashMap::new())),
            barrier: Mutex::new(BarrierState {
                ready: false,
                epoch: 0,
                reason: "startup recovery has not completed".to_string(),
            }),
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
    pub(crate) fn encode(&self, updated_ms: u64) -> Vec<u8> {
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
    // Flags byte: reserved (batch 2 ownership state is
    // the in-memory registry; expiry derives from
    // allocated_ms, the last renewal).
    out.push(0);
    out.extend_from_slice(domain.as_bytes());
    out
}

/// Decoded per-address lease record (fakeip_lease/<addr>).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeaseRecord {
    pub(crate) generation: u64,
    pub(crate) fingerprint: u64,
    /// Allocation / last renewal time (expiry base).
    pub(crate) allocated_ms: u64,
    pub(crate) domain: String,
}

pub(crate) fn decode_lease_record(data: &[u8]) -> Option<LeaseRecord> {
    if data.len() < 29 || &data[..4] != LEASE_RECORD_MAGIC {
        return None;
    }
    Some(LeaseRecord {
        generation: u64::from_be_bytes(data[4..12].try_into().ok()?),
        fingerprint: u64::from_be_bytes(data[12..20].try_into().ok()?),
        allocated_ms: u64::from_be_bytes(data[20..28].try_into().ok()?),
        // data[28] is the reserved flags byte.
        domain: String::from_utf8(data[29..].to_vec()).ok()?,
    })
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl CacheFile {
    /// Close the recovery barrier (batch 3): bump the
    /// epoch and fail every queued lease, so nothing
    /// requested before a recovery/clear can commit or
    /// ack after it. A batch already inside its commit
    /// observes the epoch change inside its transaction
    /// (or on the ack path) and fails instead of
    /// resurrecting a cleared mapping. Returns the new
    /// epoch for `finish_fakeip_barrier`.
    pub(crate) fn begin_fakeip_barrier(&self, reason: &str) -> u64 {
        let epoch = {
            let mut barrier = self.fakeip_lease.barrier.lock().unwrap();
            barrier.epoch = barrier.epoch.wrapping_add(1);
            barrier.ready = false;
            barrier.reason = reason.to_string();
            barrier.epoch
        };
        self.fail_queued_leases(&format!(
            "fakeip {reason} superseded the lease before commit"
        ));
        epoch
    }

    /// Open the barrier after recovery/clear proved the
    /// persisted state consistent, or keep it closed
    /// with the failure registered (leases/holds then
    /// fail explicitly, never allocate unverified). A
    /// stale epoch (a newer barrier close won) is a
    /// no-op.
    pub(crate) fn finish_fakeip_barrier(&self, epoch: u64, result: Result<(), String>) {
        let mut barrier = self.fakeip_lease.barrier.lock().unwrap();
        if barrier.epoch != epoch {
            return;
        }
        match result {
            Ok(()) => {
                barrier.ready = true;
                barrier.reason.clear();
            }
            Err(error) => {
                barrier.ready = false;
                barrier.reason = error;
            }
        }
    }

    /// The current barrier epoch if recovery has
    /// completed, else the explicit refusal every lease
    /// and hold returns while the barrier is closed.
    pub(crate) fn fakeip_barrier_check(&self) -> Result<u64, String> {
        let barrier = self.fakeip_lease.barrier.lock().unwrap();
        if barrier.ready {
            Ok(barrier.epoch)
        } else {
            Err(format!(
                "fakeip recovery barrier: {}; refusing allocation",
                barrier.reason
            ))
        }
    }

    pub(crate) fn fakeip_barrier_epoch(&self) -> u64 {
        self.fakeip_lease.barrier.lock().unwrap().epoch
    }

    /// Whether startup recovery has completed and the
    /// barrier is open (evidence for tests/metrics).
    pub fn fakeip_recovery_ready(&self) -> bool {
        self.fakeip_lease.barrier.lock().unwrap().ready
    }

    /// Current mapping epoch (batch 4): the DNS layer
    /// records it when a leased mapping is inserted and
    /// revalidates the hit through the lease path when
    /// it has moved (recycle/clear/recovery repair may
    /// have reassigned or dropped the address).
    pub fn fakeip_mapping_epoch(&self) -> u64 {
        self.fakeip_lease.mapping_epoch.load(Ordering::SeqCst)
    }

    pub(crate) fn bump_fakeip_mapping_epoch(&self) {
        self.fakeip_lease
            .mapping_epoch
            .fetch_add(1, Ordering::SeqCst);
    }

    /// Acquire an active-connection hold on the lease
    /// for `ip`/`domain` (batch 2 ownership): while the
    /// returned hold lives, the address is never
    /// recycled. Callers reverse-map the fake address,
    /// then hold before routing/dialing, and keep the
    /// hold for the session lifetime.
    ///
    /// `Ok(None)`: no durable store (store_fakeip off),
    /// ephemeral allocation keeps official wrap behavior
    /// and needs no hold. `Err`: the persisted mapping
    /// no longer names `domain` (recycled or flushed
    /// between reverse lookup and hold) — the caller
    /// must fail the connection explicitly rather than
    /// dial a stale mapping; the client re-resolves.
    pub fn hold_fakeip(
        &self,
        ip: std::net::IpAddr,
        domain: &str,
    ) -> Result<Option<FakeIpLeaseHold>, String> {
        if !self.store_fakeip {
            return Ok(None);
        }
        // Batch 3 barrier: never hold (or trust) a
        // mapping recovery has not validated yet.
        self.fakeip_barrier_check()?;
        let address: Vec<u8> = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        // Verify + register under the registry lock: the
        // recycle pass holds the same lock across its
        // candidate check and commit, so this either
        // lands first (and blocks recycling) or observes
        // the committed new owner.
        let registry = self.fakeip_lease.ownership.clone();
        let mut entries = registry.lock().unwrap();
        let persisted = self
            .with_db(|db| db.get_path(&[BUCKET_FAKEIP], &address))
            .flatten();
        match persisted {
            Some(owner) if owner == domain.as_bytes() => {
                entries.entry(ip).or_default().refs += 1;
                drop(entries);
                Ok(Some(FakeIpLeaseHold { ip, registry }))
            }
            _ => Err(format!(
                "fakeip {ip} mapping changed before connection setup (was {domain}); re-resolve"
            )),
        }
    }

    #[cfg(test)]
    pub(crate) fn fakeip_active_refs(&self, ip: std::net::IpAddr) -> u32 {
        self.fakeip_lease
            .ownership
            .lock()
            .unwrap()
            .get(&ip)
            .map(|entry| entry.refs)
            .unwrap_or(0)
    }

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
            Ok((receiver, leader, epoch)) => {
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
                let cache = self.clone();
                Box::pin(async move {
                    let ip = receiver
                        .await
                        .map_err(|_| msg("fakeip lease dropped before commit"))?
                        .map_err(msg)?;
                    // Batch 3: a clear/recovery that closed
                    // the barrier after this lease committed
                    // but before its ack was consumed must
                    // not let the DNS layer answer/insert
                    // the now-cleared mapping.
                    if cache.fakeip_barrier_epoch() != epoch {
                        return Err(msg("fakeip lease superseded by clear/recovery before ack"));
                    }
                    Ok(ip)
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
    ) -> Result<(tokio::sync::oneshot::Receiver<LeaseAck>, bool, u64), String> {
        // Batch 3 barrier: before recovery completes (or
        // during a clear/recovery re-run) a lease is
        // refused explicitly, never queued into state
        // that is about to be validated/reset.
        let epoch = self.fakeip_barrier_check()?;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let queue = &self.fakeip_lease;
        let (leader, batch_full) = {
            let mut state = queue.state.lock().unwrap();
            // Re-check under the queue lock: a barrier
            // close between the check above and here
            // fails queued leases, and this entry must
            // not slip in behind it with a stale epoch.
            if self.fakeip_barrier_check() != Ok(epoch) {
                return Err(
                    "fakeip recovery barrier closed while queueing; refusing allocation"
                        .to_string(),
                );
            }
            if state.waiters >= LEASE_QUEUE_MAX {
                return Err(format!(
                    "fakeip lease queue full ({LEASE_QUEUE_MAX}); refusing unpersisted allocation"
                ));
            }
            state.waiters += 1;
            let key = (request.domain.clone(), request.v6);
            if let Some((joined_epoch, waiters)) = state.in_flight.get(&key) {
                if *joined_epoch == epoch {
                    waiters.lock().unwrap().push(sender);
                    (false, false)
                } else {
                    // Pre-clear committing lease: do not
                    // join it; queue a fresh lease under
                    // the new epoch (its deliver removes
                    // only its own epoch's key).
                    let waiters: LeaseWaiters = Arc::new(Mutex::new(vec![sender]));
                    state.in_flight.insert(key, (epoch, waiters.clone()));
                    state.pending_bytes += request.estimated_bytes();
                    state.pending.push_back(LeaseEntry {
                        request,
                        waiters,
                        epoch,
                    });
                    let batch_full = state.pending.len() >= LEASE_BATCH_MAX
                        || state.pending_bytes >= LEASE_BATCH_BYTES;
                    let leader = !state.leader_active;
                    state.leader_active = true;
                    (leader, batch_full)
                }
            } else {
                let waiters: LeaseWaiters = Arc::new(Mutex::new(vec![sender]));
                state.in_flight.insert(key, (epoch, waiters.clone()));
                state.pending_bytes += request.estimated_bytes();
                state.pending.push_back(LeaseEntry {
                    request,
                    waiters,
                    epoch,
                });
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
        Ok((receiver, leader, epoch))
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
            let epoch = batch[0].epoch;
            let requests: Vec<LeaseRequest> =
                batch.iter().map(|entry| entry.request.clone()).collect();
            // Commit (apply+fsync) off the async worker.
            let results =
                tokio::task::spawn_blocking(move || cache.commit_lease_batch(&requests, epoch))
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
            let epoch = batch[0].epoch;
            let requests: Vec<LeaseRequest> =
                batch.iter().map(|entry| entry.request.clone()).collect();
            let results = self.commit_lease_batch(&requests, epoch);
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
                let key = (entry.request.domain.clone(), entry.request.v6);
                if state
                    .in_flight
                    .get(&key)
                    .is_some_and(|(epoch, _)| *epoch == entry.epoch)
                {
                    state.in_flight.remove(&key);
                }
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
    /// clear/reset paths (batch 3 barrier close). A
    /// batch already committing is caught by the epoch
    /// check inside its transaction / on its ack path.
    pub(crate) fn fail_queued_leases(&self, reason: &str) {
        let entries: Vec<LeaseEntry> = {
            let mut state = self.fakeip_lease.state.lock().unwrap();
            let entries: Vec<LeaseEntry> = state.pending.drain(..).collect();
            state.pending_bytes = 0;
            for entry in &entries {
                let key = (entry.request.domain.clone(), entry.request.v6);
                if state
                    .in_flight
                    .get(&key)
                    .is_some_and(|(epoch, _)| *epoch == entry.epoch)
                {
                    state.in_flight.remove(&key);
                }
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
    /// Requests the cursor cannot serve retry once in a
    /// recycle transaction under the ownership lock
    /// (batch 2); only expired, unreferenced leases are
    /// reassigned there, otherwise the request fails.
    pub(crate) fn commit_lease_batch(&self, batch: &[LeaseRequest], epoch: u64) -> Vec<LeaseAck> {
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
        // Batch 3: a clear/recovery that closed the
        // barrier while this batch was queued/delayed
        // supersedes it; committing now would resurrect
        // mappings after the reset. (A close racing the
        // transaction itself is serialized by the commit
        // lock against the reset, and the ack path
        // re-checks the epoch.)
        if self.fakeip_barrier_epoch() != epoch {
            return batch
                .iter()
                .map(|_| Err("fakeip lease superseded by clear/recovery before commit".to_string()))
                .collect();
        }
        let first = self.commit_lease_batch_pass(batch, None, epoch);
        let exhausted: Vec<usize> = first
            .iter()
            .enumerate()
            .filter(|(_, result)| matches!(result, LeaseOne::Exhausted))
            .map(|(index, _)| index)
            .collect();
        let mut results: Vec<LeaseAck> = first
            .into_iter()
            .map(|result| match result {
                LeaseOne::Ack(ack) => ack,
                LeaseOne::Exhausted => Err("fakeip pool exhausted".to_string()),
            })
            .collect();
        if exhausted.is_empty() {
            return results;
        }
        // Recycle pass: hold the ownership lock across
        // candidate selection and commit so hold
        // acquisition cannot race the decision. Prune
        // release entries past grace to bound the map.
        let retry: Vec<LeaseRequest> = exhausted
            .iter()
            .map(|&index| batch[index].clone())
            .collect();
        let second = {
            let mut ownership = queue.ownership.lock().unwrap();
            let now = Instant::now();
            ownership.retain(|_, entry| {
                entry.refs > 0 || entry.grace_until.is_none_or(|until| until > now)
            });
            self.commit_lease_batch_pass(&retry, Some(&ownership), epoch)
        };
        if second
            .iter()
            .any(|result| matches!(result, LeaseOne::Ack(Ok(_))))
        {
            // Batch 4: a recycled address invalidates
            // in-memory hits for its old owner; bump once
            // per batch so those hits revalidate.
            self.bump_fakeip_mapping_epoch();
        }
        for (&index, result) in exhausted.iter().zip(second) {
            results[index] = match result {
                LeaseOne::Ack(ack) => ack,
                LeaseOne::Exhausted => Err(format!(
                    "fakeip pool exhausted for {}; refusing to reuse an active or unexpired lease",
                    batch[index].domain
                )),
            };
        }
        results
    }

    /// One lease transaction. `ownership` is Some only
    /// in the recycle pass (registry lock held by the
    /// caller); without it, cursor exhaustion reports
    /// LeaseOne::Exhausted instead of reusing anything.
    fn commit_lease_batch_pass(
        &self,
        batch: &[LeaseRequest],
        ownership: Option<&HashMap<std::net::IpAddr, OwnershipEntry>>,
        epoch: u64,
    ) -> Vec<LeaseOne> {
        let queue = &self.fakeip_lease;
        // Recycle pass re-check (batch 3): a barrier
        // close between the first pass and here
        // supersedes the retry as well.
        if self.fakeip_barrier_epoch() != epoch {
            return batch
                .iter()
                .map(|_| {
                    LeaseOne::Ack(Err(
                        "fakeip lease superseded by clear/recovery before commit".to_string(),
                    ))
                })
                .collect();
        }
        let batch: Vec<LeaseRequest> = batch.to_vec();
        let outcome = self.transact(|tx, state| {
            let fingerprint = lease_fingerprint(state.fakeip_range4, state.fakeip_range6);
            // Batch 3: recovery stamps lease meta before
            // the barrier opens, so a missing or corrupt
            // meta here is post-recovery corruption.
            // Fail closed instead of restarting the
            // generation at 1, which could resurrect
            // stale-generation records as current.
            let existing_meta = match tx.get_path(&[BUCKET_FAKEIP_LEASE], LEASE_META_KEY)? {
                None => {
                    return Ok(batch
                        .iter()
                        .map(|_| {
                            LeaseOne::Ack(Err(
                                "fakeip lease meta missing after recovery; refusing allocation"
                                    .to_string(),
                            ))
                        })
                        .collect::<Vec<LeaseOne>>());
                }
                Some(data) => match LeaseMeta::decode(&data) {
                    Some(meta) => meta,
                    None => {
                        return Ok(batch
                            .iter()
                            .map(|_| {
                                LeaseOne::Ack(Err(
                                    "fakeip lease meta corrupt; refusing allocation".to_string()
                                ))
                            })
                            .collect::<Vec<LeaseOne>>());
                    }
                },
            };
            if existing_meta.fingerprint != fingerprint {
                // Persisted leases were built for a
                // different range config and load_fakeip
                // has not reset them: fail closed.
                return Ok(batch
                    .iter()
                    .map(|_| {
                        LeaseOne::Ack(Err(
                            "fakeip lease config fingerprint mismatch; refusing allocation"
                                .to_string(),
                        ))
                    })
                    .collect::<Vec<LeaseOne>>());
            }
            // Cursor floor: lease meta, in-memory counters,
            // and the official metadata current addresses
            // (a pre-lease database carries only the last).
            let (mut cursor4, mut cursor6) = (existing_meta.cursor4, existing_meta.cursor6);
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
            let generation = existing_meta.generation;
            let allocated_ms = now_ms();
            // Recycle candidates are scanned once per
            // recycle transaction (oldest first), not per
            // request; lease_one revalidates each popped
            // candidate against the transaction state.
            let mut recycle_pool = match ownership {
                Some(ownership) => {
                    Self::recycle_candidates(tx, generation, fingerprint, allocated_ms, ownership)?
                }
                None => RecyclePool::default(),
            };
            let mut results: Vec<LeaseOne> = Vec::with_capacity(batch.len());
            for request in &batch {
                // Batch 4: the durable store carries one
                // range pair (official metadata shape). A
                // lease for a different range of the same
                // family (second fakeip server) previously
                // allocated at the shared cursor in that
                // range and recovery then deleted it as
                // out-of-range; fail closed explicitly
                // instead. Ephemeral mode never reaches
                // here and keeps official wrap behavior.
                let configured = if request.v6 {
                    state.fakeip_range6
                } else {
                    state.fakeip_range4
                };
                let normalized = |base: u128, prefix: u32, bits: u32| {
                    let host_bits = bits.saturating_sub(prefix);
                    let network = if host_bits >= 128 {
                        0
                    } else {
                        base & !((1u128 << host_bits) - 1)
                    };
                    (network, prefix)
                };
                if configured.map(|(base, prefix)| normalized(base, prefix, request.bits))
                    != Some(normalized(request.base, request.prefix, request.bits))
                {
                    results.push(LeaseOne::Ack(Err(format!(
                        "fakeip range /{} is not the durable store range for its family; multiple distinct fakeip ranges share one durable store, refusing allocation",
                        request.prefix
                    ))));
                    continue;
                }
                results.push(Self::lease_one(
                    tx,
                    request,
                    generation,
                    fingerprint,
                    allocated_ms,
                    &mut cursor4,
                    &mut cursor6,
                    ownership.map(|_| &mut recycle_pool),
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
                    LeaseOne::Ack(Err(
                        "cache_file corrupted and reset; fakeip lease not persisted".to_string(),
                    ))
                })
                .collect(),
            Err(error) => batch
                .iter()
                .map(|_| LeaseOne::Ack(Err(format!("fakeip lease commit failed: {error}"))))
                .collect(),
        }
    }

    /// Allocate or adopt one lease inside `tx`. Per-
    /// request failures (pool exhausted) do not abort
    /// the batch transaction. `recycle_pool` is Some
    /// only in the recycle pass (ownership lock held).
    #[allow(clippy::too_many_arguments)]
    fn lease_one(
        tx: &mut crate::bbolt_db::WriteTx,
        request: &LeaseRequest,
        generation: u64,
        fingerprint: u64,
        allocated_ms: u64,
        cursor4: &mut u128,
        cursor6: &mut u128,
        mut recycle_pool: Option<&mut RecyclePool>,
    ) -> Result<LeaseOne, String> {
        let domain_bucket = if request.v6 {
            BUCKET_FAKEIP_DOMAIN6
        } else {
            BUCKET_FAKEIP_DOMAIN4
        };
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
        // official). The cursor never wraps: past the
        // end, the recycle pass may reassign an expired,
        // unreferenced lease (batch 2); otherwise the
        // request fails instead of evicting an owner.
        let max_offset = if host_bits >= 128 {
            u128::MAX - 1
        } else {
            range_size.saturating_sub(2)
        };
        // Adopt an existing consistent mapping (restart,
        // single-flight loser, pre-lease database),
        // backfilling its lease record in this commit.
        // Adopting renews the lease (batch 2): a record
        // older than the renewal threshold is rewritten
        // with allocated_ms = now, so an actively
        // resolved domain never expires. Batch 3: the
        // mapping must also sit at a usable offset in
        // the requested range (an out-of-range pair is
        // corruption, never answered), a dangling domain
        // index is deleted without touching another
        // owner's address index, and a stale / corrupt /
        // future-dated record is rewritten fresh instead
        // of staying unrenewable forever. Recovery
        // (load_fakeip) normally cleans all of this
        // before the barrier opens; this is the same
        // rule applied at lease time for corruption that
        // appears afterwards.
        if let Some(address) = tx.get_path(&[domain_bucket], request.domain.as_bytes())? {
            let want_len = if request.v6 { 16 } else { 4 };
            let owner = if address.len() == want_len {
                tx.get_path(&[BUCKET_FAKEIP], &address)?
            } else {
                None
            };
            let value: u128 = address
                .iter()
                .fold(0u128, |acc, byte| (acc << 8) | u128::from(*byte));
            let offset = value.wrapping_sub(network);
            if address.len() == want_len
                && owner.as_deref() == Some(request.domain.as_bytes())
                && (2..=max_offset).contains(&offset)
            {
                let record_raw = tx.get_path(&[BUCKET_FAKEIP_LEASE], &address)?;
                let record = record_raw.as_deref().and_then(decode_lease_record);
                let renew = match &record {
                    // Missing (legacy), corrupt, stale
                    // generation/fingerprint/domain, or
                    // future-dated past clock skew: write
                    // a fresh record for the kept mapping.
                    None => true,
                    Some(record) => {
                        record.generation != generation
                            || record.fingerprint != fingerprint
                            || record.domain != request.domain
                            || record.allocated_ms
                                > allocated_ms.saturating_add(LEASE_RELEASE_GRACE_MS)
                            || record
                                .allocated_ms
                                .saturating_add(adapter::FAKEIP_LEASE_RENEW_AFTER_MS)
                                <= allocated_ms
                    }
                };
                if renew {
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
                return Ok(LeaseOne::Ack(Ok(ip)));
            }
            // Dangling / out-of-range domain index: drop
            // it, and the address index + lease record
            // only when they name this domain (another
            // owner's consistent pair stays untouched),
            // then allocate fresh below.
            tx.delete_path(&[domain_bucket], request.domain.as_bytes())?;
            if owner.as_deref() == Some(request.domain.as_bytes()) {
                tx.delete_path(&[BUCKET_FAKEIP], &address)?;
                tx.delete_path(&[BUCKET_FAKEIP_LEASE], &address)?;
            }
        }
        let cursor = if request.v6 { cursor6 } else { cursor4 };
        let mut offset = (*cursor).max(1) + 1;
        let ip = loop {
            if offset > max_offset {
                if let Some(pool) = recycle_pool.as_deref_mut() {
                    if let Some(ip) = Self::recycle_one(
                        tx,
                        request,
                        generation,
                        fingerprint,
                        allocated_ms,
                        network,
                        max_offset,
                        pool,
                    )? {
                        return Ok(LeaseOne::Ack(Ok(ip)));
                    }
                }
                return Ok(LeaseOne::Exhausted);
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
        Ok(LeaseOne::Ack(Ok(ip)))
    }

    /// Scan the lease bucket once for recyclable leases
    /// (batch 2): expired (allocated_ms + TTL <= now),
    /// no active hold, release grace passed, and
    /// generation/fingerprint consistent with lease
    /// meta. A record failing any check is never a
    /// candidate (stale-generation records stay for
    /// batch 3 recovery; the request SERVFAILs instead
    /// of reusing them). Oldest first per family.
    fn recycle_candidates(
        tx: &mut crate::bbolt_db::WriteTx,
        generation: u64,
        fingerprint: u64,
        now_ms: u64,
        ownership: &HashMap<std::net::IpAddr, OwnershipEntry>,
    ) -> Result<RecyclePool, String> {
        let mut pool = RecyclePool::default();
        let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        tx.for_each_path(&[BUCKET_FAKEIP_LEASE], &mut |key, is_bucket, value| {
            if !is_bucket && key != LEASE_META_KEY {
                entries.push((key.to_vec(), value.to_vec()));
            }
            true
        })?;
        for (address, data) in entries {
            let Some(record) = decode_lease_record(&data) else {
                continue;
            };
            if record.generation != generation || record.fingerprint != fingerprint {
                continue;
            }
            if record
                .allocated_ms
                .saturating_add(adapter::FAKEIP_LEASE_TTL_MS)
                > now_ms
            {
                continue;
            }
            let ip = match address.len() {
                4 => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(address.as_slice()).unwrap(),
                )),
                16 => std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(address.as_slice()).unwrap(),
                )),
                _ => continue,
            };
            if let Some(entry) = ownership.get(&ip) {
                // Grace is a monotonic deadline (batch 4):
                // a forward wall-clock jump that expires
                // the lease early must not also cancel it.
                if entry.refs > 0 || entry.grace_until.is_none_or(|until| until > Instant::now()) {
                    continue;
                }
            }
            let candidate = RecycleCandidate {
                allocated_ms: record.allocated_ms,
                address,
                domain: record.domain,
            };
            if ip.is_ipv6() {
                pool.v6.push_back(candidate);
            } else {
                pool.v4.push_back(candidate);
            }
        }
        for queue in [&mut pool.v4, &mut pool.v6] {
            queue
                .make_contiguous()
                .sort_by_key(|candidate| candidate.allocated_ms);
        }
        Ok(pool)
    }

    /// Reassign the oldest recyclable lease in the
    /// requested range to `request.domain`, inside `tx`
    /// (batch 2): the old domain index entry is deleted
    /// and both index directions plus the lease record
    /// are rewritten in the same transaction as the
    /// meta/cursor update the caller commits. The
    /// cursor does not move (recycled addresses sit
    /// behind it; it never wraps). Each popped
    /// candidate is revalidated against the transaction
    /// state (bidirectional consistency, record
    /// unchanged, in-range usable offset); a candidate
    /// failing revalidation is discarded, never reused.
    #[allow(clippy::too_many_arguments)]
    fn recycle_one(
        tx: &mut crate::bbolt_db::WriteTx,
        request: &LeaseRequest,
        generation: u64,
        fingerprint: u64,
        allocated_ms: u64,
        network: u128,
        max_offset: u128,
        pool: &mut RecyclePool,
    ) -> Result<Option<std::net::IpAddr>, String> {
        let domain_bucket = if request.v6 {
            BUCKET_FAKEIP_DOMAIN6
        } else {
            BUCKET_FAKEIP_DOMAIN4
        };
        let queue = if request.v6 {
            &mut pool.v6
        } else {
            &mut pool.v4
        };
        while let Some(candidate) = queue.pop_front() {
            if candidate.domain == request.domain {
                continue;
            }
            let value: u128 = candidate
                .address
                .iter()
                .fold(0u128, |acc, byte| (acc << 8) | u128::from(*byte));
            let offset = value.wrapping_sub(network);
            if !(2..=max_offset).contains(&offset) {
                continue;
            }
            // Bidirectional consistency + record unchanged
            // since the scan (an earlier request in this
            // batch may have adopted or reassigned it).
            if tx
                .get_path(&[BUCKET_FAKEIP], &candidate.address)?
                .as_deref()
                != Some(candidate.domain.as_bytes())
                || tx
                    .get_path(&[domain_bucket], candidate.domain.as_bytes())?
                    .as_deref()
                    != Some(candidate.address.as_slice())
            {
                continue;
            }
            let record = tx
                .get_path(&[BUCKET_FAKEIP_LEASE], &candidate.address)?
                .and_then(|data| decode_lease_record(&data));
            match record {
                Some(record)
                    if record.generation == generation
                        && record.fingerprint == fingerprint
                        && record.allocated_ms == candidate.allocated_ms
                        && record.domain == candidate.domain => {}
                _ => continue,
            }
            let ip = if request.v6 {
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(value))
            } else {
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(value as u32))
            };
            // Old owner cleared first, then both index
            // directions point at the new domain
            // (put_fakeip dedupes the same way; explicit
            // here so the old mapping cannot survive).
            tx.delete_path(&[domain_bucket], candidate.domain.as_bytes())?;
            put_fakeip(tx, ip, &request.domain)?;
            tx.put_path(
                &[BUCKET_FAKEIP_LEASE],
                &candidate.address,
                &lease_record(generation, fingerprint, allocated_ms, &request.domain),
            )?;
            return Ok(Some(ip));
        }
        Ok(None)
    }

    /// Reset all fakeip storage in one transaction
    /// (clash flush): official buckets and lease bucket
    /// drop together, and the new lease meta carries
    /// generation+1 under the current fingerprint so
    /// stale lease records from before the reset are
    /// distinguishable. The caller owns the barrier
    /// (batch 3): queued leases are already failed and
    /// in-flight ones are epoch-checked, so nothing
    /// lands after this reset. Err keeps the barrier
    /// closed (explicit failure, registered by the
    /// caller) instead of pretending the clear worked.
    pub(crate) fn reset_fakeip_storage(&self) -> Result<(), String> {
        for attempt in 0..2 {
            let outcome = self.transact(|tx, state| {
                // Generation jump/overflow: the lease
                // bucket drops in this same transaction,
                // so no stale record survives to collide
                // with a wrapped generation; u64::MAX
                // wraps to 1 rather than panicking.
                let generation = tx
                    .get_path(&[BUCKET_FAKEIP_LEASE], LEASE_META_KEY)?
                    .and_then(|data| LeaseMeta::decode(&data))
                    .map(|meta| meta.generation.checked_add(1).unwrap_or(1))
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
            match outcome {
                Ok(Some(())) => return Ok(()),
                // Deep corruption: prepare reset the whole
                // database empty before the closure ran
                // (official resetDB timing). Retry once so
                // the fresh database gets its lease meta
                // stamped under the current ranges.
                Ok(None) if attempt == 0 => continue,
                Ok(None) => {
                    return Err("cache_file corrupted and reset during fakeip clear".to_string());
                }
                Err(error) => return Err(error.to_string()),
            }
        }
        unreachable!()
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
        test_cache_inner(name, true)
    }

    fn test_cache_inner(name: &str, recover: bool) -> (Arc<CacheFile>, std::path::PathBuf) {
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
        // Batch 3: startup recovery opens the barrier
        // (fresh database stamps lease meta), like
        // start_cache_file before any DNS query.
        if recover {
            cache.load_fakeip();
        }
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
            let (receiver, _, _) = cache.enqueue_lease(request("same.example")).unwrap();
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

    #[tokio::test]
    async fn mappings_survive_drop_and_reopen() {
        // Device regression shape (.71/.72): mappings
        // leased in one engine generation must all come
        // back after the cache handle is dropped and the
        // file reopened (reopened=true in the startup
        // log), with the cursor intact — never a silent
        // collapse to a handful.
        let (cache, dir) = test_cache("reopen-persistence");
        for i in 0..50 {
            cache
                .lease_fakeip(&format!("host{i}.example"), 1, 0xc612_0000, 15, 32)
                .await
                .unwrap();
        }
        let txid = cache.db_txid();
        drop(cache);
        let logger = Arc::new(common::Logger::new(true, None, None, false, false).unwrap());
        let reopened = CacheFile::open(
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
        assert!(reopened.db_txid() >= txid);
        assert!(reopened.db_file_len() > 0);
        reopened.set_fakeip_ranges(
            Some((0xc612_0000, 15)),
            Some((0xfd00_0000_0000_0000_0000_0000_0000_0000, 64)),
        );
        let (map, next4, _) = reopened.load_fakeip();
        assert_eq!(map.len(), 50, "{map:?}");
        assert_eq!(next4, 51);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn batch80_fakeip_replacement_never_acks_or_overwrites_another_file() {
        let (cache, dir) = test_cache("replaced-inode");
        let epoch = cache.fakeip_barrier_epoch();
        let lease = |name| {
            cache
                .commit_lease_batch(&[request(name)], epoch)
                .pop()
                .unwrap()
        };
        let owner = lease("first.example").unwrap();
        let txid = cache.db_txid();
        let path = dir.join("cache.db");
        let held = dir.join("held.db");
        std::fs::rename(&path, &held).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        assert!(lease("second.example").is_err());
        assert_eq!(cache.db_txid(), txid);
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        std::fs::rename(&held, &path).unwrap();
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 1);
        assert_eq!(map["first.example#4"], owner.to_string());
        drop(cache);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn queue_full_refuses_and_batch_caps() {
        let (cache, dir) = test_cache("queue-full");
        // Raw enqueues never drive the leader, so the
        // queue fills deterministically.
        let mut receivers = Vec::new();
        for i in 0..LEASE_QUEUE_MAX {
            let (receiver, _, _) = cache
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
        cache.load_fakeip();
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
                // Undo the test_cache recovery stamp to
                // get the true pre-lease shape.
                tx.delete_bucket_path(&[BUCKET_FAKEIP_LEASE])?;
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

    /// Rewrite a lease record's allocated_ms (and
    /// optionally generation) to simulate ageing.
    fn age_lease(cache: &CacheFile, ip: std::net::IpAddr, age_ms: u64, generation_delta: u64) {
        let address: Vec<u8> = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        cache
            .transact(|tx, _state| {
                let record = tx
                    .get_path(&[BUCKET_FAKEIP_LEASE], &address)?
                    .and_then(|data| decode_lease_record(&data))
                    .expect("lease record");
                tx.put_path(
                    &[BUCKET_FAKEIP_LEASE],
                    &address,
                    &lease_record(
                        record.generation + generation_delta,
                        record.fingerprint,
                        now_ms().saturating_sub(age_ms),
                        &record.domain,
                    ),
                )?;
                Ok(())
            })
            .unwrap()
            .unwrap();
    }

    fn lease_record_of(cache: &CacheFile, ip: std::net::IpAddr) -> LeaseRecord {
        let address: Vec<u8> = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        cache
            .with_db(|db| db.get_path(&[BUCKET_FAKEIP_LEASE], &address))
            .flatten()
            .and_then(|data| decode_lease_record(&data))
            .expect("lease record")
    }

    /// Move the release-grace clock past expiry.
    fn pass_release_grace(cache: &CacheFile, ip: std::net::IpAddr) {
        let mut ownership = cache.fakeip_lease.ownership.lock().unwrap();
        if let Some(entry) = ownership.get_mut(&ip) {
            entry.grace_until = Some(Instant::now());
        }
    }

    #[tokio::test]
    async fn active_hold_blocks_recycling_until_close_and_expiry() {
        let (cache, dir) = test_cache("hold-blocks");
        // /30: one usable address.
        cache.set_fakeip_ranges(Some((0xc612_0000, 30)), None);
        cache.load_fakeip();
        let ip = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap();
        // Expired, but an active connection holds it:
        // pool-full must fail, never reuse the address.
        age_lease(&cache, ip, adapter::FAKEIP_LEASE_TTL_MS + 1, 0);
        let hold = cache
            .hold_fakeip(ip, "a.example")
            .unwrap()
            .expect("durable hold");
        assert_eq!(cache.fakeip_active_refs(ip), 1);
        let err = cache
            .lease_fakeip("b.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("pool exhausted"), "{err}");
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map["a.example#4"], ip.to_string());
        // Connection closes; release grace still blocks.
        drop(hold);
        assert_eq!(cache.fakeip_active_refs(ip), 0);
        let err = cache
            .lease_fakeip("b.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("pool exhausted"), "{err}");
        // Grace passed + expired + unreferenced: recycle.
        pass_release_grace(&cache, ip);
        let recycled = cache
            .lease_fakeip("b.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap();
        assert_eq!(recycled, ip);
        // Old domain mapping cleared, both directions
        // agree on the new owner (load_fakeip check).
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 1);
        assert_eq!(map["b.example#4"], ip.to_string());
        assert_eq!(lease_record_of(&cache, ip).domain, "b.example");
        // A stale hold for the old owner fails explicitly;
        // the new owner holds fine.
        assert!(cache.hold_fakeip(ip, "a.example").is_err());
        assert!(cache.hold_fakeip(ip, "b.example").unwrap().is_some());
        // The new lease is unexpired: the old domain
        // cannot take the address back.
        let err = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("pool exhausted"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unexpired_and_stale_generation_never_recycled() {
        let (cache, dir) = test_cache("no-reuse-unexpired");
        cache.set_fakeip_ranges(Some((0xc612_0000, 30)), None);
        cache.load_fakeip();
        let ip = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap();
        // Fresh lease: pool full fails.
        assert!(cache
            .lease_fakeip("b.example", 1, 0xc612_0000, 30, 32)
            .await
            .is_err());
        // Just under the TTL: still not recyclable.
        age_lease(&cache, ip, adapter::FAKEIP_LEASE_TTL_MS - 60_000, 0);
        assert!(cache
            .lease_fakeip("b.example", 1, 0xc612_0000, 30, 32)
            .await
            .is_err());
        // Expired but generation-inconsistent with meta:
        // never recycled (batch 3 recovery owns it).
        age_lease(&cache, ip, adapter::FAKEIP_LEASE_TTL_MS + 1, 1);
        assert!(cache
            .lease_fakeip("b.example", 1, 0xc612_0000, 30, 32)
            .await
            .is_err());
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map["a.example#4"], ip.to_string());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn recycle_oldest_first_and_cursor_unchanged() {
        let (cache, dir) = test_cache("recycle-oldest");
        // /29: usable offsets 2..=6 (five addresses).
        cache.set_fakeip_ranges(Some((0xc612_0000, 29)), None);
        cache.load_fakeip();
        let mut ips = Vec::new();
        for i in 0..5 {
            ips.push(
                cache
                    .lease_fakeip(&format!("h{i}.example"), 1, 0xc612_0000, 29, 32)
                    .await
                    .unwrap(),
            );
        }
        let cursor_before = cache.lease_meta().unwrap().cursor4;
        // All expired; h2 is the oldest.
        for (i, ip) in ips.iter().enumerate() {
            let age = adapter::FAKEIP_LEASE_TTL_MS + if i == 2 { 100_000 } else { 1_000 };
            age_lease(&cache, *ip, age, 0);
        }
        let recycled = cache
            .lease_fakeip("new.example", 1, 0xc612_0000, 29, 32)
            .await
            .unwrap();
        assert_eq!(recycled, ips[2], "oldest lease recycled first");
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 5);
        assert!(!map.contains_key("h2.example#4"));
        assert_eq!(map["new.example#4"], ips[2].to_string());
        // Cursor never wraps or moves backward on recycle.
        assert_eq!(cache.lease_meta().unwrap().cursor4, cursor_before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn adopt_renews_only_past_threshold() {
        let (cache, dir) = test_cache("adopt-renew");
        let ip = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        // Young record: adopt does not rewrite it.
        age_lease(&cache, ip, 60_000, 0);
        let before = lease_record_of(&cache, ip).allocated_ms;
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(lease_record_of(&cache, ip).allocated_ms, before);
        // Past the renewal threshold: adopt renews, so
        // the lease is no longer near expiry.
        age_lease(&cache, ip, adapter::FAKEIP_LEASE_RENEW_AFTER_MS + 1, 0);
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        let renewed = lease_record_of(&cache, ip).allocated_ms;
        assert!(now_ms().saturating_sub(renewed) < 60_000, "{renewed}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recycle_batch_atomic_and_partial_candidate() {
        let (cache, dir) = test_cache("recycle-batch");
        // /29 pool filled, only two leases expired.
        cache.set_fakeip_ranges(Some((0xc612_0000, 29)), None);
        cache.load_fakeip();
        let fill: Vec<LeaseRequest> = (0..5)
            .map(|i| LeaseRequest {
                domain: format!("h{i}.example"),
                v6: false,
                base: 0xc612_0000,
                prefix: 29,
                bits: 32,
            })
            .collect();
        let filled = cache.commit_lease_batch(&fill, cache.fakeip_barrier_epoch());
        let ips: Vec<std::net::IpAddr> = filled.into_iter().map(|ack| ack.unwrap()).collect();
        age_lease(&cache, ips[0], adapter::FAKEIP_LEASE_TTL_MS + 2_000, 0);
        age_lease(&cache, ips[1], adapter::FAKEIP_LEASE_TTL_MS + 1_000, 0);
        // Three new domains, two candidates: two recycle
        // atomically in one transaction, the third fails
        // without disturbing any index.
        let batch: Vec<LeaseRequest> = (0..3)
            .map(|i| LeaseRequest {
                domain: format!("n{i}.example"),
                v6: false,
                base: 0xc612_0000,
                prefix: 29,
                bits: 32,
            })
            .collect();
        let results = cache.commit_lease_batch(&batch, cache.fakeip_barrier_epoch());
        assert_eq!(results[0].clone().unwrap(), ips[0]);
        assert_eq!(results[1].clone().unwrap(), ips[1]);
        assert!(results[2].is_err(), "{:?}", results[2]);
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 5);
        assert_eq!(map["n0.example#4"], ips[0].to_string());
        assert_eq!(map["n1.example#4"], ips[1].to_string());
        assert!(!map.contains_key("h0.example#4"));
        assert!(!map.contains_key("h1.example#4"));
        assert!(map.contains_key("h2.example#4"));
        // Injected commit failure leaves every mapping
        // untouched (no partial recycle).
        age_lease(&cache, ips[2], adapter::FAKEIP_LEASE_TTL_MS + 1, 0);
        cache
            .fakeip_lease
            .fail_next_commit
            .store(true, Ordering::SeqCst);
        let results = cache.commit_lease_batch(
            &[LeaseRequest {
                domain: "n3.example".to_string(),
                v6: false,
                base: 0xc612_0000,
                prefix: 29,
                bits: 32,
            }],
            cache.fakeip_barrier_epoch(),
        );
        assert!(results[0].is_err());
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 5);
        assert!(map.contains_key("h2.example#4"));
        assert!(!map.contains_key("n3.example#4"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Batch 3: recovery barrier / corruption ----

    fn put_raw(cache: &CacheFile, bucket: &[u8], key: &[u8], value: &[u8]) {
        let bucket = bucket.to_vec();
        let key = key.to_vec();
        let value = value.to_vec();
        cache
            .transact(|tx, _state| tx.put_path(&[&bucket], &key, &value))
            .unwrap()
            .unwrap();
    }

    fn delete_raw(cache: &CacheFile, bucket: &[u8], key: &[u8]) {
        let bucket = bucket.to_vec();
        let key = key.to_vec();
        cache
            .transact(|tx, _state| tx.delete_path(&[&bucket], &key).map(|_| ()))
            .unwrap()
            .unwrap();
    }

    fn get_raw(cache: &CacheFile, bucket: &[u8], key: &[u8]) -> Option<Vec<u8>> {
        cache.with_db(|db| db.get_path(&[bucket], key)).flatten()
    }

    #[tokio::test]
    async fn barrier_closed_until_recovery_completes() {
        let (cache, dir) = test_cache_inner("barrier", false);
        assert!(!cache.fakeip_recovery_ready());
        // No allocation, hold, or queueing before
        // recovery proves the persisted state.
        let err = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("recovery barrier"), "{err}");
        assert!(cache.enqueue_lease(request("a.example")).is_err());
        assert!(cache
            .hold_fakeip("198.18.0.2".parse().unwrap(), "a.example")
            .is_err());
        // Recovery opens the barrier; allocation works
        // and a recovery re-run keeps the mapping.
        let (map, _, _) = cache.load_fakeip();
        assert!(map.is_empty());
        assert!(cache.fakeip_recovery_ready());
        let ip = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(ip.to_string(), "198.18.0.2");
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map["a.example#4"], "198.18.0.2");
        assert_eq!(next4, 2);
        assert_eq!(
            cache
                .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap(),
            ip
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn recovery_repairs_inconsistent_indices() {
        let (cache, dir) = test_cache("repair-indices");
        for domain in ["a.example", "b.example"] {
            cache
                .lease_fakeip(domain, 1, 0xc612_0000, 15, 32)
                .await
                .unwrap();
        }
        // Inject every index inconsistency shape:
        // duplicate domain -> kept address, dangling
        // domain -> unowned address, orphan address,
        // consistent pair out of range, consistent pair
        // at the reserved offset, invalid-UTF8 owner.
        put_raw(
            &cache,
            BUCKET_FAKEIP_DOMAIN4,
            b"c.example",
            &[198, 18, 0, 2],
        );
        put_raw(
            &cache,
            BUCKET_FAKEIP_DOMAIN4,
            b"d.example",
            &[198, 18, 0, 9],
        );
        put_raw(&cache, BUCKET_FAKEIP, &[198, 18, 0, 10], b"e.example");
        put_raw(&cache, BUCKET_FAKEIP_DOMAIN4, b"f.example", &[10, 0, 0, 2]);
        put_raw(&cache, BUCKET_FAKEIP, &[10, 0, 0, 2], b"f.example");
        put_raw(
            &cache,
            BUCKET_FAKEIP_DOMAIN4,
            b"g.example",
            &[198, 18, 0, 1],
        );
        put_raw(&cache, BUCKET_FAKEIP, &[198, 18, 0, 1], b"g.example");
        put_raw(&cache, BUCKET_FAKEIP, &[198, 18, 0, 11], &[0xff, 0xfe]);
        let (map, next4, _) = cache.load_fakeip();
        // Only the two consistent in-range mappings are
        // restored; everything else is deleted, not
        // silently filtered-and-left.
        assert_eq!(map.len(), 2, "{map:?}");
        assert_eq!(map["a.example#4"], "198.18.0.2");
        assert_eq!(map["b.example#4"], "198.18.0.3");
        assert_eq!(next4, 3);
        for domain in [
            b"c.example".as_slice(),
            b"d.example",
            b"f.example",
            b"g.example",
        ] {
            assert!(get_raw(&cache, BUCKET_FAKEIP_DOMAIN4, domain).is_none());
        }
        for address in [
            [198, 18, 0, 1].as_slice(),
            &[198, 18, 0, 9],
            &[198, 18, 0, 10],
            &[198, 18, 0, 11],
            &[10, 0, 0, 2],
        ] {
            assert!(
                get_raw(&cache, BUCKET_FAKEIP, address).is_none(),
                "{address:?}"
            );
        }
        // Kept owners are never reused; new leases
        // continue past the proved cursor.
        assert_eq!(
            cache
                .lease_fakeip("c.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.4"
        );
        assert_eq!(
            cache
                .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.2"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn recovery_meta_corruption_keeps_proved_mappings() {
        let (cache, dir) = test_cache("meta-corrupt");
        for domain in ["a.example", "b.example"] {
            cache
                .lease_fakeip(domain, 1, 0xc612_0000, 15, 32)
                .await
                .unwrap();
        }
        // Lease meta corrupt, official metadata proves
        // the ranges: mappings kept legacy record-less,
        // records dropped, generation bumps past the
        // seen records (1 -> 2) instead of restarting
        // at 1 and resurrecting them as current.
        put_raw(&cache, BUCKET_FAKEIP_LEASE, LEASE_META_KEY, b"garbage!");
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 2, "{map:?}");
        assert_eq!(cache.lease_meta().unwrap().generation, 2);
        assert!(get_raw(&cache, BUCKET_FAKEIP_LEASE, &[198, 18, 0, 2]).is_none());
        // Re-lease adopts the same address and backfills
        // a generation-2 record.
        assert_eq!(
            cache
                .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.2"
        );
        assert_eq!(
            lease_record_of(&cache, "198.18.0.2".parse().unwrap()).generation,
            2
        );
        // Lease fingerprint mismatch while official
        // metadata matches: formerly permanent
        // fail-closed; recovery drops the untrusted
        // lease bucket, bumps generation, keeps mappings.
        let meta = cache.lease_meta().unwrap();
        let bad = LeaseMeta {
            fingerprint: meta.fingerprint ^ 1,
            ..meta
        };
        put_raw(
            &cache,
            BUCKET_FAKEIP_LEASE,
            LEASE_META_KEY,
            &bad.encode(now_ms()),
        );
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 2, "{map:?}");
        assert_eq!(cache.lease_meta().unwrap().generation, 3);
        assert_eq!(
            cache
                .lease_fakeip("c.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.4"
        );
        // Official metadata corrupt, lease fingerprint
        // proves the ranges: metadata is rebuilt,
        // mappings and records kept.
        put_raw(&cache, BUCKET_FAKEIP, KEY_FAKEIP_METADATA, b"junk");
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map.len(), 3, "{map:?}");
        assert_eq!(next4, 4);
        let metadata = get_raw(&cache, BUCKET_FAKEIP, KEY_FAKEIP_METADATA).unwrap();
        let (range4, _, _, _) = CacheFile::parse_fakeip_metadata(&metadata).unwrap();
        assert_eq!(range4, Some((0xc612_0000, 15)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn recovery_unprovable_ranges_safely_reset() {
        let (cache, dir) = test_cache("unprovable");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        // Neither official metadata nor lease meta can
        // prove the ranges the mapping was built for:
        // safe reset with generation bump, never reuse
        // the unverifiable mapping.
        delete_raw(&cache, BUCKET_FAKEIP, KEY_FAKEIP_METADATA);
        put_raw(&cache, BUCKET_FAKEIP_LEASE, LEASE_META_KEY, b"garbage!");
        let (map, next4, _) = cache.load_fakeip();
        assert!(map.is_empty(), "{map:?}");
        assert_eq!(next4, 0);
        assert_eq!(cache.lease_meta().unwrap().generation, 2);
        assert!(cache.fakeip_recovery_ready());
        let ip = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(ip.to_string(), "198.18.0.2");
        assert_eq!(lease_record_of(&cache, ip).generation, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn recovery_drops_stale_corrupt_future_records_keeps_mappings() {
        let (cache, dir) = test_cache("stale-records");
        let mut ips = Vec::new();
        for domain in ["a.example", "b.example", "c.example"] {
            ips.push(
                cache
                    .lease_fakeip(domain, 1, 0xc612_0000, 15, 32)
                    .await
                    .unwrap(),
            );
        }
        // a: stale generation (jump ahead), b: corrupt
        // record bytes, c: future-dated past clock skew.
        age_lease(&cache, ips[0], 0, 5);
        put_raw(
            &cache,
            BUCKET_FAKEIP_LEASE,
            &[198, 18, 0, 3],
            b"not-a-record",
        );
        let record = lease_record_of(&cache, ips[2]);
        put_raw(
            &cache,
            BUCKET_FAKEIP_LEASE,
            &[198, 18, 0, 4],
            &lease_record(
                record.generation,
                record.fingerprint,
                now_ms() + adapter::FAKEIP_LEASE_TTL_MS,
                &record.domain,
            ),
        );
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 3, "{map:?}");
        assert_eq!(cache.lease_meta().unwrap().generation, 1);
        for ip in &ips {
            let address = match ip {
                std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
                std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            assert!(get_raw(&cache, BUCKET_FAKEIP_LEASE, &address).is_none());
        }
        // Legacy record-less mappings adopt at the same
        // address and backfill current-generation
        // records (never recycled on untrusted expiry).
        for (domain, ip) in ["a.example", "b.example", "c.example"].iter().zip(&ips) {
            assert_eq!(
                cache
                    .lease_fakeip(domain, 1, 0xc612_0000, 15, 32)
                    .await
                    .unwrap(),
                *ip
            );
            assert_eq!(lease_record_of(&cache, *ip).generation, 1);
        }
        // Generation jump in meta: records from the old
        // generation are stale and dropped, the jumped
        // generation is kept (not rewound).
        let meta = cache.lease_meta().unwrap();
        put_raw(
            &cache,
            BUCKET_FAKEIP_LEASE,
            LEASE_META_KEY,
            &LeaseMeta {
                generation: 100,
                ..meta
            }
            .encode(now_ms()),
        );
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 3, "{map:?}");
        assert_eq!(cache.lease_meta().unwrap().generation, 100);
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(lease_record_of(&cache, ips[0]).generation, 100);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn recovery_cursor_floor_and_clamp() {
        let (cache, dir) = test_cache("cursor-proof");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        // Cursor behind the kept mapping in every
        // persisted source (restart shape: in-memory
        // counters also zero): recovery floors it at
        // the max kept offset, so .2 is never reused.
        {
            let mut state = cache.state.lock().unwrap();
            state.fakeip_next4 = 0;
            state.fakeip_next6 = 0;
        }
        let meta = cache.lease_meta().unwrap();
        cache
            .transact(|tx, state| {
                tx.put_path(
                    &[BUCKET_FAKEIP_LEASE],
                    LEASE_META_KEY,
                    &LeaseMeta {
                        cursor4: 0,
                        cursor6: 0,
                        ..meta
                    }
                    .encode(now_ms()),
                )?;
                let metadata = CacheFile::fakeip_metadata_bytes(state);
                tx.put_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA, &metadata)?;
                Ok(())
            })
            .unwrap()
            .unwrap();
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map["a.example#4"], "198.18.0.2");
        assert_eq!(next4, 2);
        assert_eq!(
            cache
                .lease_fakeip("b.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.3"
        );
        // Corrupt beyond-pool cursor: clamps to the pool
        // end instead of rewinding into freed addresses
        // a client may still hold; pool pressure then
        // fails (unexpired leases) rather than reusing.
        let meta = cache.lease_meta().unwrap();
        put_raw(
            &cache,
            BUCKET_FAKEIP_LEASE,
            LEASE_META_KEY,
            &LeaseMeta {
                cursor4: 999_999,
                ..meta
            }
            .encode(now_ms()),
        );
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map.len(), 2, "{map:?}");
        assert_eq!(next4, 131_070); // /15 max usable offset
        let err = cache
            .lease_fakeip("c.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("pool exhausted"), "{err}");
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 2, "{map:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn clear_supersedes_inflight_and_queued_leases() {
        let (cache, dir) = test_cache("clear-race");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        // In-flight lease: batch drained and inside its
        // (delayed) commit when the clear lands.
        cache
            .fakeip_lease
            .commit_delay_ms
            .store(300, Ordering::SeqCst);
        let inflight = {
            let cache = cache.clone();
            tokio::spawn(async move {
                cache
                    .lease_fakeip("b.example", 1, 0xc612_0000, 15, 32)
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(80)).await;
        // Queued (not yet committing) lease fails on
        // clear instead of landing after it.
        let (queued, _, _) = cache.enqueue_lease(request("queued.example")).unwrap();
        cache.clear_fakeip();
        cache
            .fakeip_lease
            .commit_delay_ms
            .store(0, Ordering::SeqCst);
        let queued_err = queued.await.unwrap().unwrap_err();
        assert!(queued_err.contains("superseded"), "{queued_err}");
        let inflight_err = inflight.await.unwrap().unwrap_err().to_string();
        assert!(inflight_err.contains("superseded"), "{inflight_err}");
        // Nothing resurrects after the clear; generation
        // bumped; a post-clear lease allocates fresh.
        let (map, _, _) = cache.load_fakeip();
        assert!(map.is_empty(), "{map:?}");
        assert_eq!(cache.lease_meta().unwrap().generation, 2);
        assert_eq!(
            cache
                .lease_fakeip("b.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.2"
        );
        // Lease attempted while the barrier is closed
        // (clear/recovery in progress) refuses explicitly.
        let epoch = cache.begin_fakeip_barrier("clear");
        let err = cache
            .lease_fakeip("c.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("recovery barrier"), "{err}");
        cache.finish_fakeip_barrier(epoch, Ok(()));
        assert!(cache
            .lease_fakeip("c.example", 1, 0xc612_0000, 15, 32)
            .await
            .is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn clear_generation_overflow_wraps_safely() {
        let (cache, dir) = test_cache("gen-overflow");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        let meta = cache.lease_meta().unwrap();
        put_raw(
            &cache,
            BUCKET_FAKEIP_LEASE,
            LEASE_META_KEY,
            &LeaseMeta {
                generation: u64::MAX,
                ..meta
            }
            .encode(now_ms()),
        );
        // No panic/wrap collision: the lease bucket
        // drops atomically with the reset.
        cache.clear_fakeip();
        assert_eq!(cache.lease_meta().unwrap().generation, 1);
        let (map, _, _) = cache.load_fakeip();
        assert!(map.is_empty());
        assert!(cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn deep_corruption_resets_and_recovers_fresh() {
        let (cache, dir) = test_cache("deep-corrupt");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        // The flag note_read_error sets on a structural
        // read error (deep page corruption): recovery
        // must reset (official resetDB) and re-stamp,
        // not serve the unverifiable mapping.
        cache.state.lock().unwrap().db_corrupt = Some("injected deep corruption".to_string());
        let (map, _, _) = cache.load_fakeip();
        assert!(map.is_empty(), "{map:?}");
        assert!(cache.fakeip_recovery_ready());
        assert_eq!(cache.lease_meta().unwrap().generation, 1);
        assert_eq!(
            cache
                .lease_fakeip("b.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.2"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn meta_missing_after_recovery_fails_closed_then_recovers() {
        let (cache, dir) = test_cache("meta-missing");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        // Post-recovery corruption: allocation fails
        // closed instead of restarting generation at 1.
        delete_raw(&cache, BUCKET_FAKEIP_LEASE, LEASE_META_KEY);
        let err = cache
            .lease_fakeip("b.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("meta missing"), "{err}");
        // Recovery repairs it (official metadata proves
        // ranges; records dropped, generation bumps).
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map["a.example#4"], "198.18.0.2");
        assert_eq!(cache.lease_meta().unwrap().generation, 2);
        assert_eq!(
            cache
                .lease_fakeip("b.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.3"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Batch 4: compatibility acceptance ----

    /// Independent official-shape reader: only the three
    /// official buckets, metadata hand-decoded as four
    /// length-prefixed parts (adapter/fakeip_metadata.go
    /// shape), never touching fakeip_lease. This is what
    /// an official/older kernel sees in our database.
    fn official_reader(cache: &CacheFile) -> (HashMap<String, String>, Vec<Vec<u8>>) {
        let mut map = HashMap::new();
        for (bucket, suffix) in [(BUCKET_FAKEIP_DOMAIN4, "4"), (BUCKET_FAKEIP_DOMAIN6, "6")] {
            let entries = cache
                .with_db(|db| {
                    let mut entries = Vec::new();
                    db.for_each_path(&[bucket], &mut |key, is_bucket, value| {
                        if !is_bucket {
                            entries.push((key.to_vec(), value.to_vec()));
                        }
                        true
                    })?;
                    Ok(entries)
                })
                .unwrap_or_default();
            for (domain, address) in entries {
                // Reverse direction must agree.
                let owner = get_raw(cache, BUCKET_FAKEIP, &address).expect("reverse index");
                assert_eq!(owner, domain, "official index directions disagree");
                let ip: std::net::IpAddr = if address.len() == 4 {
                    std::net::Ipv4Addr::from(<[u8; 4]>::try_from(address.as_slice()).unwrap())
                        .into()
                } else {
                    std::net::Ipv6Addr::from(<[u8; 16]>::try_from(address.as_slice()).unwrap())
                        .into()
                };
                map.insert(
                    format!("{}#{suffix}", String::from_utf8(domain).unwrap()),
                    ip.to_string(),
                );
            }
        }
        let raw =
            get_raw(cache, BUCKET_FAKEIP, KEY_FAKEIP_METADATA).expect("official metadata present");
        let mut parts = Vec::new();
        let mut pos = 0;
        for _ in 0..4 {
            let len = u16::from_be_bytes(raw[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            parts.push(raw[pos..pos + len].to_vec());
            pos += len;
        }
        assert_eq!(pos, raw.len(), "metadata has trailing bytes");
        (map, parts)
    }

    #[tokio::test]
    async fn compat_official_shape_lease_bucket_dropped_and_old_kernel_write() {
        let (cache, dir) = test_cache("compat-official");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        cache
            .lease_fakeip("b.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        cache
            .lease_fakeip(
                "a.example",
                28,
                0xfd00_0000_0000_0000_0000_0000_0000_0000,
                64,
                128,
            )
            .await
            .unwrap();
        // Official reader (lease bucket ignored) sees
        // both directions and exact metadata shape:
        // prefix4, prefix6, current4, current6.
        let (map, parts) = official_reader(&cache);
        assert_eq!(map.len(), 3);
        assert_eq!(map["a.example#4"], "198.18.0.2");
        assert_eq!(map["b.example#4"], "198.18.0.3");
        assert_eq!(map["a.example#6"], "fd00::2");
        assert_eq!(parts[0], vec![198, 18, 0, 0, 15]);
        assert_eq!(parts[1].len(), 17);
        assert_eq!(parts[1][0], 0xfd);
        assert_eq!(parts[1][16], 64);
        assert_eq!(parts[2], vec![198, 18, 0, 3]);
        assert_eq!(parts[3].len(), 16);
        assert_eq!(parts[3][15], 2);

        // An older kernel drops the unknown lease bucket:
        // mappings/cursors survive, records backfill.
        cache
            .transact(|tx, _state| tx.delete_bucket_path(&[BUCKET_FAKEIP_LEASE]))
            .unwrap()
            .unwrap();
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map.len(), 3);
        assert_eq!(next4, 3);
        assert_eq!(cache.lease_meta().unwrap().generation, 1);
        let adopted = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        assert_eq!(adopted.to_string(), "198.18.0.2");
        assert!(get_raw(&cache, BUCKET_FAKEIP_LEASE, &[198, 18, 0, 2]).is_some());

        // An older kernel then allocates writing only the
        // official buckets + metadata cursor: the lease
        // kernel adopts it and continues past its cursor,
        // never reusing the address.
        cache
            .transact(|tx, state| {
                put_fakeip(tx, "198.18.0.4".parse().unwrap(), "old.example")?;
                state.fakeip_next4 = 4;
                let metadata = CacheFile::fakeip_metadata_bytes(state);
                tx.put_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA, &metadata)?;
                Ok(())
            })
            .unwrap()
            .unwrap();
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map["old.example#4"], "198.18.0.4");
        assert_eq!(next4, 4);
        assert_eq!(
            cache
                .lease_fakeip("old.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.4"
        );
        assert_eq!(
            cache
                .lease_fakeip("new.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.5"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn compat_metadata_dropped_rebuilt_from_lease_proof() {
        let (cache, dir) = test_cache("compat-metadata-drop");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        let generation = cache.lease_meta().unwrap().generation;
        // Official metadata lost, lease bucket intact:
        // recovery rebuilds the exact official shape.
        delete_raw(&cache, BUCKET_FAKEIP, KEY_FAKEIP_METADATA);
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map["a.example#4"], "198.18.0.2");
        assert_eq!(next4, 2);
        assert_eq!(cache.lease_meta().unwrap().generation, generation);
        let (official_map, parts) = official_reader(&cache);
        assert_eq!(official_map, map);
        assert_eq!(parts[0], vec![198, 18, 0, 0, 15]);
        assert_eq!(parts[2], vec![198, 18, 0, 2]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn compat_legacy_json_roundtrip() {
        // Pre-bbolt JSON cache.db from the old kernel:
        // fakeip map + counters migrate, stamp, recover,
        // adopt/backfill, and continue past the cursor.
        // An out-of-range legacy pair is dropped, never
        // answered.
        let dir = std::env::temp_dir().join(format!(
            "netlab-fakeip-legacy-json-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        std::fs::write(
            &path,
            br#"{"version":1,"namespaces":{"":{"mode":"global","fakeip":{"old.example#4":"198.18.0.2","dual.example#6":"fd00::2","stray.example#4":"10.0.0.2"},"fakeip_next4":2,"fakeip_next6":"2"}}}"#,
        )
        .unwrap();
        let logger = Arc::new(common::Logger::new(true, None, None, false, false).unwrap());
        let cache = Arc::new(
            CacheFile::open(
                path.to_string_lossy().into_owned(),
                String::new(),
                true,
                false,
                false,
                Duration::from_secs(60),
                0,
                Duration::ZERO,
                logger,
            )
            .unwrap(),
        );
        cache.set_fakeip_ranges(
            Some((0xc612_0000, 15)),
            Some((0xfd00_0000_0000_0000_0000_0000_0000_0000, 64)),
        );
        cache.stamp_migrated_fakeip();
        let (map, next4, next6) = cache.load_fakeip();
        assert_eq!(map.len(), 2, "{map:?}");
        assert_eq!(map["old.example#4"], "198.18.0.2");
        assert_eq!(map["dual.example#6"], "fd00::2");
        assert_eq!((next4, next6), (2, 2));
        assert_eq!(
            cache
                .lease_fakeip("old.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.2"
        );
        assert!(get_raw(&cache, BUCKET_FAKEIP_LEASE, &[198, 18, 0, 2]).is_some());
        assert_eq!(
            cache
                .lease_fakeip("new.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.3"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn compat_range_change_and_clear_roundtrip() {
        let (cache, dir) = test_cache("compat-range-clear");
        cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        // Range change: proved reset, generation bumps,
        // allocation restarts in the new range.
        cache.set_fakeip_ranges(Some((0xc614_0000, 15)), None);
        let (map, _, _) = cache.load_fakeip();
        assert!(map.is_empty());
        assert_eq!(cache.lease_meta().unwrap().generation, 2);
        assert_eq!(
            cache
                .lease_fakeip("a.example", 1, 0xc614_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.20.0.2"
        );
        // Clear: generation bumps, mapping epoch bumps,
        // lease works immediately (reset stamps lease
        // meta) and after a recovery round-trip the
        // official metadata is rebuilt in exact shape.
        let epoch = cache.fakeip_mapping_epoch();
        cache.clear_fakeip();
        assert!(cache.fakeip_mapping_epoch() > epoch);
        assert_eq!(cache.lease_meta().unwrap().generation, 3);
        assert_eq!(
            cache
                .lease_fakeip("a.example", 1, 0xc614_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.20.0.2"
        );
        let (map, next4, _) = cache.load_fakeip();
        assert_eq!(map["a.example#4"], "198.20.0.2");
        assert_eq!(next4, 2);
        let (_, parts) = official_reader(&cache);
        assert_eq!(parts[0], vec![198, 20, 0, 0, 15]);
        assert!(parts[1].is_empty(), "no v6 range configured");
        assert_eq!(parts[2], vec![198, 20, 0, 2]);
        assert!(parts[3].is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn compat_non_primary_range_fails_closed() {
        // Batch 4 residual fix: a second distinct range
        // cannot be represented in the durable store;
        // its leases SERVFAIL explicitly instead of
        // allocating space recovery deletes, and the
        // primary range is undisturbed.
        let (cache, dir) = test_cache("compat-non-primary");
        let ip = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        let epoch = cache.fakeip_mapping_epoch();
        let err = cache
            .lease_fakeip("b.example", 1, 0xc614_0000, 15, 32)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not the durable store range"), "{err}");
        // Even adopting an existing domain through the
        // non-primary range refuses (it must not delete
        // or flip the primary mapping).
        assert!(cache
            .lease_fakeip("a.example", 1, 0xc614_0000, 15, 32)
            .await
            .is_err());
        let (map, _, _) = cache.load_fakeip();
        assert_eq!(map.len(), 1);
        assert_eq!(map["a.example#4"], ip.to_string());
        assert_eq!(cache.fakeip_mapping_epoch(), epoch);
        assert_eq!(
            cache
                .lease_fakeip("b.example", 1, 0xc612_0000, 15, 32)
                .await
                .unwrap()
                .to_string(),
            "198.18.0.3"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mapping_epoch_bumps_on_recycle_and_repair_not_clean() {
        let (cache, dir) = test_cache("mapping-epoch");
        cache.set_fakeip_ranges(Some((0xc612_0000, 30)), None);
        cache.load_fakeip();
        let ip = cache
            .lease_fakeip("a.example", 1, 0xc612_0000, 30, 32)
            .await
            .unwrap();
        // Clean recovery: no bump (in-memory tables stay
        // valid, no revalidation storm on restart).
        let epoch = cache.fakeip_mapping_epoch();
        cache.load_fakeip();
        assert_eq!(cache.fakeip_mapping_epoch(), epoch);
        // Repair recovery (dangling index dropped): bump.
        put_raw(
            &cache,
            BUCKET_FAKEIP_DOMAIN4,
            b"dangling.example",
            &[198, 18, 0, 9],
        );
        cache.load_fakeip();
        assert!(cache.fakeip_mapping_epoch() > epoch);
        // Recycle: bump, so a stale in-memory hit for the
        // old owner revalidates instead of answering the
        // reassigned address.
        let epoch = cache.fakeip_mapping_epoch();
        age_lease(&cache, ip, adapter::FAKEIP_LEASE_TTL_MS + 1, 0);
        assert_eq!(
            cache
                .lease_fakeip("b.example", 1, 0xc612_0000, 30, 32)
                .await
                .unwrap(),
            ip
        );
        assert!(cache.fakeip_mapping_epoch() > epoch);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ephemeral_store_takes_no_hold_and_commits_nothing() {
        // store_fakeip off: hold is None (ephemeral wrap
        // allocation in the dns layer is unchanged, see
        // dns fakeip_allocation_wraps_inside_range_and_evicts).
        let dir = std::env::temp_dir().join(format!(
            "netlab-fakeip-ephemeral-{}-{}",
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
            false,
            false,
            false,
            Duration::from_secs(60),
            0,
            Duration::ZERO,
            logger,
        )
        .unwrap();
        assert!(cache
            .hold_fakeip("198.18.0.2".parse().unwrap(), "a.example")
            .unwrap()
            .is_none());
        assert_eq!(cache.lease_commits(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Batch 4: deterministic performance structure ----
    // (measured numbers: ignored bench below + parity
    // ledger; these assertions pin the structure the
    // numbers rely on, without wall-clock thresholds.)

    #[tokio::test]
    async fn perf_group_commit_counts_and_hold_free() {
        let (cache, dir) = test_cache("perf-structure");
        // 128 distinct leases enqueued together: exactly
        // one group commit (one apply+sync sequence).
        let mut receivers = Vec::new();
        for i in 0..LEASE_BATCH_MAX {
            let (receiver, _, _) = cache
                .enqueue_lease(request(&format!("burst{i}.example")))
                .unwrap();
            receivers.push(receiver);
        }
        let commits = cache.lease_commits();
        cache.drive_lease_queue_blocking();
        for receiver in receivers {
            receiver.await.unwrap().unwrap();
        }
        assert_eq!(cache.lease_commits() - commits, 1);
        let burst_stats = cache.last_commit_stats().expect("burst commit stats");
        // Isolated leases: one commit each (the 2ms
        // window buys nothing without a burst; stated
        // cost, identical sync count to per-query sync).
        let commits = cache.lease_commits();
        for i in 0..3 {
            cache
                .lease_fakeip(&format!("iso{i}.example"), 1, 0xc612_0000, 15, 32)
                .await
                .unwrap();
        }
        assert_eq!(cache.lease_commits() - commits, 3);
        let single_stats = cache.last_commit_stats().expect("single commit stats");
        // Write amplification structure: a 128-lease
        // commit writes far less than 128 single commits
        // (generous bound; measured pages in the ledger).
        assert!(
            burst_stats.written_pages < single_stats.written_pages * 16,
            "burst128 wrote {} pages, single wrote {}",
            burst_stats.written_pages,
            single_stats.written_pages
        );
        // Hold acquire/release: no commit, no fsync.
        let commits = cache.lease_commits();
        let ip = "198.18.0.2".parse().unwrap();
        for _ in 0..16 {
            let hold = cache.hold_fakeip(ip, "burst0.example").unwrap();
            assert!(hold.is_some());
            drop(hold);
        }
        assert_eq!(cache.lease_commits(), commits);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn perf_recycle_scan_once_per_batch() {
        // Exhausted batch: first pass + exactly one
        // recycle transaction (one O(lease-bucket) scan
        // serves the whole batch, not one per request).
        let (cache, dir) = test_cache("perf-recycle-once");
        cache.set_fakeip_ranges(Some((0xc612_0000, 29)), None);
        cache.load_fakeip();
        let fill: Vec<LeaseRequest> = (0..5)
            .map(|i| LeaseRequest {
                domain: format!("h{i}.example"),
                v6: false,
                base: 0xc612_0000,
                prefix: 29,
                bits: 32,
            })
            .collect();
        let ips: Vec<std::net::IpAddr> = cache
            .commit_lease_batch(&fill, cache.fakeip_barrier_epoch())
            .into_iter()
            .map(|ack| ack.unwrap())
            .collect();
        for ip in &ips[..2] {
            age_lease(&cache, *ip, adapter::FAKEIP_LEASE_TTL_MS + 1, 0);
        }
        let commits = cache.lease_commits();
        let batch: Vec<LeaseRequest> = (0..3)
            .map(|i| LeaseRequest {
                domain: format!("n{i}.example"),
                v6: false,
                base: 0xc612_0000,
                prefix: 29,
                bits: 32,
            })
            .collect();
        let results = cache.commit_lease_batch(&batch, cache.fakeip_barrier_epoch());
        assert!(results[0].is_ok() && results[1].is_ok() && results[2].is_err());
        assert_eq!(cache.lease_commits() - commits, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Batch 4 measurement bench (ignored) ----
    // Run: cargo test -p sing-box-service --lib
    //   fakeip_lease_bench_batch4 -- --ignored --nocapture
    // FAKEIP_BENCH_DIR places cache.db on a chosen
    // filesystem (default: temp_dir, often tmpfs where
    // fsync is nearly free; numbers must be reported
    // with the environment, never as device numbers).

    fn bench_percentiles(mut samples: Vec<Duration>) -> (Duration, Duration, Duration, Duration) {
        samples.sort();
        let at = |q: f64| samples[((samples.len() as f64 * q) as usize).min(samples.len() - 1)];
        (at(0.50), at(0.95), at(0.99), *samples.last().unwrap())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "batch4 measurement; run explicitly with --ignored --nocapture"]
    async fn fakeip_lease_bench_batch4() {
        let base_dir = std::env::var("FAKEIP_BENCH_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let dir = base_dir.join(format!(
            "netlab-fakeip-bench-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let logger = Arc::new(common::Logger::new(true, None, None, false, false).unwrap());
        let cache = Arc::new(
            CacheFile::open(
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
            .unwrap(),
        );
        cache.set_fakeip_ranges(Some((0xc612_0000, 15)), None);
        cache.load_fakeip();
        println!("BENCH dir={}", dir.display());

        // Isolated leases (2ms window + one commit each).
        let mut samples = Vec::new();
        let commits = cache.lease_commits();
        for i in 0..200 {
            let start = Instant::now();
            cache
                .lease_fakeip(&format!("iso{i}.example"), 1, 0xc612_0000, 15, 32)
                .await
                .unwrap();
            samples.push(start.elapsed());
        }
        let (p50, p95, p99, max) = bench_percentiles(samples);
        println!(
            "BENCH isolated n=200 commits={} p50={p50:?} p95={p95:?} p99={p99:?} max={max:?}",
            cache.lease_commits() - commits
        );

        // Bursts: concurrent lease_fakeip, per-waiter
        // latency from spawn, commits per round.
        for (burst, rounds) in [(128usize, 10usize), (1024, 3)] {
            let mut samples = Vec::new();
            let mut round_commits = Vec::new();
            for round in 0..rounds {
                let commits = cache.lease_commits();
                let mut joins = Vec::new();
                for i in 0..burst {
                    let cache = cache.clone();
                    joins.push(tokio::spawn(async move {
                        let start = Instant::now();
                        cache
                            .lease_fakeip(
                                &format!("burst{burst}-{round}-{i}.example"),
                                1,
                                0xc612_0000,
                                15,
                                32,
                            )
                            .await
                            .unwrap();
                        start.elapsed()
                    }));
                }
                for join in joins {
                    samples.push(join.await.unwrap());
                }
                round_commits.push(cache.lease_commits() - commits);
            }
            let (p50, p95, p99, max) = bench_percentiles(samples);
            println!(
                "BENCH burst{burst} rounds={rounds} commits_per_round={round_commits:?} p50={p50:?} p95={p95:?} p99={p99:?} max={max:?}"
            );
        }

        // Direct commit (no window): batch size vs pages
        // written / duration. Sync ops per commit are a
        // code constant (apply_commit: msync dirty +
        // msync meta + sync_all on unix).
        for size in [1usize, 16, 128] {
            let mut durations = Vec::new();
            let mut written = Vec::new();
            let mut loaded = Vec::new();
            for round in 0..5 {
                let batch: Vec<LeaseRequest> = (0..size)
                    .map(|i| request(&format!("direct{size}-{round}-{i}.example")))
                    .collect();
                let start = Instant::now();
                let results = cache.commit_lease_batch(&batch, cache.fakeip_barrier_epoch());
                durations.push(start.elapsed());
                assert!(results.iter().all(|r| r.is_ok()));
                let stats = cache.last_commit_stats().unwrap();
                written.push(stats.written_pages);
                loaded.push(stats.loaded_pages);
            }
            let (p50, _, _, max) = bench_percentiles(durations);
            println!(
                "BENCH direct_commit size={size} p50={p50:?} max={max:?} written_pages={written:?} loaded_pages={loaded:?} file_bytes={}",
                std::fs::metadata(dir.join("cache.db")).unwrap().len()
            );
        }

        // Hold acquire/release, uncontended.
        let ip = cache
            .lease_fakeip("held.example", 1, 0xc612_0000, 15, 32)
            .await
            .unwrap();
        let mut samples = Vec::new();
        for _ in 0..10_000 {
            let start = Instant::now();
            let hold = cache.hold_fakeip(ip, "held.example").unwrap();
            drop(hold);
            samples.push(start.elapsed());
        }
        let (p50, p95, p99, max) = bench_percentiles(samples);
        println!("BENCH hold_uncontended n=10000 p50={p50:?} p95={p95:?} p99={p99:?} max={max:?}");

        // Full-bucket costs on a fresh /19 pool (8189
        // usable): fill, clean recovery scan, recycle
        // scan, hold latency during recycle commits.
        let dir2 = dir.join("full");
        std::fs::create_dir_all(&dir2).unwrap();
        let logger = Arc::new(common::Logger::new(true, None, None, false, false).unwrap());
        let full = Arc::new(
            CacheFile::open(
                dir2.join("cache.db").to_string_lossy().into_owned(),
                String::new(),
                true,
                false,
                false,
                Duration::from_secs(60),
                0,
                Duration::ZERO,
                logger,
            )
            .unwrap(),
        );
        full.set_fakeip_ranges(Some((0xc612_0000, 19)), None);
        full.load_fakeip();
        let fill_start = Instant::now();
        let mut filled = 0usize;
        while filled < 8189 {
            let size = (8189 - filled).min(LEASE_BATCH_MAX);
            let batch: Vec<LeaseRequest> = (0..size)
                .map(|i| LeaseRequest {
                    domain: format!("full{}.example", filled + i),
                    v6: false,
                    base: 0xc612_0000,
                    prefix: 19,
                    bits: 32,
                })
                .collect();
            let results = full.commit_lease_batch(&batch, full.fakeip_barrier_epoch());
            assert!(results.iter().all(|r| r.is_ok()));
            filled += size;
        }
        println!(
            "BENCH full_fill n=8189 elapsed={:?} file_bytes={}",
            fill_start.elapsed(),
            std::fs::metadata(dir2.join("cache.db")).unwrap().len()
        );
        let mut samples = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            let (map, _, _) = full.load_fakeip();
            assert_eq!(map.len(), 8189);
            samples.push(start.elapsed());
        }
        let (p50, _, _, max) = bench_percentiles(samples);
        println!("BENCH recovery_clean_scan n=8189 p50={p50:?} max={max:?}");
        // Age every lease past expiry in one transaction,
        // except keep full0 fresh for hold contention.
        full.transact(|tx, _state| {
            let mut entries = Vec::new();
            tx.for_each_path(&[BUCKET_FAKEIP_LEASE], &mut |key, is_bucket, value| {
                if !is_bucket && key != LEASE_META_KEY {
                    entries.push((key.to_vec(), value.to_vec()));
                }
                true
            })?;
            for (address, data) in entries {
                let record = decode_lease_record(&data).unwrap();
                if record.domain == "full0.example" {
                    continue;
                }
                tx.put_path(
                    &[BUCKET_FAKEIP_LEASE],
                    &address,
                    &lease_record(
                        record.generation,
                        record.fingerprint,
                        now_ms().saturating_sub(adapter::FAKEIP_LEASE_TTL_MS + 1),
                        &record.domain,
                    ),
                )?;
            }
            Ok(())
        })
        .unwrap()
        .unwrap();
        let mut samples = Vec::new();
        for i in 0..20 {
            let batch = vec![LeaseRequest {
                domain: format!("recycle{i}.example"),
                v6: false,
                base: 0xc612_0000,
                prefix: 19,
                bits: 32,
            }];
            let start = Instant::now();
            let results = full.commit_lease_batch(&batch, full.fakeip_barrier_epoch());
            samples.push(start.elapsed());
            assert!(results[0].is_ok(), "{:?}", results[0]);
        }
        let (p50, p95, _, max) = bench_percentiles(samples);
        println!("BENCH recycle_full_scan n=8189 p50={p50:?} p95={p95:?} max={max:?}");
        // Hold latency while another thread recycles:
        // acquisition blocks only for the recycle
        // transaction (ownership lock), never a commit
        // of its own.
        let held_ip: std::net::IpAddr = "198.18.0.2".parse().unwrap();
        let recycle_done = Arc::new(AtomicBool::new(false));
        let recycler = {
            let full = full.clone();
            let recycle_done = recycle_done.clone();
            std::thread::spawn(move || {
                for i in 0..20 {
                    let batch = vec![LeaseRequest {
                        domain: format!("recycle-bg{i}.example"),
                        v6: false,
                        base: 0xc612_0000,
                        prefix: 19,
                        bits: 32,
                    }];
                    let results = full.commit_lease_batch(&batch, full.fakeip_barrier_epoch());
                    assert!(results[0].is_ok());
                }
                recycle_done.store(true, Ordering::SeqCst);
            })
        };
        // Sample for the recycler's whole run: a fixed
        // count finishes before contention starts on a
        // slow-sync filesystem.
        let mut samples = Vec::new();
        while !recycle_done.load(Ordering::SeqCst) && samples.len() < 200_000 {
            let start = Instant::now();
            let hold = full.hold_fakeip(held_ip, "full0.example").unwrap();
            assert!(hold.is_some());
            drop(hold);
            samples.push(start.elapsed());
        }
        recycler.join().unwrap();
        let hold_samples = samples.len();
        let (p50, p95, p99, max) = bench_percentiles(samples);
        println!(
            "BENCH hold_during_recycle n={hold_samples} p50={p50:?} p95={p95:?} p99={p99:?} max={max:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
