// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl CacheFile {
    // ---- fakeip (experimental/cachefile/fakeip.go) ----

    pub fn set_fakeip_ranges(&self, range4: Option<(u128, u32)>, range6: Option<(u128, u32)>) {
        let mut state = self.state.lock().unwrap();
        state.fakeip_range4 = range4;
        state.fakeip_range6 = range6;
    }

    pub(crate) fn fakeip_metadata_bytes(state: &CacheState) -> Vec<u8> {
        // adapter/fakeip_metadata.go: four length-prefixed
        // netip Prefix/Addr MarshalBinary values. Prefix =
        // addr bytes + bits byte; invalid = empty.
        fn prefix(range: Option<(u128, u32)>, v6: bool) -> Vec<u8> {
            match range {
                None => Vec::new(),
                Some((base, bits)) => {
                    let mut out = if v6 {
                        base.to_be_bytes().to_vec()
                    } else {
                        (base as u32).to_be_bytes().to_vec()
                    };
                    out.push(bits as u8);
                    out
                }
            }
        }
        fn current(range: Option<(u128, u32)>, next: u128, v6: bool) -> Vec<u8> {
            match range {
                None => Vec::new(),
                Some((base, _)) => {
                    // Official pool current starts at
                    // network+1 before any allocation.
                    let value = base + next.max(1);
                    if v6 {
                        value.to_be_bytes().to_vec()
                    } else {
                        (value as u32).to_be_bytes().to_vec()
                    }
                }
            }
        }
        let mut out = Vec::new();
        for part in [
            prefix(state.fakeip_range4, false),
            prefix(state.fakeip_range6, true),
            current(state.fakeip_range4, state.fakeip_next4 as u128, false),
            current(state.fakeip_range6, state.fakeip_next6, true),
        ] {
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(&part);
        }
        out
    }

    pub(crate) fn parse_fakeip_metadata(data: &[u8]) -> Option<FakeIpMetadata> {
        let mut pos = 0;
        let mut parts: Vec<&[u8]> = Vec::new();
        for _ in 0..4 {
            let len = u16::from_be_bytes(data.get(pos..pos + 2)?.try_into().ok()?) as usize;
            pos += 2;
            parts.push(data.get(pos..pos + len)?);
            pos += len;
        }
        fn prefix(part: &[u8]) -> Option<Option<(u128, u32)>> {
            match part.len() {
                0 => Some(None),
                5 => Some(Some((
                    u32::from_be_bytes(part[..4].try_into().ok()?) as u128,
                    u32::from(part[4]),
                ))),
                17 => Some(Some((
                    u128::from_be_bytes(part[..16].try_into().ok()?),
                    u32::from(part[16]),
                ))),
                _ => None,
            }
        }
        fn addr(part: &[u8]) -> Option<Option<u128>> {
            match part.len() {
                0 => Some(None),
                4 => Some(Some(u32::from_be_bytes(part.try_into().ok()?) as u128)),
                16 => Some(Some(u128::from_be_bytes(part.try_into().ok()?))),
                _ => None,
            }
        }
        Some((
            prefix(parts[0])?,
            prefix(parts[1])?,
            addr(parts[2])?,
            addr(parts[3])?,
        ))
    }

    /// Load persisted fakeip mappings in the dns snapshot
    /// shape (`domain#4`/`domain#6` -> ip, next offsets),
    /// running batch 3 startup recovery first: the
    /// barrier closes (queued leases fail, new leases
    /// and holds refuse explicitly), the persisted state
    /// is validated and repaired or safely reset in one
    /// transaction (recover_fakeip_in_tx), and the
    /// barrier opens only after cursor/index/lease
    /// consistency is proved. Deep corruption (a bucket
    /// read/write error) follows the official resetDB
    /// timing: the whole database resets empty and
    /// recovery re-runs on the fresh database; if even
    /// that fails the barrier stays closed and leases
    /// SERVFAIL instead of allocating unverified.
    pub fn load_fakeip(&self) -> (HashMap<String, String>, u32, u128) {
        // Lease allocations are durable before they are
        // answered, so there is no queued fakeip state to
        // persist first; flush only drains dns/rdrc.
        self.flush();
        let epoch = self.begin_fakeip_barrier("startup recovery");
        let ranges_configured = {
            let state = self.state.lock().unwrap();
            state.fakeip_range4.is_some() || state.fakeip_range6.is_some()
        };
        if !ranges_configured {
            // No fakeip server: buckets left untouched
            // (official store Start only resets when a
            // range is configured).
            self.finish_fakeip_barrier(epoch, Ok(()));
            return (HashMap::new(), 0, 0);
        }
        match self.recover_fakeip_once() {
            Ok(report) => {
                if report.repaired() {
                    self.bump_fakeip_mapping_epoch();
                }
                self.log_fakeip_recovery(&report, None);
                self.finish_fakeip_barrier(epoch, Ok(()));
                (report.map, report.next4, report.next6)
            }
            Err(RecoveryError::DeepCorrupt(error)) => {
                // Official resetDB timing: the next write
                // transaction resets the corrupted database
                // empty (prepare_locked consumes the flag
                // recovery set), then recovery re-runs and
                // stamps fresh lease meta. Mappings are
                // gone rather than silently reused wrong.
                let _ = self.transact(|_tx, _state| Ok(()));
                match self.recover_fakeip_once() {
                    Ok(report) => {
                        // Deep-corruption reset dropped every
                        // mapping, repaired or not.
                        self.bump_fakeip_mapping_epoch();
                        self.log_fakeip_recovery(&report, Some(&error));
                        self.finish_fakeip_barrier(epoch, Ok(()));
                        (report.map, report.next4, report.next6)
                    }
                    Err(error) => {
                        let error = error.to_string();
                        self.logger.log_tagged(
                            LogLevel::Error,
                            "cache-file",
                            format!(
                                "fakeip recovery failed after corruption reset: {error}; leases refused until next recovery"
                            ),
                        );
                        self.finish_fakeip_barrier(epoch, Err(error));
                        (HashMap::new(), 0, 0)
                    }
                }
            }
            Err(error) => {
                let error = error.to_string();
                self.logger.log_tagged(
                    LogLevel::Error,
                    "cache-file",
                    format!("fakeip recovery failed: {error}; leases refused until next recovery"),
                );
                self.finish_fakeip_barrier(epoch, Err(error));
                (HashMap::new(), 0, 0)
            }
        }
    }

    fn log_fakeip_recovery(&self, report: &FakeIpRecoveryReport, deep_corruption: Option<&str>) {
        let repaired = report.repaired() || deep_corruption.is_some();
        let message = format!(
            "fakeip recovery: kept={} legacy_recordless={} dropped_index={} dropped_out_of_range={} dropped_records={} generation={} cursor4={} cursor6={} cursor_clamped={} reset={:?} deep_corruption={:?}",
            report.kept,
            report.legacy_recordless,
            report.dropped_index,
            report.dropped_out_of_range,
            report.dropped_records,
            report.generation,
            report.next4,
            report.next6,
            report.cursor_clamped,
            report.reset_reason,
            deep_corruption,
        );
        self.logger.log_tagged(
            if repaired {
                LogLevel::Warn
            } else {
                LogLevel::Info
            },
            "cache-file",
            message,
        );
    }

    /// One recovery transaction (batch 3). Read/write
    /// errors inside are deep corruption: the closure
    /// flags db_corrupt (official resetDB on the next
    /// write) and reports DeepCorrupt with nothing
    /// written; the caller resets and re-runs.
    fn recover_fakeip_once(&self) -> Result<FakeIpRecoveryReport, RecoveryError> {
        let outcome = self.transact(|tx, state| match Self::recover_fakeip_in_tx(tx, state) {
            Ok(report) => Ok(RecoveryOutcome::Done(Box::new(report))),
            Err(error) => {
                state.db_corrupt = Some(error.clone());
                state.fakeip_next4 = 0;
                state.fakeip_next6 = 0;
                Ok(RecoveryOutcome::DeepCorrupt(error))
            }
        });
        match outcome {
            Ok(Some(RecoveryOutcome::Done(report))) => Ok(*report),
            Ok(Some(RecoveryOutcome::DeepCorrupt(error))) => Err(RecoveryError::DeepCorrupt(error)),
            // prepare_locked already reset a previously
            // flagged corrupted database before the
            // closure ran; re-running recovery stamps the
            // fresh database.
            Ok(None) => Err(RecoveryError::DeepCorrupt(
                "database corrupted and reset before fakeip recovery".to_string(),
            )),
            Err(error) => Err(RecoveryError::Fatal(error.to_string())),
        }
    }

    /// Validate/repair the persisted fakeip state inside
    /// `tx` (batch 3) and prove the invariant the
    /// barrier opens on:
    ///
    /// - Ranges are proved by the official metadata
    ///   and/or the lease fingerprint. A proved range
    ///   change, or state whose ranges neither proves
    ///   (metadata/lease-meta absent, corrupt, or
    ///   fingerprint-mismatched while mappings exist),
    ///   safely resets all fakeip buckets in this
    ///   transaction with generation+1; a fresh empty
    ///   database just stamps generation 1.
    /// - When the official metadata proves the ranges
    ///   but the lease bucket is absent/corrupt/
    ///   fingerprint-mismatched, only the lease records
    ///   are dropped (generation bumps past every seen
    ///   record): mappings stay as legacy record-less
    ///   and backfill on first re-lease. Symmetrically,
    ///   corrupt/absent official metadata with a proving
    ///   lease fingerprint is rebuilt from lease state.
    /// - Every kept mapping is bidirectionally
    ///   consistent, has a valid domain, and sits at a
    ///   usable offset in the configured range.
    ///   Dangling index entries and out-of-range pairs
    ///   are deleted, never answered. Lease records
    ///   must be generation/fingerprint/domain
    ///   consistent and not future-dated past clock
    ///   skew; stale/corrupt/orphan records are deleted
    ///   and the mapping kept legacy (never recycled
    ///   until re-leased, so no address is reused on
    ///   untrusted expiry data).
    /// - Cursors end at max(lease meta, official
    ///   metadata, in-memory, max kept offset) clamped
    ///   to the pool end: never behind a kept mapping
    ///   (no wrap reuse), never rewound into freed
    ///   addresses a client may still hold (a corrupt
    ///   beyond-pool cursor clamps to the end and pool
    ///   pressure recycles expired leases instead).
    /// - Meta/metadata are rewritten in the same
    ///   transaction whenever anything was repaired or
    ///   they disagreed with the proved cursors; a clean
    ///   proof writes nothing.
    fn recover_fakeip_in_tx(
        tx: &mut crate::bbolt_db::WriteTx,
        state: &mut CacheState,
    ) -> Result<FakeIpRecoveryReport, String> {
        type BucketEntries = Vec<(Vec<u8>, Vec<u8>)>;
        fn collect(
            tx: &mut crate::bbolt_db::WriteTx,
            bucket: &[u8],
        ) -> Result<BucketEntries, String> {
            let mut entries = Vec::new();
            tx.for_each_path(&[bucket], &mut |key, is_bucket, value| {
                if !is_bucket {
                    entries.push((key.to_vec(), value.to_vec()));
                }
                true
            })?;
            Ok(entries)
        }
        fn valid_domain(bytes: &[u8]) -> Option<String> {
            let domain = std::str::from_utf8(bytes).ok()?;
            if domain.is_empty()
                || domain.len() > 255
                || domain.ends_with('.')
                || domain.contains('\0')
            {
                return None;
            }
            Some(domain.to_string())
        }
        fn range_params(range: Option<(u128, u32)>, bits: u32) -> Option<(u128, u128)> {
            let (base, prefix) = range?;
            let host_bits = bits.saturating_sub(prefix);
            let range_size: u128 = if host_bits >= 128 {
                u128::MAX
            } else {
                1u128 << host_bits
            };
            let network = if host_bits >= 128 {
                0
            } else {
                base & !(range_size - 1)
            };
            Some((
                network,
                if host_bits >= 128 {
                    u128::MAX - 1
                } else {
                    range_size.saturating_sub(2)
                },
            ))
        }

        let range4 = state.fakeip_range4;
        let range6 = state.fakeip_range6;
        let fingerprint = lease_fingerprint(range4, range6);
        let metadata_raw = tx.get_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA)?;
        let metadata = metadata_raw
            .as_deref()
            .and_then(Self::parse_fakeip_metadata);
        let lease_meta_raw = tx.get_path(&[BUCKET_FAKEIP_LEASE], LEASE_META_KEY)?;
        let lease_meta = lease_meta_raw.as_deref().and_then(LeaseMeta::decode);
        let address_entries: BucketEntries = collect(tx, BUCKET_FAKEIP)?
            .into_iter()
            .filter(|(key, _)| key.as_slice() != KEY_FAKEIP_METADATA)
            .collect();
        let domain4_entries = collect(tx, BUCKET_FAKEIP_DOMAIN4)?;
        let domain6_entries = collect(tx, BUCKET_FAKEIP_DOMAIN6)?;
        let lease_entries: BucketEntries = collect(tx, BUCKET_FAKEIP_LEASE)?
            .into_iter()
            .filter(|(key, _)| key.as_slice() != LEASE_META_KEY)
            .collect();
        let any_state = metadata_raw.is_some()
            || lease_meta_raw.is_some()
            || !address_entries.is_empty()
            || !domain4_entries.is_empty()
            || !domain6_entries.is_empty()
            || !lease_entries.is_empty();
        let official_proves =
            metadata.is_some_and(|(meta4, meta6, _, _)| meta4 == range4 && meta6 == range6);
        let official_range_change =
            metadata.is_some_and(|(meta4, meta6, _, _)| meta4 != range4 || meta6 != range6);
        let lease_proves = lease_meta.is_some_and(|meta| meta.fingerprint == fingerprint);
        let max_record_generation = lease_entries
            .iter()
            .filter_map(|(_, data)| decode_lease_record(data))
            .map(|record| record.generation)
            .max()
            .unwrap_or(0);
        let next_generation = |seen: u64| seen.checked_add(1).unwrap_or(1);

        let reset_reason = if official_range_change {
            Some("range change".to_string())
        } else if !official_proves && !lease_proves && any_state {
            Some(format!(
                "ranges unprovable (official metadata {}, lease meta {})",
                match (&metadata_raw, &metadata) {
                    (None, _) => "absent",
                    (Some(_), None) => "corrupt",
                    _ => "mismatched",
                },
                match (&lease_meta_raw, &lease_meta) {
                    (None, _) => "absent",
                    (Some(_), None) => "corrupt",
                    _ => "fingerprint mismatch",
                },
            ))
        } else {
            None
        };
        if let Some(reason) = reset_reason {
            // Safe reset: all four buckets drop together
            // and generation bumps past anything seen, so
            // no stale record can be mistaken for current
            // (the bucket drop is atomic with the bump).
            let seen = lease_meta
                .map(|meta| meta.generation)
                .unwrap_or(0)
                .max(max_record_generation);
            let generation = next_generation(seen);
            tx.delete_bucket_path(&[BUCKET_FAKEIP])?;
            tx.delete_bucket_path(&[BUCKET_FAKEIP_DOMAIN4])?;
            tx.delete_bucket_path(&[BUCKET_FAKEIP_DOMAIN6])?;
            tx.delete_bucket_path(&[BUCKET_FAKEIP_LEASE])?;
            state.fakeip_next4 = 0;
            state.fakeip_next6 = 0;
            let meta = LeaseMeta {
                generation,
                fingerprint,
                cursor4: 0,
                cursor6: 0,
            };
            tx.put_path(
                &[BUCKET_FAKEIP_LEASE],
                LEASE_META_KEY,
                &meta.encode(now_ms()),
            )?;
            let metadata = Self::fakeip_metadata_bytes(state);
            tx.put_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA, &metadata)?;
            return Ok(FakeIpRecoveryReport {
                map: HashMap::new(),
                next4: 0,
                next6: 0,
                kept: 0,
                legacy_recordless: 0,
                dropped_index: address_entries.len()
                    + domain4_entries.len()
                    + domain6_entries.len(),
                dropped_out_of_range: 0,
                dropped_records: lease_entries.len(),
                generation,
                cursor_clamped: false,
                reset_reason: Some(reason),
            });
        }

        // Ranges proved (or a fresh empty database).
        // The lease bucket is trusted only when its meta
        // decodes and its fingerprint matches; otherwise
        // its records are dropped below and the
        // generation bumps past every seen record.
        let lease_trusted = lease_proves;
        let generation = if lease_trusted {
            lease_meta.unwrap().generation
        } else if lease_meta_raw.is_none() && lease_entries.is_empty() {
            // Pre-lease legacy database (official
            // metadata proved the ranges) or fresh empty.
            1
        } else {
            next_generation(
                lease_meta
                    .map(|meta| meta.generation)
                    .unwrap_or(0)
                    .max(max_record_generation),
            )
        };

        let address_map: HashMap<Vec<u8>, Vec<u8>> = address_entries.iter().cloned().collect();
        let mut kept: HashMap<Vec<u8>, (String, bool, u128)> = HashMap::new();
        let mut dropped_index = 0usize;
        let mut dropped_out_of_range = 0usize;
        let mut deleted_address: std::collections::HashSet<Vec<u8>> =
            std::collections::HashSet::new();
        for (entries, bucket, suffix_v6, range, bits) in [
            (domain4_entries, BUCKET_FAKEIP_DOMAIN4, false, range4, 32),
            (domain6_entries, BUCKET_FAKEIP_DOMAIN6, true, range6, 128),
        ] {
            let want_len = if suffix_v6 { 16 } else { 4 };
            for (domain_bytes, address) in entries {
                let domain = valid_domain(&domain_bytes);
                let pair_consistent = domain.is_some()
                    && address.len() == want_len
                    && address_map.get(&address) == Some(&domain_bytes);
                let offset = match (pair_consistent, range_params(range, bits)) {
                    (true, Some((network, max_offset))) => {
                        let value: u128 = address
                            .iter()
                            .fold(0u128, |acc, byte| (acc << 8) | u128::from(*byte));
                        let offset = value.wrapping_sub(network);
                        (2..=max_offset).contains(&offset).then_some(offset)
                    }
                    _ => None,
                };
                match (domain, offset) {
                    (Some(domain), Some(offset)) => {
                        kept.insert(address, (domain, suffix_v6, offset));
                    }
                    _ => {
                        tx.delete_path(&[bucket], &domain_bytes)?;
                        if pair_consistent {
                            // Consistent pair outside the
                            // configured range / usable
                            // offsets: delete both sides,
                            // never answer it.
                            tx.delete_path(&[BUCKET_FAKEIP], &address)?;
                            deleted_address.insert(address);
                            dropped_out_of_range += 1;
                        } else {
                            dropped_index += 1;
                        }
                    }
                }
            }
        }
        // Address entries no kept mapping claims are
        // orphans (or invalid keys/domains): delete so
        // the address is not silently blocked or reused
        // with a wrong owner. The cursor proof below
        // still never rewinds past them.
        for (address, _domain_bytes) in &address_entries {
            if kept.contains_key(address) || deleted_address.contains(address) {
                continue;
            }
            tx.delete_path(&[BUCKET_FAKEIP], address)?;
            dropped_index += 1;
        }
        // Lease records: trusted bucket only, and each
        // record must name a kept mapping with matching
        // generation/fingerprint/domain and a plausible
        // renewal time.
        let now = now_ms();
        let mut kept_records: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut dropped_records = 0usize;
        for (address, data) in &lease_entries {
            let record = decode_lease_record(data);
            let valid = lease_trusted
                && matches!(address.len(), 4 | 16)
                && record.as_ref().is_some_and(|record| {
                    record.generation == generation
                        && record.fingerprint == fingerprint
                        && record.allocated_ms <= now.saturating_add(LEASE_RELEASE_GRACE_MS)
                        && kept
                            .get(address)
                            .is_some_and(|(domain, _, _)| *domain == record.domain)
                });
            if valid {
                kept_records.insert(address.clone());
            } else {
                tx.delete_path(&[BUCKET_FAKEIP_LEASE], address)?;
                dropped_records += 1;
            }
        }
        let legacy_recordless = kept.len() - kept_records.len();

        // Cursor proof: floor from every surviving
        // source plus the max kept offset, clamped to
        // the pool end (never rewound into freed space).
        let (meta_cursor4, meta_cursor6) = if lease_trusted {
            let meta = lease_meta.unwrap();
            (meta.cursor4, meta.cursor6)
        } else {
            (0, 0)
        };
        let (metadata_cursor4, metadata_cursor6) = match metadata {
            Some((_, _, current4, current6)) => {
                let cursor4 = match (range4, current4) {
                    (Some((base, _)), Some(current)) => current.saturating_sub(base),
                    _ => 0,
                };
                let cursor6 = match (range6, current6) {
                    (Some((base, _)), Some(current)) => current.saturating_sub(base),
                    _ => 0,
                };
                (cursor4, cursor6)
            }
            None => (0, 0),
        };
        let max_kept4 = kept
            .values()
            .filter(|(_, v6, _)| !v6)
            .map(|(_, _, offset)| *offset)
            .max()
            .unwrap_or(0);
        let max_kept6 = kept
            .values()
            .filter(|(_, v6, _)| *v6)
            .map(|(_, _, offset)| *offset)
            .max()
            .unwrap_or(0);
        let mut cursor_clamped = false;
        let mut prove_cursor = |floor: u128, range: Option<(u128, u32)>, bits: u32| -> u128 {
            match range_params(range, bits) {
                None => 0,
                Some((_, max_offset)) => {
                    if floor > max_offset {
                        cursor_clamped = true;
                        max_offset
                    } else {
                        floor
                    }
                }
            }
        };
        let cursor4 = prove_cursor(
            meta_cursor4
                .max(metadata_cursor4)
                .max(state.fakeip_next4 as u128)
                .max(max_kept4),
            range4,
            32,
        );
        let cursor6 = prove_cursor(
            meta_cursor6
                .max(metadata_cursor6)
                .max(state.fakeip_next6)
                .max(max_kept6),
            range6,
            128,
        );
        state.fakeip_next4 = cursor4.min(u32::MAX as u128) as u32;
        state.fakeip_next6 = cursor6;

        // Rewrite meta/metadata in this transaction when
        // anything was repaired or they disagreed with
        // the proved state; a clean proof writes nothing
        // (no startup fsync for an already-consistent
        // database).
        let meta_ok = lease_trusted
            && lease_meta.is_some_and(|meta| {
                meta.generation == generation && meta.cursor4 == cursor4 && meta.cursor6 == cursor6
            });
        let metadata_ok = official_proves
            && metadata_cursor4 == cursor4
            && metadata_cursor6 == cursor6
            && metadata.is_some_and(|(_, _, current4, current6)| {
                (range4.is_none() == current4.is_none()) && (range6.is_none() == current6.is_none())
            });
        if dropped_index > 0
            || dropped_out_of_range > 0
            || dropped_records > 0
            || cursor_clamped
            || !meta_ok
            || !metadata_ok
        {
            let meta = LeaseMeta {
                generation,
                fingerprint,
                cursor4,
                cursor6,
            };
            tx.put_path(&[BUCKET_FAKEIP_LEASE], LEASE_META_KEY, &meta.encode(now))?;
            let metadata = Self::fakeip_metadata_bytes(state);
            tx.put_path(&[BUCKET_FAKEIP], KEY_FAKEIP_METADATA, &metadata)?;
        }

        let mut map = HashMap::new();
        for (address, (domain, v6, _offset)) in &kept {
            let ip: std::net::IpAddr = if *v6 {
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(address.as_slice()).unwrap()).into()
            } else {
                std::net::Ipv4Addr::from(<[u8; 4]>::try_from(address.as_slice()).unwrap()).into()
            };
            map.insert(
                format!("{}#{}", domain, if *v6 { "6" } else { "4" }),
                ip.to_string(),
            );
        }
        Ok(FakeIpRecoveryReport {
            kept: kept.len(),
            map,
            next4: state.fakeip_next4,
            next6: cursor6,
            legacy_recordless,
            dropped_index,
            dropped_out_of_range,
            dropped_records,
            generation,
            cursor_clamped,
            reset_reason: None,
        })
    }

    /// clash_api fakeip flush (FakeIPReset): drop the
    /// buckets including metadata and bump the lease
    /// generation. Batch 3: the barrier closes first
    /// (queued leases fail, in-flight leases are
    /// epoch-checked and cannot land after the reset,
    /// new leases refuse during the clear), and opens
    /// only when the reset committed; a failed reset
    /// keeps the barrier closed with the error
    /// registered instead of pretending the clear
    /// worked. The in-memory allocation counters also
    /// restart (dns flush_fakeip), matching official
    /// Store.Reset.
    pub fn clear_fakeip(&self) {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let epoch = self.begin_fakeip_barrier("clear");
        match self.reset_fakeip_storage() {
            Ok(()) => {
                self.logger.log_tagged(
                    LogLevel::Warn,
                    "cache-file",
                    "fakeip mappings cleared (clash api flush)",
                );
                self.bump_fakeip_mapping_epoch();
                self.finish_fakeip_barrier(epoch, Ok(()))
            }
            Err(error) => {
                self.logger.log_tagged(
                    LogLevel::Error,
                    "cache-file",
                    format!("fakeip clear failed: {error}; leases refused until next recovery"),
                );
                self.finish_fakeip_barrier(epoch, Err(error));
            }
        }
    }
}

/// Batch 3 recovery outcome/report (counts only, no
/// domain names: the log line is the registration).
impl FakeIpRecoveryReport {
    /// Whether recovery changed persisted mappings
    /// (repair/reset): in-memory tables recorded under
    /// an older mapping epoch must revalidate (batch 4).
    pub(crate) fn repaired(&self) -> bool {
        self.reset_reason.is_some()
            || self.dropped_index > 0
            || self.dropped_out_of_range > 0
            || self.dropped_records > 0
            || self.cursor_clamped
    }
}

pub(crate) struct FakeIpRecoveryReport {
    pub(crate) map: HashMap<String, String>,
    pub(crate) next4: u32,
    pub(crate) next6: u128,
    pub(crate) kept: usize,
    pub(crate) legacy_recordless: usize,
    pub(crate) dropped_index: usize,
    pub(crate) dropped_out_of_range: usize,
    pub(crate) dropped_records: usize,
    pub(crate) generation: u64,
    pub(crate) cursor_clamped: bool,
    pub(crate) reset_reason: Option<String>,
}

enum RecoveryOutcome {
    Done(Box<FakeIpRecoveryReport>),
    DeepCorrupt(String),
}

enum RecoveryError {
    DeepCorrupt(String),
    Fatal(String),
}

impl std::fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecoveryError::DeepCorrupt(error) | RecoveryError::Fatal(error) => {
                write!(f, "{error}")
            }
        }
    }
}
