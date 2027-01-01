// All fixtures are disposable, synthetic and local. Never print either snapshot.
use super::*;
use std::{os::unix::fs::MetadataExt, sync::Barrier};

fn options() -> StorageOptions {
    serde_json::from_str(r#"{"state_directory":"state","ephemeral":false}"#).unwrap()
}

fn primary(f: &Fixture) -> PathBuf {
    f.path().join("identity.sealed")
}

fn pending(f: &Fixture) -> PathBuf {
    f.path().join(".identity.next")
}

fn provider() -> Box<dyn StorageCrypto> {
    Box::new(LocalCipher::new(&[0x5a; 32]))
}

fn old_snapshot(f: &Fixture, record: &Record) {
    // Independent v1 framing, matching the pre-migration writer.
    let mut data = b"netlab-ts-id\x01".to_vec();
    let clear = Zeroizing::new(serde_json::to_vec(record).unwrap());
    data.extend_from_slice(&provider().seal(&data, &clear).unwrap());
    fs::write(primary(f), data).unwrap();
}

#[test]
fn default_directory_plaintext_permissions_and_restart() {
    let f = Fixture::new();
    let empty: StorageOptions = serde_json::from_str(r#"{"state_directory":""}"#).unwrap();
    assert_eq!(empty.resume(&f.root, None).err(), Some(Error::Missing));
    let dir = f.root.join("tailscale");
    assert!(!dir.exists());
    let mut id = empty.create(&f.root, None).unwrap();
    let first = join(&mut id, None);
    let path = dir.join("identity.sealed");
    let raw = Zeroizing::new(fs::read(&path).unwrap());
    assert!(raw.starts_with(b"netlab-ts-id\x02\x00"));
    let json = Zeroizing::new(serde_json::to_vec(id.record.as_ref().unwrap()).unwrap());
    assert!(raw.windows(json.len()).any(|v| v == json.as_slice()));
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
    for file in fs::read_dir(&dir).unwrap() {
        assert_eq!(file.unwrap().metadata().unwrap().mode() & 0o7777, 0o600);
    }
    drop(id);
    let alias: StorageOptions = serde_json::from_str(r#"{"state_dir":""}"#).unwrap();
    assert_eq!(alias.create(&f.root, None).err(), Some(Error::Exists));
    let mut restarted = StorageOptions::default().resume(&f.root, None).unwrap();
    assert!(restarted.access().is_err());
    compare(&first, &join(&mut restarted, None), true);
    assert!(
        serde_json::from_str::<StorageOptions>(r#"{"state_dir":"a","state_directory":"b"}"#)
            .is_err()
    );
    assert!(serde_json::from_str::<StorageOptions>(r#"{"ephemeral":"true"}"#).is_err());
}

#[test]
fn explicit_provider_and_plaintext_cannot_be_interchanged() {
    for encrypted in [false, true] {
        let f = Fixture::new();
        let open = || encrypted.then(provider);
        let mut id = options().create(&f.root, open()).unwrap();
        let first = join(&mut id, None);
        let raw = Zeroizing::new(fs::read(primary(&f)).unwrap());
        let clear = Zeroizing::new(serde_json::to_vec(id.record.as_ref().unwrap()).unwrap());
        assert_eq!(
            raw.windows(clear.len()).any(|v| v == clear.as_slice()),
            !encrypted
        );
        drop(id);
        for create in [true, false] {
            let opposite = (!encrypted).then(provider);
            let result = if create {
                options().create(&f.root, opposite)
            } else {
                options().resume(&f.root, opposite)
            };
            assert_eq!(result.err(), Some(Error::ProtectionMismatch));
            assert!(fs::read(primary(&f)).unwrap() == *raw);
        }
        let mut id = options().resume(&f.root, open()).unwrap();
        compare(&first, &join(&mut id, None), true);
    }
}

#[test]
fn migrates_real_v1_layout_once_preserving_identity_deadline_and_tombstones() {
    for state in ["active", "expired", "revoked"] {
        let f = Fixture::new();
        let deadline = Timestamp::from_second(Timestamp::now().as_second() + 3600).unwrap();
        let mut id = options().create(&f.root, Some(provider())).unwrap();
        let before = join(&mut id, Some(deadline));
        match state {
            "expired" => assert_eq!(id.check_time(deadline), Err(Error::Expired)),
            "revoked" => id.revoke().unwrap(),
            _ => (),
        }
        old_snapshot(&f, id.record.as_ref().unwrap());
        drop(id);
        let v1 = fs::read(primary(&f)).unwrap();
        assert_eq!(
            options().resume(&f.root, None).err(),
            Some(Error::CryptoRequired)
        );
        assert_eq!(
            Identity::resume(&f.path(), &[0x42; 32]).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(
            options().create(&f.root, Some(provider())).err(),
            Some(Error::Exists)
        );
        assert!(fs::read(primary(&f)).unwrap() == v1);
        drop(options().resume(&f.root, Some(provider())).unwrap());
        let v2 = fs::read(primary(&f)).unwrap();
        assert!(v2.starts_with(b"netlab-ts-id\x02\x01"));
        assert!(!pending(&f).exists());
        let mut id = options().resume(&f.root, Some(provider())).unwrap();
        assert!(fs::read(primary(&f)).unwrap() == v2);
        assert!(id.access().is_err());
        match state {
            "expired" => {
                assert!(matches!(id.begin(), Err(Error::Expired)));
                id.rotate_expired_node().unwrap();
                compare(&before, &join(&mut id, None), false);
            }
            "revoked" => assert!(matches!(id.begin(), Err(Error::Revoked))),
            _ => {
                assert_eq!(id.current().unwrap().1, Some(deadline));
                compare(&before, &join(&mut id, Some(deadline)), true);
            }
        }
    }
}

struct FailingHost;
impl StorageCrypto for FailingHost {
    fn seal(&self, _: &[u8], _: &[u8]) -> CryptoResult<Vec<u8>> {
        Err(CryptoError::Unavailable)
    }
    fn open(&self, _: &[u8], _: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        Err(CryptoError::Invalidated)
    }
    fn open_v1(&self, aad: &[u8], data: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        provider().open_v1(aad, data)
    }
}

#[test]
fn failed_migration_and_transient_host_errors_preserve_original() {
    let f = Fixture::new();
    let opts = options();
    let failing = || Some(Box::new(FailingHost) as Box<dyn StorageCrypto>);
    let id = opts.create(&f.root, Some(provider())).unwrap();
    old_snapshot(&f, id.record.as_ref().unwrap());
    drop(id);
    let old = fs::read(primary(&f)).unwrap();
    assert_eq!(
        opts.resume(&f.root, failing()).err(),
        Some(Error::Crypto(CryptoError::Unavailable))
    );
    assert!(fs::read(primary(&f)).unwrap() == old);
    assert!(!pending(&f).exists());
    drop(opts.resume(&f.root, Some(provider())).unwrap());
    let upgraded = fs::read(primary(&f)).unwrap();
    assert_eq!(
        opts.resume(&f.root, failing()).err(),
        Some(Error::Crypto(CryptoError::Invalidated))
    );
    assert!(fs::read(primary(&f)).unwrap() == upgraded);
    let other = Fixture::new();
    assert_eq!(
        opts.create(&other.root, failing()).err(),
        Some(Error::Crypto(CryptoError::Unavailable))
    );
    assert!(!primary(&other).exists() && !pending(&other).exists());
}

#[test]
fn every_truncation_and_single_byte_change_is_detected() {
    for encrypted in [false, true] {
        let f = Fixture::new();
        let crypto = encrypted.then(provider);
        let id = options().create(&f.root, encrypted.then(provider)).unwrap();
        let mut raw = Zeroizing::new(fs::read(primary(&f)).unwrap());
        for i in 0..raw.len() {
            assert!(format::decode(&raw[..i], crypto.as_deref()).is_err());
            raw[i] ^= 1;
            assert!(format::decode(&raw, crypto.as_deref()).is_err());
            raw[i] ^= 1;
        }
        // An intact checksum is not a substitute for JSON or AEAD validation.
        raw[18] ^= 1;
        let end = raw.len() - 4;
        let check = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&raw[..end]);
        raw[end..].copy_from_slice(&check.to_be_bytes());
        assert!(matches!(
            format::decode(&raw, crypto.as_deref()),
            Err(Error::InvalidState)
        ));
        drop(id);
    }
}

#[test]
fn damaged_primary_blocks_valid_candidate_until_explicit_restore() {
    let f = Fixture::new();
    let opts = options();
    let id = opts.create(&f.root, None).unwrap();
    id.store.as_ref().unwrap().stage(&Record::Revoked).unwrap();
    drop(id);
    let good = Zeroizing::new(fs::read(primary(&f)).unwrap());
    let staged = fs::read(pending(&f)).unwrap();
    for (data, expected) in [
        (&b""[..], Error::InvalidState),
        (&b"netlab-ts-id\x7f"[..], Error::UnsupportedVersion(127)),
        (&good[..good.len() - 1], Error::InvalidState),
        (&[0u8; 4097][..], Error::InvalidState),
    ] {
        fs::write(primary(&f), data).unwrap();
        for attempt in [opts.create(&f.root, None), opts.resume(&f.root, None)] {
            assert_eq!(attempt.err().as_ref(), Some(&expected));
        }
        assert!(fs::read(primary(&f)).unwrap() == data);
        assert!(fs::read(pending(&f)).unwrap() == staged);
    }
    fs::write(primary(&f), &*good).unwrap();
    let mut restored = opts.resume(&f.root, None).unwrap();
    assert!(matches!(restored.begin(), Err(Error::Revoked)));
    assert!(!pending(&f).exists());
}

#[test]
fn staged_only_never_becomes_a_new_enrollment() {
    let f = Fixture::new();
    let mut id = options().create(&f.root, None).unwrap();
    let before = join(&mut id, None);
    drop(id);
    fs::rename(primary(&f), pending(&f)).unwrap();
    let saved = Zeroizing::new(fs::read(pending(&f)).unwrap());
    fs::write(pending(&f), &saved[..12]).unwrap();
    assert_eq!(
        options().create(&f.root, None).err(),
        Some(Error::InvalidState)
    );
    assert_eq!(
        options().resume(&f.root, None).err(),
        Some(Error::InvalidState)
    );
    fs::write(pending(&f), &*saved).unwrap();
    assert_eq!(options().create(&f.root, None).err(), Some(Error::Exists));
    let mut restored = options().resume(&f.root, None).unwrap();
    compare(&before, &join(&mut restored, None), true);
    assert!(!pending(&f).exists());
}

#[test]
fn competing_writers_have_one_winner_and_a_complete_commit() {
    const N: usize = 8;
    let f = Fixture::new();
    let gate = Barrier::new(N);
    let results = std::thread::scope(|scope| {
        let workers = (0..N)
            .map(|_| {
                scope.spawn(|| {
                    gate.wait();
                    let result = options().create(&f.root, None);
                    gate.wait(); // winner must still hold the lease during every attempt
                    match result {
                        Ok(mut id) => {
                            let before = join(&mut id, None);
                            id.revoke().unwrap();
                            Some(before)
                        }
                        Err(Error::Busy) => None,
                        Err(err) => panic!("unexpected lease outcome {err:?}"),
                    }
                })
            })
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .filter_map(|w| w.join().unwrap())
            .count()
    });
    assert_eq!(results, 1);
    let mut id = options().resume(&f.root, None).unwrap();
    assert!(matches!(id.begin(), Err(Error::Revoked)));
    assert!(!pending(&f).exists());
}

#[test]
fn ephemeral_exits_without_opening_storage_or_retaining_a_record() {
    let f = Fixture::new();
    let opts: StorageOptions =
        serde_json::from_str(r#"{"state_directory":"../unused","ephemeral":true}"#).unwrap();
    let base = f.root.join("missing");
    let mut id = opts.create(&base, Some(Box::new(FailingHost))).unwrap();
    assert!(id.store.is_none());
    let deadline = Timestamp::from_second(Timestamp::now().as_second() + 3600).unwrap();
    let first = join(&mut id, Some(deadline));
    assert_eq!(id.check_time(deadline), Err(Error::Expired));
    id.rotate_expired_node().unwrap();
    compare(&first, &join(&mut id, None), false);
    id.stop();
    id.stop();
    assert!(id.record.is_none());
    assert!(matches!(id.begin(), Err(Error::Closed)));
    assert_eq!(id.revoke(), Err(Error::Closed));
    assert_eq!(id.rotate_expired_node(), Err(Error::Closed));
    drop(id);
    let mut again = opts.resume(&base, None).unwrap();
    let second = join(&mut again, None);
    assert!(first.machine_keys.public != second.machine_keys.public);
    again.revoke().unwrap();
    assert!(matches!(again.begin(), Err(Error::Revoked)));
    drop(again);
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
}

#[test]
fn ephemeral_ignores_an_existing_locked_directory() {
    let f = Fixture::new();
    let held = options().create(&f.root, None).unwrap();
    let initial = Zeroizing::new(fs::read(primary(&f)).unwrap());
    let mut opts = options();
    opts.ephemeral = true;
    let mut id = opts.resume(&f.root, None).unwrap();
    join(&mut id, None);
    id.revoke().unwrap();
    drop(id);
    assert!(fs::read(primary(&f)).unwrap() == *initial);
    assert!(!pending(&f).exists());
    drop(held);
}

#[test]
fn production_directory_and_parent_escape_are_rejected() {
    let f = Fixture::new();
    let mut opts = options();
    opts.state_dir = "../state".into();
    assert_eq!(opts.create(&f.root, None).err(), Some(Error::UnsafePath));
    fs::create_dir(f.path()).unwrap();
    fs::set_permissions(f.path(), Permissions::from_mode(0o700)).unwrap();
    let marker = f.path().join("tailscaled.state");
    fs::write(&marker, b"synthetic").unwrap();
    assert_eq!(
        options().create(&f.root, None).err(),
        Some(Error::UnsafePath)
    );
    assert_eq!(fs::read_dir(f.path()).unwrap().count(), 1);
    assert!(fs::read(marker).unwrap() == b"synthetic");
}

#[test]
fn nested_paths_are_private_and_intermediate_links_rejected() {
    let f = Fixture::new();
    let mut opts = options();
    opts.state_dir = "profile/nested".into();
    drop(opts.create(&f.root, None).unwrap());
    drop(opts.resume(&f.root, None).unwrap());
    let dir = f.root.join("profile");
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
    symlink(&dir, f.root.join("link")).unwrap();
    opts.state_dir = "link/new".into();
    assert_eq!(opts.create(&f.root, None).err(), Some(Error::UnsafePath));
    assert!(!dir.join("new").exists());
}

#[test]
fn damaged_complete_pending_record_is_preserved_and_torn_write_is_discarded() {
    let f = Fixture::new();
    let mut id = options().create(&f.root, None).unwrap();
    let first = join(&mut id, None);
    id.store.as_ref().unwrap().stage(&Record::Revoked).unwrap();
    drop(id);
    let staged = fs::read(pending(&f)).unwrap();
    let mut bad = staged.clone();
    for pos in [14, 15, 18, staged.len() - 1] {
        bad[pos] ^= 1;
        fs::write(pending(&f), &bad).unwrap();
        assert_eq!(
            options().resume(&f.root, None).err(),
            Some(Error::InvalidState)
        );
        assert!(fs::read(pending(&f)).unwrap() == bad);
        bad[pos] ^= 1;
    }
    fs::write(pending(&f), &staged[..staged.len() - 1]).unwrap();
    let mut resumed = options().resume(&f.root, None).unwrap();
    assert!(!pending(&f).exists());
    compare(&first, &join(&mut resumed, None), true);
}

#[test]
fn rejects_broken_host_before_staging_a_replacement() {
    struct BrokenBridge;
    impl StorageCrypto for BrokenBridge {
        fn seal(&self, _: &[u8], clear: &[u8]) -> CryptoResult<Vec<u8>> {
            Ok(vec![1; clear.len() + 32])
        }
        fn open(&self, _: &[u8], _: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
            Ok(Zeroizing::new(vec![1]))
        }
        fn open_v1(&self, aad: &[u8], data: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
            provider().open_v1(aad, data)
        }
    }
    let f = Fixture::new();
    let id = options().create(&f.root, Some(provider())).unwrap();
    old_snapshot(&f, id.record.as_ref().unwrap());
    drop(id);
    let v1 = fs::read(primary(&f)).unwrap();
    assert_eq!(
        options()
            .resume(&f.root, Some(Box::new(BrokenBridge)))
            .err(),
        Some(Error::InvalidState)
    );
    assert!(fs::read(primary(&f)).unwrap() == v1);
    assert!(!pending(&f).exists());
}

/// Host-injected absolute path (`.../tailscale-rust/<tag>`)
/// whose parent does not exist yet: creation builds the
/// ancestors level by level, ancestors are not mode-checked
/// (app files dirs are not 0700 and may sit behind symlinks),
/// and the leaf keeps 0700 + NOFOLLOW.
#[test]
fn absolute_path_creates_missing_ancestors_leaf_stays_private() {
    let f = Fixture::new();
    // Ancestor with a non-private mode is host territory.
    let host = f.root.join("files");
    fs::create_dir(&host).unwrap();
    fs::set_permissions(&host, Permissions::from_mode(0o755)).unwrap();
    let leaf = host.join("tailscale-rust").join("tag1");
    let mut opts = options();
    opts.state_dir = leaf.clone();
    // Resume before creation: Missing, and nothing is made.
    assert_eq!(opts.resume(&f.root, None).err(), Some(Error::Missing));
    assert!(!host.join("tailscale-rust").exists());
    // Create: ancestors and leaf appear; leaf is 0700.
    let mut id = opts.create(&f.root, Some(provider())).unwrap();
    let first = join(&mut id, None);
    assert_eq!(fs::metadata(&leaf).unwrap().mode() & 0o7777, 0o700);
    assert!(leaf.join("identity.sealed").exists());
    drop(id);
    // Resume through the same absolute path reuses it.
    let mut resumed = opts.resume(&f.root, Some(provider())).unwrap();
    compare(&first, &join(&mut resumed, None), true);
    drop(resumed);
    // A symlinked ancestor is followed (Android /data/user/0).
    symlink(&host, f.root.join("link")).unwrap();
    opts.state_dir = f.root.join("link").join("tailscale-rust").join("tag1");
    drop(opts.resume(&f.root, Some(provider())).unwrap());
    // But a symlinked leaf is still rejected, as is a leaf
    // whose mode was loosened.
    symlink(&leaf, host.join("leaf-link")).unwrap();
    opts.state_dir = host.join("leaf-link");
    assert_eq!(
        opts.resume(&f.root, Some(provider())).err(),
        Some(Error::UnsafePath)
    );
    fs::set_permissions(&leaf, Permissions::from_mode(0o755)).unwrap();
    opts.state_dir = leaf.clone();
    assert_eq!(
        opts.resume(&f.root, Some(provider())).err(),
        Some(Error::UnsafePath)
    );
    fs::set_permissions(&leaf, Permissions::from_mode(0o700)).unwrap();
    drop(opts.resume(&f.root, Some(provider())).unwrap());
}
