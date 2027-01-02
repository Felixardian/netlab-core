use super::*;
use std::{
    fs::{self, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt, symlink},
        process::ExitStatusExt,
    },
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use tailscale::keys::NodeState;
use zeroize::Zeroizing;

struct Fixture {
    root: PathBuf,
    key: Zeroizing<[u8; 32]>,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("slice-{:032x}", rand::random::<u128>()));
        fs::create_dir(&root).unwrap();
        Self {
            root,
            key: Zeroizing::new(rand::random()),
        }
    }
    fn path(&self) -> PathBuf {
        self.root.join("state")
    }
    fn create(&self) -> Identity {
        Identity::create(&self.path(), &self.key).unwrap()
    }
    fn resume(&self) -> Identity {
        Identity::resume(&self.path(), &self.key).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn grant() -> RegisterResponse<'static> {
    serde_json::from_str(
        r#"{"User":{"ID":0},"Login":{"ID":0,"Provider":"","LoginName":""},
        "NodeKeyExpired":false,"MachineAuthorized":true,"AuthURL":"","Error":""}"#,
    )
    .unwrap()
}

fn join(id: &mut Identity, expiry: Option<Timestamp>) -> NodeState {
    let cfg = id.begin().unwrap();
    assert_eq!(cfg.ephemeral, id.store.is_none());
    assert!(cfg.requested_hostname.is_none());
    let keys = NodeState::from(&cfg.key_state);
    assert_eq!(id.access(), Err(Error::NeedsAuthorization));
    id.registration(&grant()).unwrap();
    assert_eq!(id.access(), Err(Error::NeedsAuthorization));
    id.accept_map(keys.node_keys.public, expiry, Timestamp::now())
        .unwrap();
    assert_eq!(id.access().unwrap(), expiry);
    keys
}

fn compare(a: &NodeState, b: &NodeState, same_node: bool) {
    // Never include either key or a public identifier in assertion output.
    assert!(a.machine_keys.public == b.machine_keys.public);
    assert!(a.network_lock_keys.public == b.network_lock_keys.public);
    assert!((a.node_keys.public == b.node_keys.public) == same_node);
    assert!(a.disco_keys.public != b.disco_keys.public);
}

#[test]
fn restart_preserves_three_keys_but_never_authorization_or_disco() {
    let f = Fixture::new();
    let mut id = f.create();
    let first = join(&mut id, None);
    id.stop();
    assert_eq!(id.access(), Err(Error::NeedsAuthorization));
    assert_eq!(Identity::resume(&f.path(), &f.key).err(), Some(Error::Busy));
    drop(id);
    assert_eq!(
        Identity::create(&f.path(), &f.key).err(),
        Some(Error::Exists)
    );
    let mut id = f.resume();
    assert_eq!(id.access(), Err(Error::NeedsAuthorization));
    let second = join(&mut id, None);
    compare(&first, &second, true);
    let other = Fixture::new();
    let third = join(&mut other.create(), None);
    assert!(second.machine_keys.public != third.machine_keys.public);
}

#[test]
fn authenticated_expiry_is_sticky_and_only_explicit_rotation_replaces_node() {
    let f = Fixture::new();
    let mut id = f.create();
    assert_eq!(id.rotate_expired_node(), Err(Error::NotExpired));
    let old = join(&mut id, None);
    id.stop();
    id.begin().unwrap();
    let mut expired = grant();
    expired.node_key_expired = true;
    assert_eq!(id.registration(&expired), Err(Error::Expired));
    assert_eq!(id.access(), Err(Error::Expired));
    drop(id);
    let mut id = f.resume();
    assert!(matches!(id.begin(), Err(Error::Expired)));
    id.rotate_expired_node().unwrap();
    assert_eq!(id.access(), Err(Error::NeedsAuthorization));
    let new = join(&mut id, None);
    compare(&old, &new, false);
    drop(id);
    compare(&new, &join(&mut f.resume(), None), true);
}

#[test]
fn saved_deadline_survives_restart_and_equality_expires_even_if_clock_rolls_back() {
    let f = Fixture::new();
    let deadline = Timestamp::from_second(Timestamp::now().as_second() + 3600).unwrap();
    join(&mut f.create(), Some(deadline));
    let mut id = f.resume();
    assert_eq!(id.current().unwrap().1, Some(deadline));
    assert_eq!(id.check_time(deadline), Err(Error::Expired));
    drop(id);
    assert_eq!(
        f.resume().check_time(Timestamp::UNIX_EPOCH),
        Err(Error::Expired)
    );
    let other = Fixture::new();
    let mut id = other.create();
    let key = join(&mut id, None).node_keys.public;
    assert_eq!(
        id.accept_map(key, Some(Timestamp::UNIX_EPOCH), Timestamp::now()),
        Err(Error::Expired)
    );
}

#[test]
fn error_prompt_and_mismatched_map_are_denials_not_revocations() {
    let f = Fixture::new();
    let mut id = f.create();
    let first = join(&mut id, None);
    for index in 0..3 {
        id.stop();
        id.begin().unwrap();
        let mut reply = grant();
        match index {
            0 => {
                reply.error = "denied";
                reply.node_key_expired = true;
            }
            1 => reply.auth_url = "pending",
            _ => reply.machine_authorized = false,
        }
        assert_eq!(id.registration(&reply), Err(Error::NeedsAuthorization));
        assert_eq!(id.access(), Err(Error::NeedsAuthorization));
    }
    id.begin().unwrap();
    id.registration(&grant()).unwrap();
    let wrong = NodeState::generate().node_keys.public;
    assert_eq!(
        id.accept_map(wrong, None, Timestamp::now()),
        Err(Error::WrongNode)
    );
    assert_eq!(id.access(), Err(Error::NeedsAuthorization));
    compare(&first, &join(&mut id, None), true);
    id.revoke().unwrap();
    id.revoke().unwrap();
    assert_eq!(id.access(), Err(Error::Revoked));
    drop(id);
    let mut id = f.resume();
    assert!(matches!(id.begin(), Err(Error::Revoked)));
    assert_eq!(id.rotate_expired_node(), Err(Error::Revoked));
    assert_eq!(id.registration(&grant()), Err(Error::Revoked));
}

#[test]
fn sealed_state_is_private_bounded_and_never_overwritten_on_load_error() {
    let f = Fixture::new();
    assert_eq!(
        Identity::resume(&f.path(), &f.key).err(),
        Some(Error::Missing)
    );
    let path = f.path().join("identity.sealed");
    let id = f.create();
    let mut bytes = fs::read(&path).unwrap();
    let key = id.current().unwrap().0.node_key.as_bytes();
    assert!(!bytes.windows(key.len()).any(|chunk| chunk == key));
    assert!(!bytes.windows(7).any(|chunk| chunk == b"privkey"));
    drop(id);
    assert_eq!(
        fs::metadata(f.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for entry in fs::read_dir(f.path()).unwrap() {
        assert_eq!(
            entry.unwrap().metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(
        Identity::resume(&f.path(), &rand::random()).err(),
        Some(Error::InvalidState)
    );
    assert!(fs::read(&path).unwrap() == bytes);
    *bytes.last_mut().unwrap() ^= 1;
    for damaged in [&bytes[..], &bytes[..10], &[0; 4097]] {
        fs::write(&path, damaged).unwrap();
        assert_eq!(
            Identity::resume(&f.path(), &f.key).err(),
            Some(Error::InvalidState)
        );
        assert_eq!(
            Identity::create(&f.path(), &f.key).err(),
            Some(Error::InvalidState)
        );
        assert!(fs::read(&path).unwrap() == damaged);
    }
    fs::remove_file(&path).unwrap();
    assert_eq!(
        Identity::resume(&f.path(), &f.key).err(),
        Some(Error::Missing)
    );
}

#[test]
fn unsafe_paths_and_failed_commit_block_access() {
    let f = Fixture::new();
    let mut id = f.create();
    join(&mut id, None);
    let outside = f.root.join("outside");
    let next = f.path().join(".identity.next");
    symlink(&outside, &next).unwrap();
    // The staged-write failure keeps its errno (EEXIST from
    // the planted symlink); the poisoned lease then reports
    // a kind-only I/O error. Neither carries a path.
    assert!(matches!(
        id.revoke(),
        Err(Error::Io(IoDetail {
            errno: Some(17),
            ..
        }))
    ));
    assert!(matches!(
        id.access(),
        Err(Error::Io(IoDetail { errno: None, .. }))
    ));
    drop(id);
    assert_eq!(
        Identity::resume(&f.path(), &f.key).err(),
        Some(Error::UnsafePath)
    );
    assert!(!outside.exists());
    fs::remove_file(next).unwrap();
    let state = f.path().join("identity.sealed");
    fs::hard_link(&state, &outside).unwrap();
    assert_eq!(
        Identity::resume(&f.path(), &f.key).err(),
        Some(Error::UnsafePath)
    );
    fs::remove_file(&outside).unwrap();
    fs::set_permissions(&state, Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        Identity::resume(&f.path(), &f.key).err(),
        Some(Error::UnsafePath)
    );
    fs::set_permissions(&state, Permissions::from_mode(0o600)).unwrap();
    symlink(f.path(), &outside).unwrap();
    assert_eq!(
        Identity::resume(&outside, &f.key).err(),
        Some(Error::UnsafePath)
    );
    fs::set_permissions(f.path(), Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        Identity::resume(&f.path(), &f.key).err(),
        Some(Error::UnsafePath)
    );
}

// Run a real process holding the kernel lock. No sleeps to guess when it is
// safe to kill. The test-only wrapping key travels through an anonymous pipe.
#[test]
fn sigkill_recovers_interrupted_writes_and_releases_the_lease() {
    const CHILD: &str = "SLICE_KILL_POINT";
    if let Ok(point) = std::env::var(CHILD) {
        let mut key = Zeroizing::new([0u8; 32]);
        std::io::stdin().read_exact(&mut *key).unwrap();
        let path = Path::new("state");
        let mut id = Identity::resume(path, &key).unwrap();
        join(&mut id, None);
        match point.as_str() {
            "running" => (),
            "partial" => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path.join(".identity.next"))
                    .unwrap();
                file.write_all(b"interrupted").unwrap();
                file.sync_all().unwrap();
            }
            "staged" => id.store.as_ref().unwrap().stage(&Record::Revoked).unwrap(),
            "published" => id.revoke().unwrap(),
            _ => unreachable!(),
        }
        fs::write("ready", []).unwrap();
        std::thread::sleep(Duration::from_secs(30));
        panic!("parent did not stop child");
    }
    for point in ["running", "partial", "staged", "published"] {
        let f = Fixture::new();
        let first = join(&mut f.create(), None);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "identity::tests::sigkill_recovers_interrupted_writes_and_releases_the_lease",
            ])
            .env_remove(concat!("TS_", "AUTH", "_", "KEY"))
            .env(CHILD, point)
            .current_dir(&f.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&*f.key).unwrap();
        let start = Instant::now();
        while !f.root.join("ready").exists() {
            assert!(
                child.try_wait().unwrap().is_none(),
                "child exited before checkpoint"
            );
            if start.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("checkpoint timeout");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let busy = Identity::resume(&f.path(), &f.key).err();
        child.kill().unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(9));
        assert_eq!(busy, Some(Error::Busy));
        let mut recovered = f.resume();
        if matches!(point, "staged" | "published") {
            assert!(matches!(recovered.begin(), Err(Error::Revoked)));
        } else {
            assert_eq!(recovered.access(), Err(Error::NeedsAuthorization));
            compare(&first, &join(&mut recovered, None), true);
        }
        assert!(!f.path().join(".identity.next").exists());
    }
}

#[path = "storage_tests.rs"]
mod storage_tests;

#[test]
fn explicit_login_and_logout_rotate_only_the_intended_identity() {
    let f = Fixture::new();
    let mut id = f.create();
    let first = join(&mut id, None);
    id.finish_session(false).unwrap();
    assert!(id.logout_state().is_err());
    let mut next = f.resume();
    assert_eq!(next.access(), Err(Error::NeedsAuthorization));
    let second = join(&mut next, None);
    compare(&first, &second, false);
    next.finish_session(true).unwrap();
    let mut fresh = f.resume();
    assert_eq!(fresh.access(), Err(Error::NeedsAuthorization));
    let third = join(&mut fresh, None);
    assert!(second.machine_keys.public != third.machine_keys.public);
    assert!(second.node_keys.public != third.node_keys.public);
    fresh.revoke().unwrap();
    assert_eq!(fresh.finish_session(false), Err(Error::Revoked));
    assert_eq!(fresh.finish_session(true), Err(Error::Revoked));
}
