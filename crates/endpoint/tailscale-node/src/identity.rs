//! Persistent identity for the native endpoint. Keep this lease alive
//! until its Device stops. Authorization and Disco keys never survive a restart.
//! See StorageOptions for desktop and Android persistence policy.
//! This module never reads the environment or contacts a control server.
mod crypto;
mod format;
mod store;
#[cfg(all(unix, not(target_os = "android")))]
pub use crypto::LocalCipher;
pub use crypto::{CryptoError, CryptoResult, StorageCrypto, Zeroizing};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use store::Store;
use tailscale::{
    Config, NodeInfo,
    keys::{Export, MachineKeyPair, NetworkLockKeyPair, NodePublicKey, PersistState},
};
use ts_control_serde::RegisterResponse;

/// I/O failure detail that is safe to surface: the error
/// kind and OS errno only, never a path or file contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoDetail {
    pub kind: std::io::ErrorKind,
    pub errno: Option<i32>,
}

impl IoDetail {
    pub fn from_errno(errno: i32) -> Self {
        Self {
            kind: std::io::Error::from_raw_os_error(errno).kind(),
            errno: Some(errno),
        }
    }
}

impl From<&std::io::Error> for IoDetail {
    fn from(error: &std::io::Error) -> Self {
        Self {
            kind: error.kind(),
            errno: error.raw_os_error(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Exists,
    Missing,
    UnsafePath,
    InvalidState,
    UnsupportedVersion(u8),
    ProtectionMismatch,
    CryptoRequired,
    Crypto(CryptoError),
    Closed,
    Io(IoDetail),
    NeedsAuthorization,
    WrongNode,
    Expired,
    Revoked,
    NotExpired,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    #[cfg(unix)]
    pub(crate) fn io_errno(errno: i32) -> Self {
        Error::Io(IoDetail::from_errno(errno))
    }
}

/// Readable, secret-free category text for start errors and
/// logs. No paths, key material, or provider strings.
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Busy => f.write_str("identity storage is busy (another instance holds it)"),
            Error::Exists => f.write_str("identity already exists"),
            Error::Missing => f.write_str("no stored identity"),
            Error::UnsafePath => {
                f.write_str("identity storage path is unsafe (symlink, owner, or permissions)")
            }
            Error::InvalidState => f.write_str("stored identity is damaged or unreadable"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported identity format version {v}"),
            Error::ProtectionMismatch => {
                f.write_str("stored identity protection does not match the configured provider")
            }
            Error::CryptoRequired => {
                f.write_str("persistent identity requires a host storage crypto provider")
            }
            Error::Crypto(e) => write!(f, "identity storage crypto failed ({e:?})"),
            Error::Closed => f.write_str("identity is closed"),
            Error::Io(detail) => match detail.errno {
                Some(errno) => write!(
                    f,
                    "identity storage I/O error ({:?}, errno {errno})",
                    detail.kind
                ),
                None => write!(f, "identity storage I/O error ({:?})", detail.kind),
            },
            Error::NeedsAuthorization => f.write_str("identity is not authorized yet"),
            Error::WrongNode => f.write_str("control server returned a different node identity"),
            Error::Expired => f.write_str("node key has expired"),
            Error::Revoked => f.write_str("node identity has been revoked"),
            Error::NotExpired => f.write_str("node key has not expired"),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Record {
    Current {
        keys: PersistState,
        expiry: Option<Timestamp>,
    },
    // An expired node must never be offered again. Preserve only the stable parts.
    Expired {
        machine: Export<MachineKeyPair>,
        network_lock: Export<NetworkLockKeyPair>,
    },
    Revoked,
}

#[derive(PartialEq, Eq)]
enum Phase {
    Offline,
    Registering,
    WaitingForMap,
    Online,
}

pub struct Identity {
    store: Option<Store>,
    // A failed write poisons the lease until the host closes it and recovers.
    record: Option<Record>,
    phase: Phase,
}

/// Storage-only projection of sing-box options. The host supplies a trusted private
/// base directory, never shared with a production node. Relative paths use that base.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageOptions {
    #[serde(rename = "state_directory", alias = "state_dir")]
    pub state_dir: PathBuf,
    pub ephemeral: bool,
}

impl StorageOptions {
    /// Explicit enrollment. Without a provider desktop Unix writes **plaintext**.
    /// Android requires a provider (host pair or the JNI AndroidKeyStore bridge).
    /// Windows defaults to current-user DPAPI under a trusted private base.
    pub fn create(&self, base: &Path, crypto: Option<Box<dyn StorageCrypto>>) -> Result<Identity> {
        self.open(base, crypto, true)
    }

    /// Restart never enrolls a missing persistent identity. An ephemeral session
    /// starts fresh on every invocation, without consulting the path or provider.
    pub fn resume(&self, base: &Path, crypto: Option<Box<dyn StorageCrypto>>) -> Result<Identity> {
        self.open(base, crypto, false)
    }

    fn open(
        &self,
        base: &Path,
        crypto: Option<Box<dyn StorageCrypto>>,
        create: bool,
    ) -> Result<Identity> {
        if self.ephemeral {
            return Identity::fresh(None);
        }
        let path = if self.state_dir.as_os_str().is_empty() {
            Path::new("tailscale")
        } else {
            &self.state_dir
        };
        let store = Store::open(base, path, crypto, create)?;
        match store.recover(create) {
            Err(Error::Missing) if create => Identity::fresh(Some(store)),
            Ok(_) if create => Err(Error::Exists),
            Ok(record) => Ok(Identity {
                store: Some(store),
                record: Some(record),
                phase: Phase::Offline,
            }),
            Err(e) => Err(e),
        }
    }
}

impl Identity {
    /// Compatibility API for hosts using the original encrypted format.
    #[cfg(all(unix, not(target_os = "android")))]
    pub fn create(path: &Path, material: &[u8; 32]) -> Result<Self> {
        StorageOptions {
            state_dir: path.into(),
            ephemeral: false,
        }
        .create(Path::new("."), Some(Box::new(LocalCipher::new(material))))
    }

    #[cfg(all(unix, not(target_os = "android")))]
    pub fn resume(path: &Path, material: &[u8; 32]) -> Result<Self> {
        StorageOptions {
            state_dir: path.into(),
            ephemeral: false,
        }
        .resume(Path::new("."), Some(Box::new(LocalCipher::new(material))))
    }

    fn fresh(store: Option<Store>) -> Result<Self> {
        let mut id = Self {
            store,
            record: None,
            phase: Phase::Offline,
        };
        id.commit(Record::Current {
            keys: PersistState::default(),
            expiry: None,
        })?;
        Ok(id)
    }

    fn commit(&mut self, next: Record) -> Result<()> {
        self.record = None;
        if let Some(store) = &self.store {
            store.commit(&next)?;
        }
        self.record = Some(next);
        Ok(())
    }

    fn unavailable(&self) -> Error {
        if self.store.is_none() {
            Error::Closed
        } else {
            Error::Io(IoDetail {
                kind: std::io::ErrorKind::InvalidData,
                errno: None,
            })
        }
    }

    fn current(&self) -> Result<(&PersistState, Option<Timestamp>)> {
        match &self.record {
            Some(Record::Current { keys, expiry }) => Ok((keys, *expiry)),
            Some(Record::Expired { .. }) => Err(Error::Expired),
            Some(Record::Revoked) => Err(Error::Revoked),
            None => Err(self.unavailable()),
        }
    }

    fn expire(&mut self) -> Result<()> {
        self.phase = Phase::Offline;
        let (keys, _) = self.current()?;
        self.commit(Record::Expired {
            machine: keys.machine_key.clone(),
            network_lock: keys.network_lock_key.clone(),
        })?;
        Err(Error::Expired)
    }

    fn check_time(&mut self, now: Timestamp) -> Result<()> {
        if self.current()?.1.is_some_and(|until| until <= now) {
            return self.expire();
        }
        Ok(())
    }

    pub(crate) fn logout_state(&self) -> Result<tailscale::keys::NodeState> {
        Ok(tailscale::keys::NodeState::from(self.current()?.0))
    }

    // Called only after the old device has stopped. Never turn a revoked or
    // expired record into a new identity implicitly.
    pub(crate) fn finish_session(&mut self, logout: bool) -> Result<()> {
        let (keys, _) = self.current()?;
        let next = if logout {
            PersistState::default()
        } else {
            PersistState {
                machine_key: keys.machine_key.clone(),
                network_lock_key: keys.network_lock_key.clone(),
                ..PersistState::default()
            }
        };
        self.phase = Phase::Offline;
        self.commit(Record::Current {
            keys: next,
            expiry: None,
        })?;
        self.record = None;
        self.store = None;
        Ok(())
    }

    /// Only for joining. A config is not proof of authorization.
    pub fn begin(&mut self) -> Result<Config> {
        self.check_time(Timestamp::now())?;
        let mut config = Config::from(self.current()?.0.clone());
        config.ephemeral = self.store.is_none();
        self.phase = Phase::Registering;
        Ok(config)
    }

    /// Consume the current attempt's authenticated reply. An error invalidates
    /// all other fields. A login prompt or denial alone is not a revocation.
    pub fn registration(&mut self, reply: &RegisterResponse<'_>) -> Result<()> {
        self.check_time(Timestamp::now())?;
        if self.phase != Phase::Registering {
            return Err(Error::NeedsAuthorization);
        }
        self.phase = Phase::Offline;
        if !reply.error.is_empty() {
            return Err(Error::NeedsAuthorization);
        }
        if reply.node_key_expired {
            return self.expire();
        }
        if !reply.machine_authorized || !reply.auth_url.is_empty() {
            return Err(Error::NeedsAuthorization);
        }
        self.phase = Phase::WaitingForMap;
        Ok(())
    }

    /// The runtime only reports Authorized after checking the registration
    /// response. Interactive login, denial and expired keys are not success.
    pub(crate) fn authorized(&mut self) -> Result<()> {
        self.check_time(Timestamp::now())?;
        if self.phase != Phase::Registering {
            return Err(Error::NeedsAuthorization);
        }
        self.phase = Phase::WaitingForMap;
        Ok(())
    }

    /// Only accept the current Device's authenticated full self view.
    pub fn self_map(&mut self, node: &NodeInfo) -> Result<()> {
        self.accept_map(node.node_key, node.node_key_expiry, Timestamp::now())
    }

    fn accept_map(
        &mut self,
        node: NodePublicKey,
        expiry: Option<Timestamp>,
        now: Timestamp,
    ) -> Result<()> {
        self.check_time(now)?;
        if !matches!(self.phase, Phase::WaitingForMap | Phase::Online) {
            return Err(Error::NeedsAuthorization);
        }
        self.phase = Phase::Offline;
        let (keys, old_expiry) = self.current()?;
        if node != keys.node_key.import().public {
            return Err(Error::WrongNode);
        }
        if expiry.is_some_and(|until| until <= now) {
            return self.expire();
        }
        if old_expiry != expiry {
            self.commit(Record::Current {
                keys: keys.clone(),
                expiry,
            })?;
        }
        self.phase = Phase::Online;
        Ok(())
    }

    /// Check before admitting traffic and again at the returned deadline.
    /// On failure the host must stop forwarding and shut down the Device.
    pub fn access(&mut self) -> Result<Option<Timestamp>> {
        self.check_time(Timestamp::now())?;
        if self.phase != Phase::Online {
            return Err(Error::NeedsAuthorization);
        }
        Ok(self.current()?.1)
    }

    /// Disconnect. A persistent lease can reconnect. Ephemeral stop is final:
    /// drop the upstream zeroizing material now, even if the handle survives.
    /// The caller must also stop Device and drop all returned Config copies.
    pub fn stop(&mut self) {
        self.phase = Phase::Offline;
        if self.store.is_none() {
            self.record = None;
        }
    }

    /// Explicit reauthorization after expiry. The replacement node needs a
    /// new authorization and self map. Revocation cannot be undone this way.
    pub fn rotate_expired_node(&mut self) -> Result<()> {
        self.phase = Phase::Offline;
        match &self.record {
            Some(Record::Expired {
                machine,
                network_lock,
            }) => self.commit(Record::Current {
                keys: PersistState {
                    machine_key: machine.clone(),
                    network_lock_key: network_lock.clone(),
                    ..PersistState::default()
                },
                expiry: None,
            }),
            Some(Record::Revoked) => Err(Error::Revoked),
            None => Err(self.unavailable()),
            _ => Err(Error::NotExpired),
        }
    }

    /// Call only for a confirmed revocation or deliberate local identity removal.
    /// This tombstone is local evidence only. It does not expire a remote node.
    pub fn revoke(&mut self) -> Result<()> {
        self.phase = Phase::Offline;
        match self.record {
            None => Err(self.unavailable()),
            Some(Record::Revoked) => Ok(()),
            _ => self.commit(Record::Revoked),
        }
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        // Release material before the directory lease, including unwinding.
        self.record = None;
    }
}

#[cfg(all(test, unix, not(target_os = "android")))]
mod tests;
