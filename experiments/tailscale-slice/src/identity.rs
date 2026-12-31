//! Opt-in persistent identity for the isolated experiment. Keep this lease alive
//! until its Device stops. Authorization and Disco keys never survive a restart.
//! The host supplies a stable, per-directory wrapping key from protected storage.
//! This module never reads the environment or contacts a control server.
mod store;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::path::Path;
use store::Store;
use tailscale::{
    Config, NodeInfo,
    keys::{Export, MachineKeyPair, NetworkLockKeyPair, NodePublicKey, PersistState},
};
use ts_control_serde::RegisterResponse;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Exists,
    Missing,
    UnsafePath,
    InvalidState,
    Io,
    NeedsAuthorization,
    WrongNode,
    Expired,
    Revoked,
    NotExpired,
}

pub type Result<T> = std::result::Result<T, Error>;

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
    store: Store,
    // A failed write poisons the lease until the host closes it and recovers.
    record: Option<Record>,
    phase: Phase,
}

impl Identity {
    /// Explicit enrollment only. A missing or unreadable snapshot on restart
    /// must never silently turn into a new identity.
    pub fn create(path: &Path, wrapping_key: &[u8; 32]) -> Result<Self> {
        let store = Store::open(path, wrapping_key, true)?;
        match store.recover() {
            Err(Error::Missing) => (),
            Ok(_) => return Err(Error::Exists),
            Err(err) => return Err(err),
        }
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

    pub fn resume(path: &Path, wrapping_key: &[u8; 32]) -> Result<Self> {
        let store = Store::open(path, wrapping_key, false)?;
        let record = Some(store.recover()?);
        Ok(Self {
            store,
            record,
            phase: Phase::Offline,
        })
    }

    fn commit(&mut self, next: Record) -> Result<()> {
        self.record = None;
        self.store.stage(&next)?;
        self.store.publish()?;
        self.record = Some(next);
        Ok(())
    }

    fn current(&self) -> Result<(&PersistState, Option<Timestamp>)> {
        match &self.record {
            Some(Record::Current { keys, expiry }) => Ok((keys, *expiry)),
            Some(Record::Expired { .. }) => Err(Error::Expired),
            Some(Record::Revoked) => Err(Error::Revoked),
            None => Err(Error::Io),
        }
    }

    fn expire(&mut self) -> Result<()> {
        self.stop();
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

    /// Only for joining. A config is not proof of authorization.
    pub fn begin(&mut self) -> Result<Config> {
        self.check_time(Timestamp::now())?;
        let config = Config::from(self.current()?.0.clone());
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
        self.stop();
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
        self.stop();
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

    /// Ordinary disconnect. The durable identity is deliberately retained.
    pub fn stop(&mut self) {
        self.phase = Phase::Offline;
    }

    /// Explicit reauthorization after expiry. The replacement node needs a
    /// new authorization and self map. Revocation cannot be undone this way.
    pub fn rotate_expired_node(&mut self) -> Result<()> {
        self.stop();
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
            None => Err(Error::Io),
            _ => Err(Error::NotExpired),
        }
    }

    /// Call only for a confirmed revocation or deliberate local identity removal.
    /// This tombstone is local evidence only. It does not expire a remote node.
    pub fn revoke(&mut self) -> Result<()> {
        self.stop();
        match self.record {
            None => Err(Error::Io),
            Some(Record::Revoked) => Ok(()),
            _ => self.commit(Record::Revoked),
        }
    }
}

#[cfg(test)]
mod tests;
