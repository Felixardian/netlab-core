//! A private directory under a trusted parent. All children are opened via its fd.
//! Neither a login enrollment material nor a plaintext identity is ever written to disk.
use super::{Error, Record, Result};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rustix::fs::{self, AtFlags, Mode, OFlags};
use std::{
    fs::{DirBuilder, File, TryLockError},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};
use zeroize::Zeroizing;

const STATE: &str = "identity.sealed";
const NEXT: &str = ".identity.next";
const LOCK: &str = "tailscaled.state.lock";
const VERSION: &[u8] = b"netlab-ts-id\x01";
const LIMIT: u64 = 4096;
const NONCE_LEN: usize = 24;

pub(super) struct Store {
    dir: File,
    _lock: File,
    cipher: XChaCha20Poly1305,
}

fn check(file: &File, directory: bool) -> Result<()> {
    let meta = file.metadata()?;
    let valid = if directory {
        meta.is_dir() && meta.mode() & 0o777 == 0o700
    } else {
        meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o777 == 0o600
    };
    if !valid || meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(Error::UnsafePath);
    }
    Ok(())
}

fn child(dir: &File, name: &str, flags: OFlags) -> Result<File> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = fs::openat(dir, name, flags, Mode::from_raw_mode(0o600)).map_err(|e| match e {
        rustix::io::Errno::NOENT => Error::Missing,
        rustix::io::Errno::LOOP => Error::UnsafePath,
        _ => Error::Io,
    })?;
    let file = File::from(fd);
    check(&file, false)?;
    Ok(file)
}

impl Store {
    pub(super) fn open(path: &Path, key: &[u8; 32], create: bool) -> Result<Self> {
        if create {
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {
                    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
                    File::open(parent.unwrap_or(Path::new(".")))?.sync_all()?;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.into()),
            }
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = File::from(fs::open(path, flags, Mode::empty()).map_err(|e| match e {
            rustix::io::Errno::NOENT => Error::Missing,
            _ => Error::UnsafePath,
        })?);
        check(&dir, true)?;
        let lock = child(&dir, LOCK, OFlags::RDWR | OFlags::CREATE)?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::Busy,
            TryLockError::Error(_) => Error::Io,
        })?;
        Ok(Self {
            dir,
            _lock: lock,
            cipher: XChaCha20Poly1305::new(key.into()),
        })
    }

    fn read(&self, name: &str) -> Result<Record> {
        let file = child(&self.dir, name, OFlags::RDONLY)?;
        let mut buf = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > LIMIT
            || !buf.starts_with(VERSION)
            || buf.len() < VERSION.len() + NONCE_LEN + 16
        {
            return Err(Error::InvalidState);
        }
        let (nonce, msg) = buf[VERSION.len()..].split_at(NONCE_LEN);
        let nonce = XNonce::try_from(nonce).map_err(|_| Error::InvalidState)?;
        let clear = Zeroizing::new(
            self.cipher
                .decrypt(&nonce, Payload { msg, aad: VERSION })
                .map_err(|_| Error::InvalidState)?,
        );
        serde_json::from_slice(&clear).map_err(|_| Error::InvalidState)
    }

    // Only a fully authenticated candidate can complete an interrupted commit.
    // Never replace an unreadable canonical state, even if a candidate exists.
    pub(super) fn recover(&self) -> Result<Record> {
        let previous = self.read(STATE);
        if !matches!(previous, Ok(_) | Err(Error::Missing)) {
            return previous;
        }
        match self.read(NEXT) {
            Ok(next) => {
                self.publish()?;
                Ok(next)
            }
            Err(Error::Missing) => previous,
            Err(Error::InvalidState) if previous.is_ok() => {
                fs::unlinkat(&self.dir, NEXT, AtFlags::empty()).map_err(|_| Error::Io)?;
                self.dir.sync_all()?;
                previous
            }
            Err(e) => Err(e),
        }
    }

    pub(super) fn stage(&self, record: &Record) -> Result<()> {
        let mut clear = Zeroizing::new(Vec::with_capacity(LIMIT as usize));
        serde_json::to_writer(&mut *clear, record).map_err(|_| Error::InvalidState)?;
        let nonce = XNonce::from(rand::random::<[u8; NONCE_LEN]>());
        let sealed = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &clear,
                    aad: VERSION,
                },
            )
            .map_err(|_| Error::InvalidState)?;
        if VERSION.len() + NONCE_LEN + sealed.len() > LIMIT as usize {
            return Err(Error::InvalidState);
        }
        let mut file = child(
            &self.dir,
            NEXT,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        )?;
        file.write_all(VERSION)?;
        file.write_all(&nonce)?;
        file.write_all(&sealed)?;
        file.sync_all()?;
        Ok(())
    }

    pub(super) fn publish(&self) -> Result<()> {
        fs::renameat(&self.dir, NEXT, &self.dir, STATE).map_err(|_| Error::Io)?;
        self.dir.sync_all()?;
        Ok(())
    }
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}
