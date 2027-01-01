//! Private directory under a trusted parent. Operate on children via its fd.
//! Keep the historical filename for both modes to avoid split identities.
use super::{Error, Record, Result, StorageCrypto, format};
#[cfg(windows)]
#[path = "windows.rs"]
mod windows;
#[cfg(unix)]
use rustix::fs::{self, AtFlags, Mode, OFlags};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    fs::{File, TryLockError},
    io::{Read, Write},
    path::{Component, Path},
};
use zeroize::Zeroizing;

const STATE: &str = "identity.sealed";
const NEXT: &str = ".identity.next";
const LOCK: &str = "tailscaled.state.lock";

pub(super) struct Store {
    #[cfg(unix)]
    dir: File,
    #[cfg(windows)]
    dir: windows::Directory,
    lock: File,
    crypto: Option<Box<dyn StorageCrypto>>,
}

#[cfg(unix)]
fn check(file: &File, directory: bool) -> Result<()> {
    let meta = file.metadata()?;
    let valid = if directory {
        meta.is_dir() && meta.mode() & 0o7777 == 0o700
    } else {
        meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600
    };
    if !valid || meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(Error::UnsafePath);
    }
    Ok(())
}

#[cfg(unix)]
fn child(dir: &File, name: &str, flags: OFlags) -> Result<File> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = fs::openat(dir, name, flags, Mode::from_raw_mode(0o600)).map_err(|e| match e {
        rustix::io::Errno::NOENT => Error::Missing,
        rustix::io::Errno::EXIST if name == LOCK => Error::Exists,
        rustix::io::Errno::LOOP => Error::UnsafePath,
        e => Error::io_errno(e.raw_os_error()),
    })?;
    let file = File::from(fd);
    check(&file, false)?;
    Ok(file)
}

// The base is selected by the host. Relative descendants never follow
// symlinks, even when creating several missing levels, and every level
// must be a private (0700, owned) directory.
//
// An absolute path is the host-injected form (e.g.
// `<app files>/tailscale-rust/<tag>`): ancestors above the leaf are
// host territory — they may be symlinks (Android `/data/user/0` ->
// `/data/data`) and carry any mode, so they are followed and not
// mode-checked; when creating, missing ancestors are made level by
// level. The leaf itself keeps the full contract: NOFOLLOW, 0700,
// owned by the effective uid.
#[cfg(unix)]
fn directory(base: &Path, path: &Path, create: bool) -> Result<File> {
    if path.components().any(|part| part == Component::ParentDir) {
        return Err(Error::UnsafePath);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let map_error = |e: rustix::io::Errno| match e {
        rustix::io::Errno::NOENT => Error::Missing,
        rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP => Error::UnsafePath,
        e => Error::io_errno(e.raw_os_error()),
    };
    // Descend one level. `private` levels are created 0700, opened
    // NOFOLLOW, and verified; host ancestors are only created (0700)
    // when missing and otherwise followed without a mode check.
    let descend = |dir: &File, name: &std::ffi::OsStr, private: bool| -> Result<File> {
        if create {
            match fs::mkdirat(dir, name, Mode::from_raw_mode(0o700)) {
                Ok(()) => dir.sync_all()?,
                Err(rustix::io::Errno::EXIST) => (),
                Err(e) => return Err(Error::io_errno(e.raw_os_error())),
            }
        }
        let flags = if private {
            flags | OFlags::NOFOLLOW
        } else {
            flags
        };
        let next = File::from(fs::openat(dir, name, flags, Mode::empty()).map_err(map_error)?);
        if private {
            check(&next, true)?;
        }
        Ok(next)
    };
    if path.is_absolute() {
        let mut names = path.components().filter_map(|part| match part {
            Component::Normal(name) => Some(name),
            _ => None,
        });
        let mut dir = File::from(fs::open("/", flags, Mode::empty()).map_err(map_error)?);
        let mut pending = names.next().ok_or(Error::UnsafePath)?;
        for name in names {
            dir = descend(&dir, pending, false)?;
            pending = name;
        }
        return descend(&dir, pending, true);
    }
    let root = if base.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base
    };
    let mut dir = File::from(fs::open(root, flags, Mode::empty()).map_err(map_error)?);
    let mut descended = false;
    for part in path.components() {
        let Component::Normal(name) = part else {
            continue;
        };
        dir = descend(&dir, name, true)?;
        descended = true;
    }
    if !descended {
        return Err(Error::UnsafePath);
    }
    Ok(dir)
}

impl Store {
    #[cfg(unix)]
    pub(super) fn open(
        base: &Path,
        path: &Path,
        crypto: Option<Box<dyn StorageCrypto>>,
        create: bool,
    ) -> Result<Self> {
        // Check before any mkdir, lock, or file access.
        if cfg!(target_os = "android") && crypto.is_none() {
            return Err(Error::CryptoRequired);
        }
        let dir = directory(base, path, create)?;
        // The experiment must not enroll over a Go state directory.
        match fs::statat(&dir, "tailscaled.state", AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => (),
            Ok(_) => return Err(Error::UnsafePath),
            Err(e) => return Err(Error::io_errno(e.raw_os_error())),
        }
        // Race only on exclusive creation. Concurrent nonexclusive CREATE
        // with NOFOLLOW can spuriously report ENOENT on macOS. Only the
        // already-exists case may reopen, with the same path and owner checks.
        let lock = match child(&dir, LOCK, OFlags::RDWR | OFlags::CREATE | OFlags::EXCL) {
            Err(Error::Exists) => child(&dir, LOCK, OFlags::RDWR)?,
            result => result?,
        };
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::Busy,
            TryLockError::Error(e) => Error::Io((&e).into()),
        })?;
        Ok(Self { dir, lock, crypto })
    }

    #[cfg(unix)]
    fn read_file(&self, name: &str) -> Result<File> {
        child(&self.dir, name, OFlags::RDONLY)
    }

    #[cfg(unix)]
    fn discard(&self) -> Result<()> {
        fs::unlinkat(&self.dir, NEXT, AtFlags::empty())
            .map_err(|e| Error::io_errno(e.raw_os_error()))?;
        self.dir.sync_all()?;
        Ok(())
    }

    fn read(&self, name: &str, discard_partial: bool) -> Result<format::Snapshot> {
        let file = self.read_file(name)?;
        let mut buf = Zeroizing::new(Vec::with_capacity(format::LIMIT + 1));
        (&file)
            .take(format::LIMIT as u64 + 1)
            .read_to_end(&mut buf)?;
        if discard_partial && buf.len() <= format::LIMIT && format::partial(&buf) {
            drop(file);
            self.discard()?;
            return Err(Error::Missing);
        }
        let snapshot = format::decode(&buf, self.crypto.as_deref())?;
        if name == NEXT {
            // A crash can leave a complete write before the writer's fsync.
            file.sync_all()?;
        }
        Ok(snapshot)
    }

    pub(super) fn recover(&self, create: bool) -> Result<Record> {
        // Never let a valid staging file mask a damaged canonical identity.
        let previous = match self.read(STATE, false) {
            Ok(s) => Some(s),
            Err(Error::Missing) => None,
            Err(e) => return Err(e),
        };
        let snapshot = match self.read(NEXT, previous.is_some()) {
            Ok(next) => {
                if next.legacy && previous.as_ref().is_some_and(|p| !p.legacy) {
                    return Err(Error::InvalidState);
                }
                if !create {
                    self.publish()?;
                }
                next
            }
            Err(Error::Missing) => previous.ok_or(Error::Missing)?,
            Err(e) => return Err(e),
        };
        if snapshot.legacy && !create {
            self.commit(&snapshot.record)?;
        }
        Ok(snapshot.record)
    }

    pub(super) fn commit(&self, record: &Record) -> Result<()> {
        self.stage(record)?;
        self.publish()
    }

    pub(super) fn stage(&self, record: &Record) -> Result<()> {
        let bytes = format::encode(record, self.crypto.as_deref())?;
        let mut file = self.new_stage()?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    }

    #[cfg(unix)]
    fn new_stage(&self) -> Result<File> {
        child(
            &self.dir,
            NEXT,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        )
    }

    #[cfg(unix)]
    fn publish(&self) -> Result<()> {
        fs::renameat(&self.dir, NEXT, &self.dir, STATE)
            .map_err(|e| Error::io_errno(e.raw_os_error()))?;
        self.dir.sync_all()?;
        Ok(())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // Release explicitly. A concurrently spawning child may temporarily
        // hold a duplicate descriptor until exec closes it. Close is the fallback.
        let _ = self.lock.unlock();
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        // Kind and errno only; the io error's message may carry a path.
        Self::Io((&error).into())
    }
}
