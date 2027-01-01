//! Anchored file operations. All names below this boundary are single components.
use super::*;
use rustix::fs::{self, AtFlags, Mode, OFlags};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Component,
};

pub(super) struct Dir(File);
pub(super) struct Stage {
    dir: Arc<Dir>,
    name: String,
}
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::unlinkat(&self.dir.0, &self.name, AtFlags::empty());
    }
}
fn unsafe_path() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "unsafe service storage")
}
impl Dir {
    pub fn open(path: &Path) -> io::Result<Self> {
        if path.file_name().is_none()
            || path.components().any(|p| matches!(p, Component::ParentDir))
        {
            return Err(unsafe_path());
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut dir = fs::open(
            if path.is_absolute() { "/" } else { "." },
            flags,
            Mode::empty(),
        )?;
        for part in path.components() {
            if let Component::Normal(name) = part {
                match fs::mkdirat(&dir, name, Mode::from_raw_mode(0o700)) {
                    Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                }
                dir = fs::openat(&dir, name, flags | OFlags::NOFOLLOW, Mode::empty())?;
            }
        }
        let file = File::from(dir);
        let m = file.metadata()?;
        if m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o022 != 0 {
            return Err(unsafe_path());
        }
        Ok(Self(file))
    }
    /// Internal certificate cache keys are single, hashed components.
    pub(super) fn read_secret(&self, name: &str) -> io::Result<Option<sdk::Zeroizing<Vec<u8>>>> {
        let mut file = match self.existing(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            result => result?,
        };
        let mut data = sdk::Zeroizing::new(Vec::new());
        (&mut file).take(262145).read_to_end(&mut data)?;
        if data.len() > 262144 {
            return Err(unsafe_path());
        }
        Ok(Some(data))
    }
    pub(super) fn replace_secret(self: &Arc<Self>, name: &str, data: &[u8]) -> io::Result<()> {
        let (stage, mut file) = self.stage()?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::renameat(&self.0, &stage.name, &self.0, name)?;
        self.0.sync_all()
    }
    fn existing(&self, name: &str) -> io::Result<File> {
        let fd = fs::openat(
            &self.0,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let file = File::from(fd);
        let m = file.metadata()?;
        if !m.is_file()
            || m.uid() != rustix::process::geteuid().as_raw()
            || m.nlink() != 1
            || m.mode() & 0o077 != 0
        {
            return Err(unsafe_path());
        }
        Ok(file)
    }
    pub fn stage(self: &Arc<Self>) -> io::Result<(Stage, File)> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| io::Error::other("no entropy"))?;
        let name = format!(".sb-incoming-{:032x}", u128::from_be_bytes(random));
        let fd = fs::openat(
            &self.0,
            &name,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        Ok((
            Stage {
                dir: self.clone(),
                name,
            },
            File::from(fd),
        ))
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn host_key(self: &Arc<Self>) -> io::Result<sdk::Zeroizing<[u8; 32]>> {
        const KEY: &str = "ssh_host_ed25519.seed";
        let mut seed = sdk::Zeroizing::new([0; 32]);
        match self.existing(KEY) {
            Ok(mut file) => {
                if file.metadata()?.len() != 32 {
                    return Err(unsafe_path());
                }
                file.read_exact(&mut *seed)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                getrandom::fill(&mut *seed).map_err(|_| io::Error::other("no entropy"))?;
                let (stage, mut file) = self.stage()?;
                file.write_all(&*seed)?;
                file.sync_all()?;
                stage.link(KEY)?;
                drop(stage);
                self.0.sync_all()?;
            }
            Err(e) => return Err(e),
        }
        Ok(seed)
    }
}

impl Stage {
    fn link(&self, name: &str) -> io::Result<()> {
        fs::linkat(&self.dir.0, &self.name, &self.dir.0, name, AtFlags::empty())?;
        Ok(())
    }
    fn same(&self, name: &str, size: u64, digest: &[u8]) -> bool {
        use sha2::{Digest, Sha256};
        let Ok(mut file) = self.dir.existing(name) else {
            return false;
        };
        if !file.metadata().is_ok_and(|m| m.len() == size) {
            return false;
        }
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash).is_ok() && hash.finalize().as_slice() == digest
    }
    pub fn publish(
        self,
        name: &str,
        size: u64,
        digest: &[u8],
        approved: &impl Fn() -> bool,
    ) -> io::Result<()> {
        let ext = name.rfind('.').filter(|&i| i > 0).unwrap_or(name.len());
        for n in 0..1000 {
            if !approved() {
                return Err(unsafe_path());
            }
            let candidate = if n == 0 {
                name.into()
            } else {
                format!("{} ({n}){}", &name[..ext], &name[ext..])
            };
            match self.link(&candidate) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if !self.same(&candidate, size, digest) {
                        continue;
                    }
                }
                Err(e) => return Err(e),
            }
            let dir = self.dir.clone();
            drop(self);
            return dir.0.sync_all();
        }
        Err(io::Error::other("name collision limit"))
    }
}
