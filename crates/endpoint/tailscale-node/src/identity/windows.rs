//! Fixed child names in a trusted local profile. Pin directory handles without
//! FILE_SHARE_DELETE until the lease ends. Do not follow junctions or links.
use super::*;
use crate::identity::{CryptoError, CryptoResult};
use std::{
    fs::{self, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::PathBuf,
    ptr,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
    Storage::FileSystem::*,
};
use zeroize::Zeroize;

struct Dpapi;

fn protect(seal: bool, aad: &[u8], input: &[u8]) -> CryptoResult<Vec<u8>> {
    fn blob(bytes: &[u8]) -> CryptoResult<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into().map_err(|_| CryptoError::Rejected)?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }
    let input = blob(input)?;
    let entropy = blob(aad)?;
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input slices live through these synchronous calls. The output
    // belongs to LocalAlloc. Never request machine scope or an interactive UI.
    let ok = unsafe {
        if seal {
            CryptProtectData(
                &input,
                ptr::null(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(if seal {
            CryptoError::Unavailable
        } else {
            CryptoError::Rejected
        });
    }
    // SAFETY: a successful call returns exactly cbData bytes, released once.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = bytes.to_vec();
        bytes.zeroize();
        LocalFree(output.pbData.cast());
        Ok(result)
    }
}

impl StorageCrypto for Dpapi {
    fn seal(&self, aad: &[u8], clear: &[u8]) -> CryptoResult<Vec<u8>> {
        protect(true, aad, clear)
    }
    fn open(&self, aad: &[u8], sealed: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
        protect(false, aad, sealed).map(Zeroizing::new)
    }
}

pub(super) struct Directory {
    path: PathBuf,
    _pins: Vec<File>,
}

fn io_error(error: io::Error) -> Error {
    match error.kind() {
        io::ErrorKind::NotFound => Error::Missing,
        io::ErrorKind::AlreadyExists => Error::Exists,
        _ if error.raw_os_error() == Some(32) => Error::Busy,
        _ => error.into(),
    }
}

impl Directory {
    fn open(base: &Path, path: &Path, create: bool) -> Result<Self> {
        if path.components().any(|c| matches!(c, Component::ParentDir))
            || path.file_name().is_none()
        {
            return Err(Error::UnsafePath);
        }
        let absolute = std::path::absolute(base.join(path))?;
        if !matches!(absolute.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
        {
            return Err(Error::UnsafePath);
        }
        let mut here = PathBuf::new();
        let mut pins = Vec::new();
        for part in absolute.components() {
            here.push(part);
            let Component::Normal(name) = part else {
                continue;
            };
            let name = name.to_string_lossy();
            if name.contains(':') || name.ends_with(['.', ' ']) {
                return Err(Error::UnsafePath);
            }
            if create
                && let Err(e) = fs::create_dir(&here)
                && e.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(io_error(e));
            }
            let handle = OpenOptions::new()
                .read(true)
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&here)
                .map_err(io_error)?;
            let meta = handle.metadata()?;
            if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(Error::UnsafePath);
            }
            pins.push(handle);
        }
        Ok(Self {
            path: here,
            _pins: pins,
        })
    }

    fn child(&self, name: &str, new: bool) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(name != STATE)
            .create_new(new)
            .create(!new && name == LOCK)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path.join(name))
            .map_err(io_error)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: valid owned handle, initialized writable information buffer.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || info.nNumberOfLinks != 1
        {
            return Err(Error::UnsafePath);
        }
        Ok(file)
    }
}

impl Store {
    pub(in crate::identity) fn open(
        base: &Path,
        path: &Path,
        crypto: Option<Box<dyn StorageCrypto>>,
        create: bool,
    ) -> Result<Self> {
        let dir = Directory::open(base, path, create)?;
        match fs::symlink_metadata(dir.path.join("tailscaled.state")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
            Ok(_) => return Err(Error::UnsafePath),
        }
        let lock = dir.child(LOCK, false)?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::Busy,
            TryLockError::Error(e) => e.into(),
        })?;
        Ok(Self {
            dir,
            lock,
            crypto: Some(crypto.unwrap_or_else(|| Box::new(Dpapi))),
        })
    }
    pub(super) fn read_file(&self, name: &str) -> Result<File> {
        self.dir.child(name, false)
    }
    pub(super) fn discard(&self) -> Result<()> {
        Ok(fs::remove_file(self.dir.path.join(NEXT))?)
    }
    pub(super) fn new_stage(&self) -> Result<File> {
        self.dir.child(NEXT, true)
    }
    pub(super) fn publish(&self) -> Result<()> {
        let wide = |name: &str| {
            self.dir
                .path
                .join(name)
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect::<Vec<_>>()
        };
        let (from, to) = (wide(NEXT), wide(STATE));
        // SAFETY: both paths are NUL-terminated siblings under pinned handles.
        if unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::StorageOptions;
    #[test]
    fn dpapi_entropy_lock_recovery_and_damage() {
        let sealed = Dpapi.seal(b"header", b"sample").unwrap();
        assert_eq!(
            Dpapi.open(b"header", &sealed).unwrap().as_slice(),
            b"sample"
        );
        assert!(Dpapi.open(b"wrong", &sealed).is_err());
        let root = std::env::temp_dir().join(format!("netlab-test-{:x}", rand::random::<u64>()));
        let options = StorageOptions {
            state_dir: root.clone(),
            ephemeral: false,
        };
        let base = Path::new(".");
        let id = options.create(base, None).unwrap();
        assert!(matches!(options.resume(base, None), Err(Error::Busy)));
        drop(id);
        let path = root.join(STATE);
        let data = fs::read(&path).unwrap();
        assert_eq!(data[b"netlab-ts-id".len() + 1], 1);
        fs::rename(&path, root.join(NEXT)).unwrap();
        drop(options.resume(base, None).unwrap());
        fs::write(&path, b"truncated").unwrap();
        assert!(matches!(
            options.resume(base, None),
            Err(Error::InvalidState)
        ));
        assert!(matches!(
            options.create(base, None),
            Err(Error::InvalidState)
        ));
        fs::remove_dir_all(root).unwrap();
    }
}
