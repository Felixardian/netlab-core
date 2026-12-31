//! v1 = magic, version, XChaCha20-Poly1305 envelope (legacy AAD = prefix).
//! v2 = magic, version, protection, u16be size and complement, body, u32be CRC.
//! The CRC detects torn writes and accidental damage only. In protected mode
//! the provider must authenticate the entire prefix through the protection byte.
use super::{CryptoError, Error, Record, Result, StorageCrypto};
use crc::{CRC_32_ISO_HDLC, Crc};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"netlab-ts-id";
const VERSION: u8 = 2;
const PLAIN: u8 = 0;
const PROTECTED: u8 = 1;
const PREFIX: usize = MAGIC.len() + 1;
const HEADER: usize = PREFIX + 1;
const START: usize = HEADER + 4;
const CHECK: usize = 4;
const CRC: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);
pub(super) const LIMIT: usize = 4096;

pub(super) struct Snapshot {
    pub record: Record,
    pub legacy: bool,
}

fn parse(data: &[u8]) -> Result<Record> {
    if data.is_empty() || data.len() > LIMIT {
        return Err(Error::InvalidState);
    }
    serde_json::from_slice(data).map_err(|_| Error::InvalidState)
}

fn protection(crypto: Option<&dyn StorageCrypto>) -> u8 {
    if crypto.is_some() { PROTECTED } else { PLAIN }
}

fn failure(e: CryptoError) -> Error {
    match e {
        CryptoError::Rejected => Error::InvalidState,
        other => Error::Crypto(other),
    }
}

/// Only applied to the staging file when a valid primary exists. Never discard
/// a complete but unreadable candidate, especially on a transient host failure.
pub(super) fn partial(data: &[u8]) -> bool {
    if data.len() < PREFIX {
        return true;
    }
    if !data.starts_with(MAGIC) {
        return false;
    }
    match data[PREFIX - 1] {
        1 => data.len() < PREFIX + 24 + 16,
        VERSION => data.len() < START || body_end(data).is_some_and(|end| data.len() < end + CHECK),
        _ => false,
    }
}

// A bit flip in the length must not turn a damaged complete candidate into
// an apparently torn write, which could otherwise undo a pending revocation.
fn body_end(data: &[u8]) -> Option<usize> {
    let size = u16::from_be_bytes([data[HEADER], data[HEADER + 1]]);
    let inverse = u16::from_be_bytes([data[HEADER + 2], data[HEADER + 3]]);
    (size == !inverse && size as usize <= LIMIT - START - CHECK).then_some(START + size as usize)
}

pub(super) fn decode(data: &[u8], crypto: Option<&dyn StorageCrypto>) -> Result<Snapshot> {
    if data.len() > LIMIT || data.len() < PREFIX || !data.starts_with(MAGIC) {
        return Err(Error::InvalidState);
    }
    match data[PREFIX - 1] {
        1 => {
            if partial(data) {
                return Err(Error::InvalidState);
            }
            let provider = crypto.ok_or(Error::CryptoRequired)?;
            let clear = provider
                .open_v1(&data[..PREFIX], &data[PREFIX..])
                .map_err(failure)?;
            Ok(Snapshot {
                record: parse(&clear)?,
                legacy: true,
            })
        }
        VERSION => {
            if data.len() < START + CHECK || body_end(data) != Some(data.len() - CHECK) {
                return Err(Error::InvalidState);
            }
            let (frame, check) = data.split_at(data.len() - CHECK);
            if CRC.checksum(frame).to_be_bytes() != check
                || !matches!(frame[PREFIX], PLAIN | PROTECTED)
            {
                return Err(Error::InvalidState);
            }
            if frame[PREFIX] != protection(crypto) {
                return Err(Error::ProtectionMismatch);
            }
            let body = &frame[START..];
            let record = match crypto {
                Some(provider) => {
                    let clear = provider.open(&frame[..HEADER], body).map_err(failure)?;
                    parse(&clear)?
                }
                None => parse(body)?,
            };
            Ok(Snapshot {
                record,
                legacy: false,
            })
        }
        other => Err(Error::UnsupportedVersion(other)),
    }
}

pub(super) fn encode(
    record: &Record,
    crypto: Option<&dyn StorageCrypto>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(LIMIT));
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(protection(crypto));
    let mut clear = Zeroizing::new(Vec::with_capacity(LIMIT));
    serde_json::to_writer(&mut *clear, record).map_err(|_| Error::InvalidState)?;
    let body = match crypto {
        Some(provider) => {
            let sealed = Zeroizing::new(provider.seal(&out, &clear).map_err(failure)?);
            // A nonce and authentication tag must be present. Reject an accidental
            // identity adapter even when the caller supplies a provider.
            if sealed.len() <= clear.len()
                || sealed.len() > LIMIT
                || sealed
                    .windows(clear.len())
                    .any(|window| window == clear.as_slice())
            {
                return Err(Error::InvalidState);
            }
            // A wrong provider or broken host bridge must not destroy the last
            // working snapshot, in particular during a one-way v1 migration.
            let checked = provider.open(&out, &sealed).map_err(failure)?;
            if checked.as_slice() != clear.as_slice() {
                return Err(Error::InvalidState);
            }
            sealed
        }
        None => clear,
    };
    if body.len() > LIMIT - START - CHECK {
        return Err(Error::InvalidState);
    }
    let size = body.len() as u16;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&(!size).to_be_bytes());
    out.extend_from_slice(&body);
    let check = CRC.checksum(&out).to_be_bytes();
    out.extend_from_slice(&check);
    Ok(out)
}
