//! Split from `sstp.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ---- MPPE stateless 128-bit (RFC 3078/3079) ----

pub(super) const MPPE_STATELESS: u32 = 0x0100_0000;
pub(super) const MPPE_128: u32 = 0x0000_0040;
pub(super) const MPPE_BITS: u32 = MPPE_STATELESS | MPPE_128;

pub(super) fn rc4(key: &[u8], data: &mut [u8]) {
    let mut state: [u8; 256] = std::array::from_fn(|index| index as u8);
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) % 256;
        state.swap(i, j);
    }
    let (mut i, mut j) = (0usize, 0usize);
    for byte in data.iter_mut() {
        i = (i + 1) % 256;
        j = (j + state[i] as usize) % 256;
        state.swap(i, j);
        let stream = state[(state[i] as usize + state[j] as usize) % 256];
        *byte ^= stream;
    }
}

/// RFC 3079 GetNewKeyFromSHA.
pub(super) fn mppe_new_key(start_key: &[u8; 16], session_key: &[u8; 16]) -> [u8; 16] {
    let mut hasher = sha1::Sha1::new();
    hasher.update(start_key);
    hasher.update([0u8; 40]);
    hasher.update(session_key);
    hasher.update([0xf2u8; 40]);
    hasher.finalize()[..16].try_into().unwrap()
}

pub(super) struct MppeCipher {
    pub(super) master_key: [u8; 16],
    pub(super) session_key: [u8; 16],
    pub(super) count: u16,
}

impl MppeCipher {
    pub(super) fn new(master_key: [u8; 16]) -> Self {
        let session_key = mppe_new_key(&master_key, &master_key);
        Self {
            master_key,
            session_key,
            count: 0,
        }
    }

    pub(super) fn rekey(&mut self) {
        self.session_key = mppe_new_key(&self.master_key, &self.session_key);
    }

    /// Encrypt one PPP payload (protocol field included);
    /// returns the MPPE header + ciphertext for protocol
    /// 0x00fd. Stateless: flushed bit every packet, rekey
    /// after every packet.
    pub(super) fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let header = 0xc000u16 | (self.count & 0x0fff);
        let mut ciphertext = plaintext.to_vec();
        rc4(&self.session_key, &mut ciphertext);
        self.rekey();
        self.count = (self.count + 1) & 0x0fff;
        let mut out = header.to_be_bytes().to_vec();
        out.extend_from_slice(&ciphertext);
        out
    }

    pub(super) fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, CoreError> {
        if data.len() < 2 {
            return Err(msg("sstp: truncated MPPE packet"));
        }
        let header = u16::from_be_bytes([data[0], data[1]]);
        if header & 0x2000 != 0 {
            return Err(msg("sstp: MPPC compressed packet unimplemented"));
        }
        if header & 0x4000 == 0 {
            return Err(msg("sstp: MPPE packet without encrypted bit"));
        }
        // Stateless resync: advance the key schedule to the
        // sender's coherency count (dropped packets).
        let peer_count = header & 0x0fff;
        let advance = (peer_count.wrapping_sub(self.count)) & 0x0fff;
        for _ in 0..advance {
            self.rekey();
        }
        self.count = peer_count;
        let mut plaintext = data[2..].to_vec();
        rc4(&self.session_key, &mut plaintext);
        self.rekey();
        self.count = (self.count + 1) & 0x0fff;
        Ok(plaintext)
    }
}
