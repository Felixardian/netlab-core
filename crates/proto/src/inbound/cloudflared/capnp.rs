//! Split from `cloudflared.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

// ----------------------------------------------------------------
// Minimal Cap'n Proto codec (single-segment builder,
// multi-segment reader with far pointers). Only the shapes
// tunnelrpc needs: structs, Data/Text lists, struct lists,
// text lists, capability pointers.
// ----------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub(super) struct CapStruct {
    /// Data section, padded to a whole number of words.
    pub(super) data: Vec<u8>,
    pub(super) ptrs: Vec<Option<CapPtr>>,
}

#[derive(Debug, Clone)]
pub(super) enum CapPtr {
    Struct(CapStruct),
    /// Data or Text payload (Text includes the trailing NUL).
    Bytes(Vec<u8>),
    StructList(Vec<CapStruct>),
    TextList(Vec<String>),
    /// Capability pointer (index into the cap table).
    Cap(u32),
}

impl CapStruct {
    pub(super) fn new(data_bytes: usize, ptr_count: usize) -> Self {
        Self {
            data: vec![0; data_bytes.div_ceil(8) * 8],
            ptrs: vec![None; ptr_count],
        }
    }
    pub(super) fn set_u8(&mut self, byte: usize, value: u8) {
        self.data[byte] = value;
    }
    pub(super) fn set_u16(&mut self, byte: usize, value: u16) {
        self.data[byte..byte + 2].copy_from_slice(&value.to_le_bytes());
    }
    pub(super) fn set_u32(&mut self, byte: usize, value: u32) {
        self.data[byte..byte + 4].copy_from_slice(&value.to_le_bytes());
    }
    pub(super) fn set_i32(&mut self, byte: usize, value: i32) {
        self.set_u32(byte, value as u32);
    }
    pub(super) fn set_u64(&mut self, byte: usize, value: u64) {
        self.data[byte..byte + 8].copy_from_slice(&value.to_le_bytes());
    }
    pub(super) fn set_bit(&mut self, bit: usize, value: bool) {
        if value {
            self.data[bit / 8] |= 1 << (bit % 8);
        } else {
            self.data[bit / 8] &= !(1 << (bit % 8));
        }
    }
    pub(super) fn set_text(&mut self, index: usize, text: &str) {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        self.ptrs[index] = Some(CapPtr::Bytes(bytes));
    }
    pub(super) fn set_data(&mut self, index: usize, data: &[u8]) {
        self.ptrs[index] = Some(CapPtr::Bytes(data.to_vec()));
    }
    pub(super) fn set_struct(&mut self, index: usize, value: CapStruct) {
        self.ptrs[index] = Some(CapPtr::Struct(value));
    }
}

/// Serialize a root struct as a single-segment capnp message.
pub(super) fn capnp_encode(root: &CapStruct) -> Vec<u8> {
    // Word 0 is the root pointer; objects are laid out in
    // breadth-first order and pointer words patched after
    // allocation.
    let mut words: Vec<u64> = vec![0];
    let mut queue: Vec<(usize, CapPtr)> = Vec::new();
    let root_words = alloc_struct(&mut words, root, &mut queue);
    words[0] = struct_pointer(0, root_words.0, root_words.1);
    while let Some((ptr_word, value)) = queue.first().cloned() {
        queue.remove(0);
        let target = words.len();
        let offset = target as i64 - ptr_word as i64 - 1;
        words[ptr_word] = match &value {
            CapPtr::Struct(s) => {
                let (data_words, ptr_count) = alloc_struct(&mut words, s, &mut queue);
                struct_pointer(offset, data_words, ptr_count)
            }
            CapPtr::Bytes(bytes) => {
                let count = bytes.len();
                let mut padded = bytes.clone();
                padded.resize(count.div_ceil(8) * 8, 0);
                for chunk in padded.as_chunks::<8>().0 {
                    words.push(u64::from_le_bytes(*chunk));
                }
                list_pointer(offset, 2, count)
            }
            CapPtr::TextList(items) => {
                let base = words.len();
                words.resize(base + items.len(), 0);
                for (i, item) in items.iter().enumerate() {
                    let mut bytes = item.as_bytes().to_vec();
                    bytes.push(0);
                    queue.push((base + i, CapPtr::Bytes(bytes)));
                }
                list_pointer(offset, 6, items.len())
            }
            CapPtr::StructList(items) => {
                let data_words = items.iter().map(|s| s.data.len() / 8).max().unwrap_or(0);
                let ptr_count = items.iter().map(|s| s.ptrs.len()).max().unwrap_or(0);
                let total_words = items.len() * (data_words + ptr_count);
                // Tag word: element count in the offset field.
                words.push(struct_pointer(items.len() as i64, data_words, ptr_count));
                for item in items {
                    let start = words.len();
                    for chunk in item.data.as_chunks::<8>().0 {
                        words.push(u64::from_le_bytes(*chunk));
                    }
                    while words.len() < start + data_words {
                        words.push(0);
                    }
                    for (i, ptr) in item.ptrs.iter().enumerate() {
                        words.push(0);
                        if let Some(ptr) = ptr {
                            queue.push((start + data_words + i, ptr.clone()));
                        }
                    }
                    while words.len() < start + data_words + ptr_count {
                        words.push(0);
                    }
                }
                list_pointer(offset, 7, total_words)
            }
            CapPtr::Cap(index) => 3u64 | ((*index as u64) << 32),
        };
    }
    let mut out = Vec::with_capacity(8 + words.len() * 8);
    out.extend_from_slice(&0u32.to_le_bytes()); // segment count - 1
    out.extend_from_slice(&(words.len() as u32).to_le_bytes());
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

pub(super) fn struct_pointer(offset_words: i64, data_words: usize, ptr_count: usize) -> u64 {
    ((offset_words as u64) & 0x3fff_ffff) << 2
        | (data_words as u64) << 32
        | (ptr_count as u64) << 48
}

pub(super) fn list_pointer(offset_words: i64, elem_size: u64, count: usize) -> u64 {
    1 | (((offset_words as u64) & 0x3fff_ffff) << 2) | (elem_size << 32) | ((count as u64) << 35)
}

/// Append a struct's data + pointer words; returns
/// (data_words, ptr_count) and queues its pointers.
pub(super) fn alloc_struct(
    words: &mut Vec<u64>,
    value: &CapStruct,
    queue: &mut Vec<(usize, CapPtr)>,
) -> (usize, usize) {
    let start = words.len();
    for chunk in value.data.as_chunks::<8>().0 {
        words.push(u64::from_le_bytes(*chunk));
    }
    for (i, ptr) in value.ptrs.iter().enumerate() {
        words.push(0);
        if let Some(ptr) = ptr {
            queue.push((start + value.data.len() / 8 + i, ptr.clone()));
        }
    }
    (value.data.len() / 8, value.ptrs.len())
}

#[derive(Debug, Clone)]
pub(super) struct CapMessage {
    pub(super) segments: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct StructReader<'a> {
    pub(super) msg: &'a CapMessage,
    pub(super) segment: usize,
    /// Byte offset of the data section within the segment.
    pub(super) data_offset: usize,
    pub(super) data_words: usize,
    pub(super) ptr_count: usize,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum PtrReader<'a> {
    Struct(StructReader<'a>),
    /// Byte list (Data/Text): raw bytes without NUL handling.
    Bytes(&'a [u8]),
    StructList {
        msg: &'a CapMessage,
        segment: usize,
        offset: usize,
        count: usize,
        data_words: usize,
        ptr_count: usize,
    },
    TextList {
        msg: &'a CapMessage,
        segment: usize,
        offset: usize,
        count: usize,
    },
    Cap(u32),
    Null,
}

impl CapMessage {
    pub(super) fn parse(frame: &[u8]) -> Result<Self, String> {
        if frame.len() < 8 {
            return Err("capnp frame too short".into());
        }
        let seg_count = u32::from_le_bytes(frame[0..4].try_into().unwrap()) as usize + 1;
        if seg_count > 512 {
            return Err("capnp segment count unreasonable".into());
        }
        let header_words = (seg_count + 1).div_ceil(2);
        if frame.len() < header_words * 8 {
            return Err("capnp frame header truncated".into());
        }
        let mut sizes = Vec::with_capacity(seg_count);
        for i in 0..seg_count {
            let at = 4 + i * 4;
            sizes.push(u32::from_le_bytes(frame[at..at + 4].try_into().unwrap()) as usize);
        }
        let mut segments = Vec::with_capacity(seg_count);
        let mut at = header_words * 8;
        for size in sizes {
            let bytes = size.checked_mul(8).ok_or("capnp segment overflow")?;
            if at + bytes > frame.len() {
                return Err("capnp segment truncated".into());
            }
            segments.push(frame[at..at + bytes].to_vec());
            at += bytes;
        }
        Ok(Self { segments })
    }

    pub(super) fn word(&self, segment: usize, word_index: usize) -> Result<u64, String> {
        let seg = self
            .segments
            .get(segment)
            .ok_or("capnp segment out of range")?;
        let at = word_index.checked_mul(8).ok_or("capnp offset overflow")?;
        let bytes = seg.get(at..at + 8).ok_or("capnp word out of range")?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    pub(super) fn root(&self) -> Result<StructReader<'_>, String> {
        match self.read_pointer(0, 0)? {
            PtrReader::Struct(s) => Ok(s),
            _ => Err("capnp root is not a struct".into()),
        }
    }

    pub(super) fn read_pointer(
        &self,
        segment: usize,
        word_index: usize,
    ) -> Result<PtrReader<'_>, String> {
        let word = self.word(segment, word_index)?;
        if word == 0 {
            return Ok(PtrReader::Null);
        }
        match word & 3 {
            0 => {
                let offset = ((word as i32) >> 2) as i64;
                let target = word_index as i64 + 1 + offset;
                if target < 0 {
                    return Err("capnp struct pointer out of range".into());
                }
                let data_words = ((word >> 32) & 0xffff) as usize;
                let ptr_count = ((word >> 48) & 0xffff) as usize;
                let seg_len = self.segments[segment].len() / 8;
                if target as usize + data_words + ptr_count > seg_len {
                    return Err("capnp struct out of range".into());
                }
                Ok(PtrReader::Struct(StructReader {
                    msg: self,
                    segment,
                    data_offset: target as usize * 8,
                    data_words,
                    ptr_count,
                }))
            }
            1 => {
                let offset = ((word as i32) >> 2) as i64;
                let target = word_index as i64 + 1 + offset;
                if target < 0 {
                    return Err("capnp list pointer out of range".into());
                }
                let target = target as usize;
                let elem_size = (word >> 32) & 7;
                let count = (word >> 35) as usize;
                let seg = &self.segments[segment];
                match elem_size {
                    2 => {
                        // Byte list (Data/Text).
                        let at = target * 8;
                        let bytes = seg
                            .get(at..at + count)
                            .ok_or("capnp byte list out of range")?;
                        Ok(PtrReader::Bytes(bytes))
                    }
                    6 => {
                        if target + count > seg.len() / 8 {
                            return Err("capnp pointer list out of range".into());
                        }
                        Ok(PtrReader::TextList {
                            msg: self,
                            segment,
                            offset: target,
                            count,
                        })
                    }
                    7 => {
                        let tag = self.word(segment, target)?;
                        if tag & 3 != 0 {
                            return Err("capnp composite list tag invalid".into());
                        }
                        let elem_count = ((tag as i32) >> 2) as usize;
                        let data_words = ((tag >> 32) & 0xffff) as usize;
                        let ptr_count = ((tag >> 48) & 0xffff) as usize;
                        if elem_count * (data_words + ptr_count) != count {
                            return Err("capnp composite list size mismatch".into());
                        }
                        if target + 1 + count > seg.len() / 8 {
                            return Err("capnp composite list out of range".into());
                        }
                        Ok(PtrReader::StructList {
                            msg: self,
                            segment,
                            offset: target + 1,
                            count: elem_count,
                            data_words,
                            ptr_count,
                        })
                    }
                    _ => Err(format!("capnp list element size {elem_size} unsupported")),
                }
            }
            2 => {
                // Far pointer.
                let two_word = word & 4 != 0;
                let offset = (word >> 3) & 0x1fff_ffff;
                let far_segment = (word >> 32) as usize;
                if !two_word {
                    return self.read_pointer(far_segment, offset as usize);
                }
                let landing = self.word(far_segment, offset as usize)?;
                let tag = self.word(far_segment, offset as usize + 1)?;
                if landing & 3 != 2 || landing & 4 != 0 {
                    return Err("capnp double-far landing pad invalid".into());
                }
                let real_segment = (landing >> 32) as usize;
                let real_offset = ((landing >> 3) & 0x1fff_ffff) as usize;
                // Tag is a struct/list pointer relative to the
                // real offset; synthesize by reading with a
                // virtual pointer word.
                self.read_tagged(real_segment, real_offset, tag)
            }
            _ => Ok(PtrReader::Cap((word >> 32) as u32)),
        }
    }

    pub(super) fn read_tagged(
        &self,
        segment: usize,
        target_word: usize,
        tag: u64,
    ) -> Result<PtrReader<'_>, String> {
        match tag & 3 {
            0 => {
                let data_words = ((tag >> 32) & 0xffff) as usize;
                let ptr_count = ((tag >> 48) & 0xffff) as usize;
                let seg_len = self
                    .segments
                    .get(segment)
                    .ok_or("capnp segment out of range")?
                    .len()
                    / 8;
                if target_word + data_words + ptr_count > seg_len {
                    return Err("capnp struct out of range".into());
                }
                Ok(PtrReader::Struct(StructReader {
                    msg: self,
                    segment,
                    data_offset: target_word * 8,
                    data_words,
                    ptr_count,
                }))
            }
            1 => {
                // Reuse list parsing via a fake pointer word
                // placed conceptually before the target.
                let elem_size = (tag >> 32) & 7;
                let count = (tag >> 35) as usize;
                let seg = self
                    .segments
                    .get(segment)
                    .ok_or("capnp segment out of range")?;
                match elem_size {
                    2 => {
                        let at = target_word * 8;
                        let bytes = seg
                            .get(at..at + count)
                            .ok_or("capnp byte list out of range")?;
                        Ok(PtrReader::Bytes(bytes))
                    }
                    6 => Ok(PtrReader::TextList {
                        msg: self,
                        segment,
                        offset: target_word,
                        count,
                    }),
                    7 => {
                        let inner = self.word(segment, target_word)?;
                        let elem_count = ((inner as i32) >> 2) as usize;
                        let data_words = ((inner >> 32) & 0xffff) as usize;
                        let ptr_count = ((inner >> 48) & 0xffff) as usize;
                        Ok(PtrReader::StructList {
                            msg: self,
                            segment,
                            offset: target_word + 1,
                            count: elem_count,
                            data_words,
                            ptr_count,
                        })
                    }
                    _ => Err(format!("capnp list element size {elem_size} unsupported")),
                }
            }
            _ => Err("capnp far tag is not struct/list".into()),
        }
    }
}

impl<'a> StructReader<'a> {
    pub(super) fn data(&self) -> &'a [u8] {
        let seg = &self.msg.segments[self.segment];
        &seg[self.data_offset..self.data_offset + self.data_words * 8]
    }
    #[allow(dead_code)] // exercised by unit tests
    pub(super) fn u8_at(&self, byte: usize) -> u8 {
        self.data().get(byte).copied().unwrap_or(0)
    }
    pub(super) fn u16_at(&self, byte: usize) -> u16 {
        let d = self.data();
        if byte + 2 <= d.len() {
            u16::from_le_bytes(d[byte..byte + 2].try_into().unwrap())
        } else {
            0
        }
    }
    pub(super) fn u32_at(&self, byte: usize) -> u32 {
        let d = self.data();
        if byte + 4 <= d.len() {
            u32::from_le_bytes(d[byte..byte + 4].try_into().unwrap())
        } else {
            0
        }
    }
    pub(super) fn i32_at(&self, byte: usize) -> i32 {
        self.u32_at(byte) as i32
    }
    pub(super) fn u64_at(&self, byte: usize) -> u64 {
        let d = self.data();
        if byte + 8 <= d.len() {
            u64::from_le_bytes(d[byte..byte + 8].try_into().unwrap())
        } else {
            0
        }
    }
    pub(super) fn i64_at(&self, byte: usize) -> i64 {
        self.u64_at(byte) as i64
    }
    pub(super) fn bit_at(&self, bit: usize) -> bool {
        self.data()
            .get(bit / 8)
            .is_some_and(|b| b & (1 << (bit % 8)) != 0)
    }
    pub(super) fn ptr(&self, index: usize) -> Result<PtrReader<'a>, String> {
        if index >= self.ptr_count {
            return Ok(PtrReader::Null);
        }
        let word_index = self.data_offset / 8 + self.data_words + index;
        self.msg.read_pointer(self.segment, word_index)
    }
    pub(super) fn struct_at(&self, index: usize) -> Result<Option<StructReader<'a>>, String> {
        match self.ptr(index)? {
            PtrReader::Struct(s) => Ok(Some(s)),
            PtrReader::Null => Ok(None),
            _ => Err(format!("capnp pointer {index} is not a struct")),
        }
    }
    pub(super) fn bytes_at(&self, index: usize) -> Result<Option<&'a [u8]>, String> {
        match self.ptr(index)? {
            PtrReader::Bytes(b) => Ok(Some(b)),
            PtrReader::Null => Ok(None),
            _ => Err(format!("capnp pointer {index} is not data/text")),
        }
    }
    pub(super) fn text_at(&self, index: usize) -> Result<Option<String>, String> {
        match self.bytes_at(index)? {
            Some(bytes) => {
                let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
                Ok(Some(String::from_utf8_lossy(bytes).into_owned()))
            }
            None => Ok(None),
        }
    }
    pub(super) fn struct_list_at(&self, index: usize) -> Result<Vec<StructReader<'a>>, String> {
        match self.ptr(index)? {
            PtrReader::StructList {
                msg,
                segment,
                offset,
                count,
                data_words,
                ptr_count,
            } => Ok((0..count)
                .map(|i| StructReader {
                    msg,
                    segment,
                    data_offset: (offset + i * (data_words + ptr_count)) * 8,
                    data_words,
                    ptr_count,
                })
                .collect()),
            PtrReader::Null => Ok(Vec::new()),
            _ => Err(format!("capnp pointer {index} is not a struct list")),
        }
    }
}

/// Read one capnp frame from a stream. Returns Ok(None) on
/// clean EOF before any byte.
pub(super) async fn read_capnp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, CoreError> {
    let mut first = [0u8; 4];
    match reader.read_exact(&mut first).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(msg(format!("cloudflared: read capnp frame: {e}"))),
    }
    let seg_count = u32::from_le_bytes(first) as usize + 1;
    if seg_count > 512 {
        return Err(msg("cloudflared: capnp segment count unreasonable"));
    }
    let header_bytes = (seg_count + 1).div_ceil(2) * 8;
    let mut frame = vec![0u8; header_bytes];
    frame[0..4].copy_from_slice(&first);
    reader
        .read_exact(&mut frame[4..])
        .await
        .map_err(|e| msg(format!("cloudflared: read capnp header: {e}")))?;
    let mut total_words = 0usize;
    for i in 0..seg_count {
        let at = 4 + i * 4;
        total_words += u32::from_le_bytes(frame[at..at + 4].try_into().unwrap()) as usize;
    }
    if total_words * 8 > MAX_CAPNP_FRAME {
        return Err(msg("cloudflared: capnp frame too large"));
    }
    let body_at = frame.len();
    frame.resize(body_at + total_words * 8, 0);
    reader
        .read_exact(&mut frame[body_at..])
        .await
        .map_err(|e| msg(format!("cloudflared: read capnp body: {e}")))?;
    Ok(Some(frame))
}
