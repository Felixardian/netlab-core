// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

// ---- D-Bus wire protocol (minimal, for resolved) ----
//
// Just enough of the D-Bus message bus protocol to register
// org.freedesktop.resolve1 on the system bus and serve the
// Manager interface: AUTH EXTERNAL, Hello, RequestName,
// method calls/replies/errors, introspection. Little-endian
// sending; both endians accepted on receive.

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum DbusValue {
    Byte(u8),
    Bool(bool),
    Int16(i16),
    Uint16(u16),
    Int32(i32),
    Uint32(u32),
    Int64(i64),
    Uint64(u64),
    Double(f64),
    Str(String),
    ObjectPath(String),
    Signature(String),
    Array(Vec<DbusValue>),
    Struct(Vec<DbusValue>),
    DictEntry(Box<DbusValue>, Box<DbusValue>),
    Variant(String, Box<DbusValue>),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum DbusType {
    Byte,
    Bool,
    Int16,
    Uint16,
    Int32,
    Uint32,
    Int64,
    Uint64,
    Double,
    Str,
    ObjectPath,
    Signature,
    Array(Box<DbusType>),
    Struct(Vec<DbusType>),
    DictEntry(Box<DbusType>, Box<DbusType>),
    Variant,
}

impl DbusType {
    pub(crate) fn alignment(&self) -> usize {
        match self {
            DbusType::Byte | DbusType::Signature | DbusType::Variant => 1,
            DbusType::Int16 | DbusType::Uint16 => 2,
            DbusType::Bool
            | DbusType::Int32
            | DbusType::Uint32
            | DbusType::Str
            | DbusType::ObjectPath
            | DbusType::Array(_) => 4,
            DbusType::Int64
            | DbusType::Uint64
            | DbusType::Double
            | DbusType::Struct(_)
            | DbusType::DictEntry(_, _) => 8,
        }
    }
}

pub(crate) fn dbus_parse_signature(signature: &str) -> Option<Vec<DbusType>> {
    let bytes = signature.as_bytes();
    let mut pos = 0;
    let mut types = Vec::new();
    while pos < bytes.len() {
        types.push(dbus_parse_type(bytes, &mut pos)?);
    }
    Some(types)
}

pub(crate) fn dbus_parse_type(bytes: &[u8], pos: &mut usize) -> Option<DbusType> {
    let code = *bytes.get(*pos)?;
    *pos += 1;
    Some(match code {
        b'y' => DbusType::Byte,
        b'b' => DbusType::Bool,
        b'n' => DbusType::Int16,
        b'q' => DbusType::Uint16,
        b'i' => DbusType::Int32,
        b'u' => DbusType::Uint32,
        b'x' => DbusType::Int64,
        b't' => DbusType::Uint64,
        b'd' => DbusType::Double,
        b's' => DbusType::Str,
        b'o' => DbusType::ObjectPath,
        b'g' => DbusType::Signature,
        b'v' => DbusType::Variant,
        b'a' => DbusType::Array(Box::new(dbus_parse_type(bytes, pos)?)),
        b'(' => {
            let mut fields = Vec::new();
            while *bytes.get(*pos)? != b')' {
                fields.push(dbus_parse_type(bytes, pos)?);
            }
            *pos += 1;
            DbusType::Struct(fields)
        }
        b'{' => {
            let key = dbus_parse_type(bytes, pos)?;
            let value = dbus_parse_type(bytes, pos)?;
            if *bytes.get(*pos)? != b'}' {
                return None;
            }
            *pos += 1;
            DbusType::DictEntry(Box::new(key), Box::new(value))
        }
        _ => return None,
    })
}

pub(crate) struct DbusWriter {
    pub(crate) buf: Vec<u8>,
}

impl DbusWriter {
    pub(crate) fn align(&mut self, alignment: usize) {
        while !self.buf.len().is_multiple_of(alignment) {
            self.buf.push(0);
        }
    }

    pub(crate) fn write_value(&mut self, value: &DbusValue, ty: &DbusType) {
        self.align(ty.alignment());
        match (value, ty) {
            (DbusValue::Byte(v), _) => self.buf.push(*v),
            (DbusValue::Bool(v), _) => self.buf.extend_from_slice(&u32::from(*v).to_le_bytes()),
            (DbusValue::Int16(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Uint16(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Int32(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Uint32(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Int64(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Uint64(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Double(v), _) => self.buf.extend_from_slice(&v.to_le_bytes()),
            (DbusValue::Str(v), _) | (DbusValue::ObjectPath(v), _) => {
                self.buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
                self.buf.extend_from_slice(v.as_bytes());
                self.buf.push(0);
            }
            (DbusValue::Signature(v), _) => {
                self.buf.push(v.len() as u8);
                self.buf.extend_from_slice(v.as_bytes());
                self.buf.push(0);
            }
            (DbusValue::Array(items), DbusType::Array(elem)) => {
                // Length excludes alignment padding before the
                // first element.
                let length_pos = self.buf.len();
                self.buf.extend_from_slice(&[0u8; 4]);
                self.align(elem.alignment());
                let start = self.buf.len();
                for item in items {
                    self.write_value(item, elem);
                }
                let length = (self.buf.len() - start) as u32;
                self.buf[length_pos..length_pos + 4].copy_from_slice(&length.to_le_bytes());
            }
            (DbusValue::Struct(fields), DbusType::Struct(types)) => {
                for (field, field_ty) in fields.iter().zip(types.iter()) {
                    self.write_value(field, field_ty);
                }
            }
            (DbusValue::DictEntry(key, value), DbusType::DictEntry(key_ty, value_ty)) => {
                self.write_value(key, key_ty);
                self.write_value(value, value_ty);
            }
            (DbusValue::Variant(signature, inner), DbusType::Variant) => {
                self.write_value(
                    &DbusValue::Signature(signature.clone()),
                    &DbusType::Signature,
                );
                if let Some(types) = dbus_parse_signature(signature) {
                    if let Some(inner_ty) = types.first() {
                        self.write_value(inner, inner_ty);
                    }
                }
            }
            _ => {}
        }
    }
}

pub(crate) struct DbusReader<'a> {
    pub(crate) buf: &'a [u8],
    pub(crate) pos: usize,
    pub(crate) big_endian: bool,
}

impl<'a> DbusReader<'a> {
    pub(crate) fn align(&mut self, alignment: usize) {
        let rem = self.pos % alignment;
        if rem != 0 {
            self.pos += alignment - rem;
        }
    }

    pub(crate) fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let slice = self.buf.get(self.pos..self.pos + count)?;
        self.pos += count;
        Some(slice)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let bytes: [u8; 2] = self.take(2)?.try_into().ok()?;
        Some(if self.big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        let bytes: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(if self.big_endian {
            u64::from_be_bytes(bytes)
        } else {
            u64::from_le_bytes(bytes)
        })
    }

    pub(crate) fn read_value(&mut self, ty: &DbusType) -> Option<DbusValue> {
        self.align(ty.alignment());
        Some(match ty {
            DbusType::Byte => DbusValue::Byte(*self.take(1)?.first()?),
            DbusType::Bool => DbusValue::Bool(self.u32()? != 0),
            DbusType::Int16 => DbusValue::Int16(self.u16()? as i16),
            DbusType::Uint16 => DbusValue::Uint16(self.u16()?),
            DbusType::Int32 => DbusValue::Int32(self.u32()? as i32),
            DbusType::Uint32 => DbusValue::Uint32(self.u32()?),
            DbusType::Int64 => DbusValue::Int64(self.u64()? as i64),
            DbusType::Uint64 => DbusValue::Uint64(self.u64()?),
            DbusType::Double => DbusValue::Double(f64::from_bits(self.u64()?)),
            DbusType::Str | DbusType::ObjectPath => {
                let len = self.u32()? as usize;
                let bytes = self.take(len)?.to_vec();
                self.take(1)?; // NUL
                let text = String::from_utf8_lossy(&bytes).into_owned();
                if matches!(ty, DbusType::Str) {
                    DbusValue::Str(text)
                } else {
                    DbusValue::ObjectPath(text)
                }
            }
            DbusType::Signature => {
                let len = *self.take(1)?.first()? as usize;
                let bytes = self.take(len)?.to_vec();
                self.take(1)?;
                DbusValue::Signature(String::from_utf8_lossy(&bytes).into_owned())
            }
            DbusType::Array(elem) => {
                let len = self.u32()? as usize;
                self.align(elem.alignment());
                let end = self.pos + len;
                let mut items = Vec::new();
                while self.pos < end {
                    items.push(self.read_value(elem)?);
                }
                self.pos = end;
                DbusValue::Array(items)
            }
            DbusType::Struct(types) => {
                let mut fields = Vec::new();
                for field_ty in types {
                    fields.push(self.read_value(field_ty)?);
                }
                DbusValue::Struct(fields)
            }
            DbusType::DictEntry(key_ty, value_ty) => {
                let key = self.read_value(key_ty)?;
                let value = self.read_value(value_ty)?;
                DbusValue::DictEntry(Box::new(key), Box::new(value))
            }
            DbusType::Variant => {
                let signature = match self.read_value(&DbusType::Signature)? {
                    DbusValue::Signature(s) => s,
                    _ => return None,
                };
                let types = dbus_parse_signature(&signature)?;
                let inner = self.read_value(types.first()?)?;
                DbusValue::Variant(signature, Box::new(inner))
            }
        })
    }
}

pub(crate) struct DbusMessage {
    pub(crate) message_type: u8,
    pub(crate) serial: u32,
    pub(crate) path: String,
    pub(crate) interface: String,
    pub(crate) member: String,
    pub(crate) error_name: String,
    pub(crate) reply_serial: u32,
    pub(crate) destination: String,
    pub(crate) sender: String,
    pub(crate) signature: String,
    pub(crate) body: Vec<DbusValue>,
}

pub(crate) fn dbus_encode_message(
    message_type: u8,
    serial: u32,
    fields: &[(u8, &str, DbusValue)],
    signature: &str,
    body: &[DbusValue],
) -> Vec<u8> {
    dbus_encode_message_with_flags(message_type, 0, serial, fields, signature, body)
}

/// Header flags: 0x1 no-reply-expected, 0x2 no-auto-start
/// (godbus FlagNoAutoStart, used by the resolved client
/// so a missing resolve1 name errors instead of activating
/// the service).
pub(crate) fn dbus_encode_message_with_flags(
    message_type: u8,
    flags: u8,
    serial: u32,
    fields: &[(u8, &str, DbusValue)],
    signature: &str,
    body: &[DbusValue],
) -> Vec<u8> {
    let mut header_fields = Vec::new();
    for (code, field_signature, value) in fields {
        header_fields.push(DbusValue::Struct(vec![
            DbusValue::Byte(*code),
            DbusValue::Variant(field_signature.to_string(), Box::new(value.clone())),
        ]));
    }
    if !signature.is_empty() {
        header_fields.push(DbusValue::Struct(vec![
            DbusValue::Byte(8),
            DbusValue::Variant(
                "g".into(),
                Box::new(DbusValue::Signature(signature.to_string())),
            ),
        ]));
    }
    let mut writer = DbusWriter { buf: Vec::new() };
    writer.buf.push(b'l');
    writer.buf.push(message_type);
    writer.buf.push(flags);
    writer.buf.push(1); // protocol version
    writer.buf.extend_from_slice(&[0u8; 4]); // body length
    writer.buf.extend_from_slice(&serial.to_le_bytes());
    let header_array_ty = DbusType::Array(Box::new(DbusType::Struct(vec![
        DbusType::Byte,
        DbusType::Variant,
    ])));
    writer.write_value(&DbusValue::Array(header_fields), &header_array_ty);
    writer.align(8);
    let body_start = writer.buf.len();
    if let Some(types) = dbus_parse_signature(signature) {
        for (value, ty) in body.iter().zip(types.iter()) {
            writer.write_value(value, ty);
        }
    }
    let body_length = (writer.buf.len() - body_start) as u32;
    writer.buf[4..8].copy_from_slice(&body_length.to_le_bytes());
    writer.buf
}

/// Decode one message from the front of `buf`; returns
/// (message, consumed) or None when more data is needed.
pub(crate) fn dbus_decode_message(buf: &[u8]) -> Option<Result<(DbusMessage, usize), String>> {
    if buf.len() < 16 {
        return None;
    }
    let big_endian = match buf[0] {
        b'l' => false,
        b'B' => true,
        _ => return Some(Err("invalid endian flag".into())),
    };
    let read_u32 = |offset: usize| -> u32 {
        let bytes: [u8; 4] = buf[offset..offset + 4].try_into().unwrap();
        if big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        }
    };
    let body_length = read_u32(4) as usize;
    let serial = read_u32(8);
    let header_length = read_u32(12) as usize;
    let header_end = 16 + header_length;
    let body_start = header_end.div_ceil(8) * 8;
    let total = body_start + body_length;
    if buf.len() < total {
        return None;
    }
    let mut reader = DbusReader {
        buf,
        pos: 12,
        big_endian,
    };
    let header_array_ty = DbusType::Array(Box::new(DbusType::Struct(vec![
        DbusType::Byte,
        DbusType::Variant,
    ])));
    let fields = match reader.read_value(&header_array_ty) {
        Some(DbusValue::Array(fields)) => fields,
        _ => return Some(Err("invalid header fields".into())),
    };
    let mut message = DbusMessage {
        message_type: buf[1],
        serial,
        path: String::new(),
        interface: String::new(),
        member: String::new(),
        error_name: String::new(),
        reply_serial: 0,
        destination: String::new(),
        sender: String::new(),
        signature: String::new(),
        body: Vec::new(),
    };
    for field in fields {
        let DbusValue::Struct(parts) = field else {
            continue;
        };
        let (Some(DbusValue::Byte(code)), Some(DbusValue::Variant(_, value))) =
            (parts.first(), parts.get(1))
        else {
            continue;
        };
        let text = match &**value {
            DbusValue::Str(s) | DbusValue::ObjectPath(s) | DbusValue::Signature(s) => s.clone(),
            _ => String::new(),
        };
        match code {
            1 => message.path = text,
            2 => message.interface = text,
            3 => message.member = text,
            4 => message.error_name = text,
            5 => {
                if let DbusValue::Uint32(v) = **value {
                    message.reply_serial = v;
                }
            }
            6 => message.destination = text,
            7 => message.sender = text,
            8 => message.signature = text,
            _ => {}
        }
    }
    if !message.signature.is_empty() && body_length > 0 {
        let types = match dbus_parse_signature(&message.signature) {
            Some(types) => types,
            None => return Some(Err("invalid signature".into())),
        };
        // Body offsets are relative to the message start for
        // alignment; the reader position must start at
        // body_start in the full buffer.
        let mut body_reader = DbusReader {
            buf,
            pos: body_start,
            big_endian,
        };
        for ty in &types {
            match body_reader.read_value(ty) {
                Some(value) => message.body.push(value),
                None => return Some(Err("invalid body".into())),
            }
        }
    }
    Some(Ok((message, total)))
}
