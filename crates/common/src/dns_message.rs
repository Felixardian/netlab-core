//! DNS wire message codec (miekg/dns semantics).
//! Sunk from dns (Builder convergence B9): service
//! resolved/derp/clash surfaces encode/decode messages
//! without depending on the dns domain; dns re-exports
//! the old paths.

use crate::{msg, CoreError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

mod udp;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_CNAME: u16 = 5;

#[derive(Debug, Clone)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl Record {
    pub fn ip(&self) -> Option<IpAddr> {
        match self.rtype {
            TYPE_A if self.rdata.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(
                self.rdata[0],
                self.rdata[1],
                self.rdata[2],
                self.rdata[3],
            ))),
            TYPE_AAAA if self.rdata.len() == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&self.rdata);
                Some(IpAddr::V6(Ipv6Addr::from(b)))
            }
            _ => None,
        }
    }
    pub fn a(name: &str, ttl: u32, ip: Ipv4Addr) -> Self {
        Self {
            name: name.into(),
            rtype: TYPE_A,
            class: 1,
            ttl,
            rdata: ip.octets().to_vec(),
        }
    }
    pub fn aaaa(name: &str, ttl: u32, ip: Ipv6Addr) -> Self {
        Self {
            name: name.into(),
            rtype: TYPE_AAAA,
            class: 1,
            ttl,
            rdata: ip.octets().to_vec(),
        }
    }
    pub fn cname(name: &str, ttl: u32, target: &str) -> Self {
        let mut rdata = Vec::new();
        encode_name(&mut rdata, target);
        Self {
            name: name.into(),
            rtype: TYPE_CNAME,
            class: 1,
            ttl,
            rdata,
        }
    }
    /// CNAME target, when this record is a CNAME. Decode
    /// normalizes compressed targets to plain labels, so the
    /// rdata is a self-contained name.
    pub fn cname_target(&self) -> Option<String> {
        if self.rtype != TYPE_CNAME {
            return None;
        }
        decode_name(&self.rdata, 0)
            .ok()
            .map(|(target, _)| target)
            .filter(|target| !target.is_empty())
    }
}

/// EDNS OPT subset (RFC 6891): udp size, extended rcode
/// (TTL top byte), version, flags (DO bit etc.), options
/// (ECS = 8).
#[derive(Debug, Clone, Default)]
pub struct Edns {
    pub udp_size: u16,
    pub extended_rcode: u8,
    pub version: u8,
    pub flags: u16,
    pub options: Vec<(u16, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
    pub edns: Option<Edns>,
}

impl Message {
    pub fn query(id: u16, name: &str, qtype: u16) -> Self {
        Self {
            id,
            flags: 0x0100, // RD
            questions: vec![Question {
                name: name.trim_end_matches('.').into(),
                qtype,
                qclass: 1,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
    }
    pub fn response_to(&self, rcode: u16) -> Self {
        Self {
            id: self.id,
            flags: 0x8180 | (rcode & 0x000f),
            questions: self.questions.clone(),
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            // Rcodes above 0xF ride the EDNS extended-rcode
            // byte when the query carried OPT (miekg/dns pack);
            // callers downgrade instead when it did not
            // (dns/router.go dnsRejectResponse).
            edns: self.edns.as_ref().map(|e| Edns {
                udp_size: e.udp_size.max(512),
                extended_rcode: (rcode >> 4) as u8,
                version: 0,
                flags: e.flags & 0x8000,
                options: Vec::new(),
            }),
        }
    }
    pub fn rcode(&self) -> u16 {
        let extended = self
            .edns
            .as_ref()
            .map_or(0, |e| u16::from(e.extended_rcode) << 4);
        extended | (self.flags & 0x000f)
    }
    pub fn encode(&self) -> Vec<u8> {
        self.try_encode().unwrap_or_default()
    }
    /// 160: fallible encode — section counts, rdata and
    /// EDNS option lengths must fit u16 fields.
    pub fn try_encode(&self) -> Result<Vec<u8>, CoreError> {
        for n in [
            self.questions.len(),
            self.answers.len(),
            self.authority.len(),
            self.additional.len() + usize::from(self.edns.is_some()),
        ] {
            if n > 65535 {
                return Err(msg("dns: section count too large"));
            }
        }
        for rr in self
            .answers
            .iter()
            .chain(&self.authority)
            .chain(&self.additional)
        {
            if rr.rdata.len() > 65535 {
                return Err(msg("dns: rdata too large"));
            }
        }
        if let Some(edns) = &self.edns {
            let options_len: usize = edns.options.iter().map(|(_, v)| 4 + v.len()).sum();
            if options_len > 65535 || edns.options.iter().any(|(_, v)| v.len() > 65535) {
                return Err(msg("dns: edns options too large"));
            }
        }
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        for n in [
            self.questions.len(),
            self.answers.len(),
            self.authority.len(),
            self.additional.len() + usize::from(self.edns.is_some()),
        ] {
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        for q in &self.questions {
            encode_name(&mut out, &q.name);
            out.extend_from_slice(&q.qtype.to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for rr in self
            .answers
            .iter()
            .chain(&self.authority)
            .chain(&self.additional)
        {
            encode_name(&mut out, &rr.name);
            out.extend_from_slice(&rr.rtype.to_be_bytes());
            out.extend_from_slice(&rr.class.to_be_bytes());
            out.extend_from_slice(&rr.ttl.to_be_bytes());
            out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rr.rdata);
        }
        if let Some(edns) = &self.edns {
            out.push(0); // root name
            out.extend_from_slice(&41u16.to_be_bytes()); // OPT
            out.extend_from_slice(&edns.udp_size.max(512).to_be_bytes());
            let ttl = ((edns.extended_rcode as u32) << 24)
                | ((edns.version as u32) << 16)
                | edns.flags as u32;
            out.extend_from_slice(&ttl.to_be_bytes());
            let options_len: usize = edns.options.iter().map(|(_, v)| 4 + v.len()).sum();
            out.extend_from_slice(&(options_len as u16).to_be_bytes());
            for (code, value) in &edns.options {
                out.extend_from_slice(&code.to_be_bytes());
                out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                out.extend_from_slice(value);
            }
        }
        Ok(out)
    }
    pub fn decode(buf: &[u8]) -> Result<Self, CoreError> {
        // 141b: DNS message wire cap (u16 length framing).
        if buf.len() > 65535 {
            return Err(msg("dns: message too large"));
        }
        if buf.len() < 12 {
            return Err(msg("dns: message too short"));
        }
        let u16at = |i: usize| u16::from_be_bytes([buf[i], buf[i + 1]]);
        let (qd, an, ns, ar) = (
            u16at(4) as usize,
            u16at(6) as usize,
            u16at(8) as usize,
            u16at(10) as usize,
        );
        let mut pos = 12;
        let mut questions = Vec::new();
        for _ in 0..qd {
            let (name, next) = decode_name(buf, pos)?;
            pos = next;
            if pos + 4 > buf.len() {
                return Err(msg("dns: truncated question"));
            }
            questions.push(Question {
                name,
                qtype: u16at(pos),
                qclass: u16at(pos + 2),
            });
            pos += 4;
        }
        let mut sections = Vec::new();
        for count in [an, ns, ar] {
            let mut records = Vec::new();
            for _ in 0..count {
                let (name, next) = decode_name(buf, pos)?;
                pos = next;
                if pos + 10 > buf.len() {
                    return Err(msg("dns: truncated record"));
                }
                let (rtype, class) = (u16at(pos), u16at(pos + 2));
                let ttl =
                    u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
                let rdlen = u16at(pos + 8) as usize;
                pos += 10;
                if pos + rdlen > buf.len() {
                    return Err(msg("dns: truncated rdata"));
                }
                let mut rdata = buf[pos..pos + rdlen].to_vec();
                if matches!(rtype, TYPE_CNAME | 2 | 12) {
                    // Normalize compressed name target (CNAME/NS/
                    // PTR) to plain labels. 146: the name (or
                    // its compression pointer) must fit exactly
                    // inside RDLENGTH; pointer target may live
                    // elsewhere in the message.
                    let (target, next) = decode_name(buf, pos)?;
                    if next != pos + rdlen {
                        return Err(msg("dns: rdata name exceeds rdlength"));
                    }
                    let mut enc = Vec::new();
                    encode_name(&mut enc, &target);
                    rdata = enc;
                } else if rtype == 15 {
                    // 149 MX: preference + exchange name,
                    // normalized, bounded by RDLENGTH.
                    if rdlen < 3 {
                        return Err(msg("dns: truncated mx rdata"));
                    }
                    let (target, next) = decode_name(buf, pos + 2)?;
                    if next != pos + rdlen {
                        return Err(msg("dns: mx exchange exceeds rdlength"));
                    }
                    let mut enc = rdata[..2].to_vec();
                    encode_name(&mut enc, &target);
                    rdata = enc;
                } else if rtype == 6 {
                    // 149 SOA: mname + rname + 20-byte tail.
                    let (mname, next) = decode_name(buf, pos)?;
                    if next > pos + rdlen {
                        return Err(msg("dns: soa mname exceeds rdlength"));
                    }
                    let (rname, next2) = decode_name(buf, next)?;
                    if next2 + 20 != pos + rdlen {
                        return Err(msg("dns: soa rdata length mismatch"));
                    }
                    let mut enc = Vec::new();
                    encode_name(&mut enc, &mname);
                    encode_name(&mut enc, &rname);
                    enc.extend_from_slice(&buf[next2..pos + rdlen]);
                    rdata = enc;
                } else if matches!(rtype, 64 | 65) {
                    // 150/151 SVCB/HTTPS strict validation.
                    validate_svcb_rdata(&rdata)?;
                } else if rtype == 33 {
                    // SRV target after priority/weight/port.
                    if rdlen < 7 {
                        return Err(msg("dns: truncated srv rdata"));
                    }
                    let (target, next) = decode_name(buf, pos + 6)?;
                    if next != pos + rdlen {
                        return Err(msg("dns: srv target exceeds rdlength"));
                    }
                    let mut enc = rdata[..6].to_vec();
                    encode_name(&mut enc, &target);
                    rdata = enc;
                }
                records.push(Record {
                    name,
                    rtype,
                    class,
                    ttl,
                    rdata,
                });
                pos += rdlen;
            }
            sections.push(records);
        }
        let mut it = sections.into_iter();
        let answers = it.next().unwrap();
        let authority = it.next().unwrap();
        // 147: OPT only in Additional, root name, unique.
        if answers.iter().chain(&authority).any(|rr| rr.rtype == 41) {
            return Err(msg("dns: OPT record outside additional section"));
        }
        let additional = it.next().unwrap();
        let mut edns = None;
        let mut kept = Vec::with_capacity(additional.len());
        for rr in additional {
            if rr.rtype == 41 {
                if edns.is_some() {
                    return Err(msg("dns: duplicate OPT record"));
                }
                if !rr.name.is_empty() {
                    return Err(msg("dns: OPT record name must be root"));
                }
                // 145: truncated OPT option fails the whole
                // message instead of silently dropping options.
                let mut options = Vec::new();
                let mut pos = 0;
                while pos < rr.rdata.len() {
                    if pos + 4 > rr.rdata.len() {
                        return Err(msg("dns: truncated edns option"));
                    }
                    let code = u16::from_be_bytes([rr.rdata[pos], rr.rdata[pos + 1]]);
                    let len = u16::from_be_bytes([rr.rdata[pos + 2], rr.rdata[pos + 3]]) as usize;
                    pos += 4;
                    if pos + len > rr.rdata.len() {
                        return Err(msg("dns: truncated edns option value"));
                    }
                    options.push((code, rr.rdata[pos..pos + len].to_vec()));
                    pos += len;
                }
                edns = Some(Edns {
                    udp_size: rr.class,
                    extended_rcode: (rr.ttl >> 24) as u8,
                    version: (rr.ttl >> 16) as u8,
                    flags: (rr.ttl & 0xffff) as u16,
                    options,
                });
            } else {
                kept.push(rr);
            }
        }
        let additional = kept;
        Ok(Self {
            id: u16at(0),
            flags: u16at(2),
            questions,
            answers,
            authority,
            additional,
            edns,
        })
    }
}

/// 150/151: SVCB/HTTPS rdata validation (RFC 9460):
/// priority + uncompressed target, SvcParams in strictly
/// increasing key order (duplicates rejected), known-key
/// value formats, mandatory references present keys.
pub fn validate_svcb_rdata(rdata: &[u8]) -> Result<(), CoreError> {
    if rdata.len() < 3 {
        return Err(msg("dns: truncated svcb rdata"));
    }
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    // Target must not use compression.
    let mut scan = 2;
    loop {
        if scan >= rdata.len() {
            return Err(msg("dns: truncated svcb target"));
        }
        let len = rdata[scan] as usize;
        if len == 0 {
            scan += 1;
            break;
        }
        if len & 0xc0 != 0 || len > 63 || scan + 1 + len > rdata.len() {
            return Err(msg("dns: invalid svcb target"));
        }
        scan += 1 + len;
    }
    if priority == 0 {
        // AliasMode: no params, target must not be root.
        if scan != rdata.len() {
            return Err(msg("dns: svcb alias mode with params"));
        }
        if scan == 3 {
            return Err(msg("dns: svcb alias target is root"));
        }
        return Ok(());
    }
    let mut pos = scan;
    let mut keys: Vec<u16> = Vec::new();
    let mut mandatory: Vec<u16> = Vec::new();
    while pos < rdata.len() {
        if pos + 4 > rdata.len() {
            return Err(msg("dns: truncated svcb param"));
        }
        let key = u16::from_be_bytes([rdata[pos], rdata[pos + 1]]);
        let len = u16::from_be_bytes([rdata[pos + 2], rdata[pos + 3]]) as usize;
        pos += 4;
        if pos + len > rdata.len() {
            return Err(msg("dns: truncated svcb param value"));
        }
        let value = &rdata[pos..pos + len];
        if keys.last().is_some_and(|last| key <= *last) {
            return Err(msg("dns: svcb param keys not increasing"));
        }
        match key {
            0 => {
                if len == 0 || !len.is_multiple_of(2) {
                    return Err(msg("dns: svcb mandatory malformed"));
                }
                for pair in value.as_chunks::<2>().0 {
                    let referenced = u16::from_be_bytes([pair[0], pair[1]]);
                    if referenced == 0 {
                        return Err(msg("dns: svcb mandatory references itself"));
                    }
                    mandatory.push(referenced);
                }
            }
            1 => {
                // alpn: length-prefixed ids, exact, non-empty.
                if len == 0 {
                    return Err(msg("dns: svcb alpn empty"));
                }
                let mut i = 0;
                while i < value.len() {
                    let id_len = value[i] as usize;
                    if id_len == 0 || i + 1 + id_len > value.len() {
                        return Err(msg("dns: svcb alpn malformed"));
                    }
                    i += 1 + id_len;
                }
            }
            2 | 8 => {
                if len != 0 {
                    return Err(msg("dns: svcb flag param must be empty"));
                }
            }
            3 => {
                if len != 2 {
                    return Err(msg("dns: svcb port malformed"));
                }
            }
            4 => {
                if len == 0 || !len.is_multiple_of(4) {
                    return Err(msg("dns: svcb ipv4hint malformed"));
                }
            }
            5 | 7 => {
                if len == 0 {
                    return Err(msg("dns: svcb param value empty"));
                }
            }
            6 => {
                if len == 0 || !len.is_multiple_of(16) {
                    return Err(msg("dns: svcb ipv6hint malformed"));
                }
            }
            9 if len == 0 || !len.is_multiple_of(2) => {
                return Err(msg("dns: svcb tls-supported-groups malformed"));
            }
            _ => {}
        }
        keys.push(key);
        pos += len;
    }
    for referenced in mandatory {
        if !keys.contains(&referenced) {
            return Err(msg("dns: svcb mandatory key not present"));
        }
    }
    Ok(())
}

/// 148: fallible name encoding — label <= 63 bytes, total
/// wire length (incl. root terminator) <= 255.
pub fn try_encode_name(out: &mut Vec<u8>, name: &str) -> Result<(), CoreError> {
    let mut wire_len = 1usize;
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            return Err(msg("dns: label too long"));
        }
        wire_len += 1 + label.len();
        if wire_len > 255 {
            return Err(msg("dns: name too long"));
        }
    }
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

pub fn encode_name(out: &mut Vec<u8>, name: &str) {
    // Infallible legacy path: invalid names degrade to root
    // rather than emitting a malformed label length byte.
    if try_encode_name(out, name).is_err() {
        out.push(0);
    }
}

pub fn decode_name(buf: &[u8], mut pos: usize) -> Result<(String, usize), CoreError> {
    let mut labels = Vec::new();
    let mut next = None;
    let mut jumps = 0;
    let mut wire_len = 1usize; // root terminator
    loop {
        if pos >= buf.len() {
            return Err(msg("dns: name out of bounds"));
        }
        let len = buf[pos] as usize;
        if len == 0 {
            if next.is_none() {
                next = Some(pos + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= buf.len() {
                return Err(msg("dns: truncated pointer"));
            }
            let ptr = ((len & 0x3f) << 8) | buf[pos + 1] as usize;
            // 144: compression pointers must point backwards
            // to a prior occurrence (RFC 1035 §4.1.4).
            if ptr >= pos {
                return Err(msg("dns: compression pointer not backward"));
            }
            if next.is_none() {
                next = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            if jumps > 16 {
                return Err(msg("dns: compression loop"));
            }
            continue;
        }
        // 144: 01/10 top bits are reserved label formats;
        // plain labels are at most 63 bytes.
        if len & 0xc0 != 0 || len > 63 {
            return Err(msg("dns: reserved label format"));
        }
        if pos + 1 + len > buf.len() {
            return Err(msg("dns: label out of bounds"));
        }
        wire_len += 1 + len;
        if wire_len > 255 {
            return Err(msg("dns: name too long"));
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
    Ok((labels.join("."), next.unwrap()))
}
