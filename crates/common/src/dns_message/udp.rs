//! Size-limited delivery of a DNS response to a UDP client.
use super::{msg, CoreError, Message, TYPE_CNAME};
use std::collections::HashMap;

impl Message {
    /// The request determines the budget. Keep the full response for stream
    /// clients, callers sharing the exchange and subsequent cache hits.
    pub fn encode_udp_response(&self, request: &Message) -> Result<Vec<u8>, CoreError> {
        let limit = request
            .edns
            .as_ref()
            .map_or(512, |e| usize::from(e.udp_size.max(512)));
        let plain = self.try_encode()?;
        if plain.len() <= limit {
            return Ok(plain);
        }

        // The regular encoder emits expanded names and puts OPT last. Reuse
        // that layout for all fixed fields and opaque RDATA.
        let mut packet = Packet {
            bytes: plain[..12].to_vec(),
            suffixes: HashMap::new(),
        };
        packet.bytes[4..12].fill(0);
        let mut input = &plain[12..];
        for _ in &self.questions {
            packet.name(&mut input)?;
            packet.bytes.extend_from_slice(take(&mut input, 4)?);
            if packet.bytes.len() > limit {
                packet.bytes.truncate(12);
                packet.bytes[2] |= 0x02;
                return Ok(packet.bytes);
            }
        }
        packet.bytes[4..6].copy_from_slice(&plain[4..6]);

        let mut tc = false;
        let mut opt = &[][..];
        if let Some(edns) = &self.edns {
            let len = 11 + edns.options.iter().map(|(_, v)| 4 + v.len()).sum::<usize>();
            if packet.bytes.len() + len <= limit {
                opt = &plain[plain.len() - len..];
            } else {
                tc = true;
            }
        }
        let mut counts = [0u16; 3];
        'sections: for (section, records) in [&self.answers, &self.authority, &self.additional]
            .into_iter()
            .enumerate()
        {
            for rr in records {
                let start = packet.bytes.len();
                packet.name(&mut input)?;
                packet.bytes.extend_from_slice(take(&mut input, 10)?);
                let data_start = packet.bytes.len();
                let mut data = take(&mut input, rr.rdata.len())?;
                // Only compress RDATA names whose RR format permits pointers.
                match rr.rtype {
                    2 | TYPE_CNAME | 12 => packet.name(&mut data)?,
                    15 => {
                        packet.bytes.extend_from_slice(take(&mut data, 2)?);
                        packet.name(&mut data)?;
                    }
                    6 => {
                        packet.name(&mut data)?;
                        packet.name(&mut data)?;
                    }
                    _ => {}
                }
                packet.bytes.extend_from_slice(data);
                if packet.bytes.len() + opt.len() > limit {
                    packet.bytes.truncate(start);
                    tc = true;
                    break 'sections;
                }
                let size = (packet.bytes.len() - data_start) as u16;
                packet.bytes[data_start - 2..data_start].copy_from_slice(&size.to_be_bytes());
                counts[section] += 1;
            }
        }
        if tc {
            packet.bytes[2] |= 0x02;
        }
        if !opt.is_empty() {
            packet.bytes.extend_from_slice(opt);
            counts[2] += 1;
        }
        for (index, count) in counts.into_iter().enumerate() {
            let offset = 6 + 2 * index;
            packet.bytes[offset..offset + 2].copy_from_slice(&count.to_be_bytes());
        }
        Ok(packet.bytes)
    }
}

fn take<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], CoreError> {
    let (head, tail) = cursor
        .split_at_checked(len)
        .ok_or_else(|| msg("dns: incomplete response field"))?;
    *cursor = tail;
    Ok(head)
}

struct Packet<'a> {
    bytes: Vec<u8>,
    // Expanded suffix -> (backward pointer, pointer depth).
    suffixes: HashMap<&'a [u8], (u16, u8)>,
}

impl<'a> Packet<'a> {
    fn name(&mut self, input: &mut &'a [u8]) -> Result<(), CoreError> {
        let source = *input;
        loop {
            let len = take(input, 1)?[0] as usize;
            if len == 0 {
                break;
            }
            if len > 63 || source.len() - input.len() + len >= 255 {
                return Err(msg("dns: invalid expanded name"));
            }
            take(input, len)?;
        }
        let name = &source[..source.len() - input.len()];
        let start = self.bytes.len();
        let mut prefix = 0;
        let mut depth = 0;
        while name[prefix] != 0 {
            if let Some(&(offset, jumps)) = self.suffixes.get(&name[prefix..]) {
                depth = jumps + 1;
                self.bytes.extend_from_slice(&name[..prefix]);
                self.bytes
                    .extend_from_slice(&(0xc000 | offset).to_be_bytes());
                break;
            }
            prefix += 1 + name[prefix] as usize;
        }
        if depth == 0 {
            self.bytes.extend_from_slice(name);
        }
        // Pointers have 14 offset bits. Match decode_name's 16-hop bound.
        let mut pos = 0;
        while depth < 16 && pos < prefix && start + pos < 0x4000 {
            self.suffixes
                .insert(&name[pos..], ((start + pos) as u16, depth));
            pos += 1 + name[pos] as usize;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_message::{Edns, Record, TYPE_A};
    use std::net::Ipv4Addr;

    fn address(name: &str) -> Record {
        Record::a(name, 30, Ipv4Addr::new(192, 0, 2, 1))
    }

    #[test]
    fn dns_udp_reserves_opt_preserves_flags_and_counts_whole_sections() {
        let query = Message::query(7, "a.test", TYPE_A);
        let mut reply = query.response_to(0);
        reply.flags |= 0x0020;
        reply.edns = Some(Edns {
            udp_size: 4096,
            flags: 0x8000,
            options: vec![(15, vec![0, 1])],
            ..Default::default()
        });
        reply.answers = vec![address("a.test"); 27];
        reply.authority.push(address("a.test"));
        reply.additional = vec![address("a.test"); 10];
        let wire = reply.encode_udp_response(&query).unwrap();
        assert!(wire.len() <= 512);
        let actual = Message::decode(&wire).unwrap();
        assert_eq!(actual.flags, reply.flags | 0x0200);
        assert_eq!(actual.answers.len(), 27);
        assert_eq!(actual.authority.len(), 1);
        assert_eq!(actual.additional.len(), 1);
        let opt = actual.edns.unwrap();
        assert_eq!(opt.options, vec![(15, vec![0, 1])]);
        assert_eq!(opt.flags, 0x8000);
        assert_eq!(reply.additional.len(), 10);
    }

    #[test]
    fn dns_udp_compressed_rdata_and_full_stream_do_not_interfere() {
        let query = Message::query(8, "alias.example.test", TYPE_A);
        let mut reply = query.response_to(0);
        reply.answers.push(Record::cname(
            "alias.example.test",
            60,
            "target.example.test",
        ));
        reply
            .answers
            .extend(vec![address("target.example.test"); 26]);
        let original = reply.encode();
        assert!(original.len() > 512);
        let wire = reply.encode_udp_response(&query).unwrap();
        assert!(wire.len() <= 512);
        let actual = Message::decode(&wire).unwrap();
        assert_eq!(actual.flags, reply.flags);
        assert_eq!(actual.encode(), original);
        assert_eq!(reply.encode(), original);
        let mut large = query.clone();
        large.edns = Some(Edns {
            udp_size: 4096,
            ..Default::default()
        });
        assert_eq!(reply.encode_udp_response(&large).unwrap(), original);
    }

    #[test]
    fn dns_udp_never_splits_large_opaque_data_or_reuses_a_discarded_name() {
        let query = Message::query(9, "a.test", TYPE_A);
        let mut reply = query.response_to(0);
        let mut rr = address("oversize.test");
        rr.rtype = 16;
        rr.rdata = vec![0; 600];
        reply.answers.push(rr);
        reply.authority.push(address("oversize.test"));
        reply.additional.push(address("oversize.test"));
        let actual = Message::decode(&reply.encode_udp_response(&query).unwrap()).unwrap();
        assert!(
            actual.answers.is_empty()
                && actual.authority.is_empty()
                && actual.additional.is_empty()
        );
        assert_eq!(actual.flags, reply.flags | 0x0200);
        assert_eq!(actual.questions.len(), 1);
    }
}
