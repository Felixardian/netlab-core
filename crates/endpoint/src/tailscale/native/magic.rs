//! Local records are built from the current authorized view only.
use super::*;
use common::dns_message::try_encode_name;

const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;
const TTL: u32 = 600;

fn target(out: &mut Vec<u8>, name: &str) -> Option<()> {
    if name != "."
        && name
            .strip_suffix('.')
            .unwrap_or(name)
            .split('.')
            .any(|label| {
                label.is_empty()
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
    {
        return None;
    }
    try_encode_name(out, name).ok()
}

fn data(kind: u16, value: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match kind {
        PTR => target(&mut out, value)?,
        TXT => {
            // Tailcfg carries text, not a zone file. Keep exact bytes in one RR.
            if value.len() + value.len().div_ceil(255) > u16::MAX as usize {
                return None;
            }
            if value.is_empty() {
                out.push(0);
            }
            for chunk in value.as_bytes().chunks(255) {
                out.push(chunk.len() as u8);
                out.extend_from_slice(chunk);
            }
        }
        SRV => {
            let mut words = value.split_ascii_whitespace();
            for _ in 0..3 {
                let field = words.next()?;
                if !field.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                out.extend_from_slice(&field.parse::<u16>().ok()?.to_be_bytes());
            }
            target(&mut out, words.next()?)?;
            if words.next().is_some() {
                return None;
            }
        }
        _ => return None,
    }
    Some(out)
}

pub(super) fn magic_response(
    raw: &[u8],
    lookup: impl FnOnce(&str) -> Option<sdk::MagicAnswer>,
) -> Result<Vec<u8>, CoreError> {
    let query = Message::decode(raw)?;
    if query.questions.len() != 1 || query.flags & 0xf800 != 0 || query.questions[0].qclass != 1 {
        return Err(msg("invalid native MagicDNS question"));
    }
    let q = &query.questions[0];
    let mut reply = query.response_to(0);
    reply.flags = 0x8480 | (query.flags & 0x0100);
    let Some(answer) = lookup(&q.name) else {
        reply.flags |= 3;
        return reply.try_encode();
    };
    for ip in answer.ips {
        match (ip, q.qtype) {
            (IpAddr::V4(ip), TYPE_A) => reply.answers.push(Record::a(&q.name, TTL, ip)),
            (IpAddr::V6(ip), TYPE_AAAA) => reply.answers.push(Record::aaaa(&q.name, TTL, ip)),
            _ => {}
        }
    }
    for (ty, value) in answer.records {
        let kind = match ty.to_ascii_uppercase().as_str() {
            "PTR" => PTR,
            "SRV" => SRV,
            "TXT" => TXT,
            _ => continue,
        };
        if q.qtype != kind {
            continue;
        }
        let Some(rdata) = data(kind, &value) else {
            // Never return a partial RRset or pass malformed local data upstream.
            reply.answers.clear();
            reply.flags |= 2;
            break;
        };
        reply.answers.push(Record {
            name: q.name.clone(),
            rtype: kind,
            class: 1,
            ttl: TTL,
            rdata,
        });
    }
    let wire = reply.try_encode()?;
    if wire.len() > u16::MAX as usize {
        return Err(msg("native MagicDNS response too large"));
    }
    Ok(wire)
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::dns_message::decode_name;
    fn exchange(ty: &str, value: &str, kind: u16) -> Message {
        let q = Message::query(25, "_chat._tcp.Lab.test", kind);
        let raw = magic_response(&q.encode(), |_| {
            Some(sdk::MagicAnswer {
                ips: vec![],
                records: vec![(ty.into(), value.into())],
            })
        })
        .unwrap();
        let msg = Message::decode(&raw).unwrap();
        assert_eq!(msg.id, 25);
        assert_eq!(msg.flags & 0x8400, 0x8400);
        assert_eq!(msg.questions[0].name, q.questions[0].name);
        msg
    }
    #[test]
    fn wire_records_and_negative_types() {
        let srv = exchange("sRv", "1 20 443 n1.Lab.test.", SRV);
        let rr = &srv.answers[0];
        assert_eq!(&rr.rdata[..6], &[0, 1, 0, 20, 1, 187]);
        assert_eq!(decode_name(&rr.rdata, 6).unwrap().0, "n1.Lab.test");
        assert_eq!(exchange("SRV", "0 0 0 .", SRV).answers[0].rdata, vec![0; 7]);
        let ptr = exchange("PTR", "n1.lab.test.", PTR);
        assert_eq!(
            decode_name(&ptr.answers[0].rdata, 0).unwrap().0,
            "n1.lab.test"
        );
        let text = exchange("TXT", &"é".repeat(128), TXT);
        let bytes = &text.answers[0].rdata;
        assert_eq!((bytes[0], bytes[256], bytes.len()), (255, 1, 258));
        assert_eq!(exchange("TXT", "", TXT).answers[0].rdata, [0]);
        let nodata = exchange("TXT", "x", PTR);
        assert_eq!((nodata.rcode(), nodata.answers.len()), (0, 0));
        for bad in [
            "1 2 65536 host",
            "1 2 -1 host",
            "1 2 3",
            "1 2 3 host extra",
            "1 2 3 a..b",
        ] {
            assert_eq!(exchange("SRV", bad, SRV).rcode(), 2);
        }
        assert_eq!(exchange("PTR", "", PTR).rcode(), 2);
    }
}
