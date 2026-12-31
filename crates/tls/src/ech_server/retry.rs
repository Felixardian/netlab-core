//! One TCP key-share retry (RFC 8446 §§4.1.4, 4.4.1, RFC 9849 §7).
use super::*;

fn check_second(
    first: &HelloParts,
    second: &HelloParts,
    requested: u16,
) -> Result<(), FlightError> {
    // No PSK resumption, 0-RTT or cookies are issued here. Binders,
    // padding and the ECH encoding may change. The effective inner
    // extensions, including SNI, ALPN and groups, stay bound to CH1.
    fn stable(h: &HelloParts) -> impl Iterator<Item = (u16, &[u8])> {
        h.extensions
            .iter()
            .filter(|e| !matches!(e.ext_type, 21 | 41 | 42 | 51 | EXT_ECH))
            .map(|e| (e.ext_type, e.data.as_slice()))
    }
    let shares = hello_key_shares(second)?;
    if first.random != second.random
        || first.session_id != second.session_id
        || first.cipher_suites != second.cipher_suites
        || !stable(first).eq(stable(second))
        || ext_data(second, 42).is_some()
        || ext_data(second, 44).is_some()
        || ext_data(first, EXT_ECH).is_some() != ext_data(second, EXT_ECH).is_some()
        || shares.len() != 1
        || shares[0].0 != requested
    {
        return Err(FlightError::new(47, "tls: invalid second ClientHello"));
    }
    Ok(())
}

async fn second_message(stream: &mut BoxStream) -> Result<Vec<u8>, FlightError> {
    let mut message = Vec::new();
    let mut allow_ccs = true;
    loop {
        let (kind, body) = read_record(stream).await?;
        if kind == CHANGE_CIPHER_SPEC && body == [1] && message.is_empty() && allow_ccs {
            allow_ccs = false;
            continue;
        }
        if kind != HANDSHAKE || body.is_empty() || body.len() > 16384 {
            return Err(FlightError::new(10, "tls: expected second ClientHello"));
        }
        message.extend(body);
        if message.len() < 4 {
            continue;
        }
        let length = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize + 4;
        if message[0] != 1 || length > 256 * 1024 || message.len() > length {
            return Err(FlightError::new(50, "tls: invalid retry frame"));
        }
        if message.len() == length {
            return Ok(message);
        }
    }
}

pub(super) async fn negotiate(
    stream: &mut BoxStream,
    tls: &common::InboundTlsOptions,
    first_message: Vec<u8>,
    first: HelloParts,
    mode: &ServerMode,
    mut context: Option<EchContext>,
) -> Result<(Vec<u8>, HelloParts, bool), FlightError> {
    let groups = server_groups(tls);
    let shares = hello_key_shares(&first)?;
    if shares.iter().any(|(g, _)| groups.contains(g)) {
        return Ok((first_message, first, false));
    }
    if !hello_u16_list(&first, 43)?.contains(&0x0304)
        || first.session_id.len() > 32
        || ext_data(&first, 44).is_some()
    {
        return Err(FlightError::new(
            47,
            "tls: invalid initial ClientHello for retry",
        ));
    }
    let advertised = hello_u16_list(&first, 10)?;
    let group = groups
        .into_iter()
        .find(|g| advertised.contains(g))
        .ok_or_else(|| FlightError::new(40, "tls: no common group for retry"))?;
    let (suite, id) = server_suite(tls, &first)?;
    let accepted = matches!(mode, ServerMode::EchAccepted);
    if accepted != context.is_some() {
        return Err(FlightError::new(80, "tls ech: missing retry state"));
    }
    let hash = suite.hash(&first_message);
    let mut log = vec![254, 0, 0, hash.len() as u8];
    log.extend(hash);
    let mut exts = vec![0, 43, 0, 2, 3, 4, 0, 51, 0, 2];
    exts.extend(group.to_be_bytes());
    if accepted {
        exts.extend(EXT_ECH.to_be_bytes());
        exts.extend([0, 8]);
        exts.extend([0; 8]);
    }
    let mut hrr = vec![2, 0, 0, 0, 3, 3];
    hrr.extend(crate::tls13::HRR_RANDOM);
    hrr.push(first.session_id.len() as u8);
    hrr.extend(&first.session_id);
    hrr.extend(id.to_be_bytes());
    hrr.push(0);
    hrr.extend((exts.len() as u16).to_be_bytes());
    hrr.extend(exts);
    hrr[3] = (hrr.len() - 4) as u8;
    if accepted {
        let secret = suite.hkdf_extract(&vec![0; suite.hash_len()], &first.random);
        let digest = suite.hash(&[log.as_slice(), hrr.as_slice()].concat());
        let signal = suite.expand_label(&secret, "hrr ech accept confirmation", &digest, 8);
        let at = hrr.len() - 8;
        hrr[at..].copy_from_slice(&signal);
    }
    let mut records = record_header(HANDSHAKE, hrr.len()).to_vec();
    records.extend(&hrr);
    records.extend([CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]);
    stream
        .write_all(&records)
        .await
        .map_err(|_| FlightError::new(80, "tls: retry write failed"))?;
    stream
        .flush()
        .await
        .map_err(|_| FlightError::new(80, "tls: retry flush failed"))?;
    log.extend(hrr);
    let raw = second_message(stream).await?;
    let outer = parse_hello_body(&raw[4..])?;
    if raw.get(4..6) != Some(&[3, 3]) || outer.session_id != first.session_id {
        return Err(FlightError::new(
            47,
            "tls: retry version or session changed",
        ));
    }
    let (second_message, second) = if let Some(ctx) = context.as_mut() {
        decrypt_with_context(&raw, &outer, &[], Some(ctx), &mut None)?
            .ok_or_else(|| FlightError::new(47, "tls ech: missing retry payload"))?
    } else {
        (raw, outer)
    };
    check_second(&first, &second, group)?;
    log.extend(second_message);
    Ok((log, second, true))
}

#[test]
fn batch135_reject_changed_second_hello() {
    fn parts(group: u16) -> HelloParts {
        let mut data = vec![0, 5];
        data.extend(group.to_be_bytes());
        data.extend([0, 1, 1]);
        HelloParts {
            random: [7; 32],
            session_id: vec![9],
            cipher_suites: vec![0x1301],
            extensions: vec![Extension {
                ext_type: 51,
                data,
                raw: vec![],
            }],
        }
    }
    let first = parts(29);
    let mut second = parts(23);
    check_second(&first, &second, 23).unwrap();
    assert!(check_second(&first, &second, 24).is_err());
    second.random[0] ^= 1;
    assert!(check_second(&first, &second, 23).is_err());
    let mut changed = parts(23);
    changed.extensions.push(Extension {
        ext_type: 16,
        data: vec![0, 3, 2, 104, 50],
        raw: vec![],
    });
    assert!(check_second(&first, &changed, 23).is_err());
    assert!(check_second(&first, &parts(29), 23).is_err());
}
