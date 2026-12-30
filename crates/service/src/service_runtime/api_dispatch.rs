// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) async fn api_dispatch(
    engine: &Arc<ServiceManager>,
    method: &str,
    request: &[u8],
) -> (i32, String, Vec<u8>) {
    use proto_wire as pw;
    match method {
        // daemon.StartedService/GetVersion -> Version{version=1,
        // apiVersion=2}; daemon.APIVersion is 7.
        "GetVersion" => {
            let mut out = Vec::new();
            pw::string(&mut out, 1, env!("CARGO_PKG_VERSION"));
            pw::int32(&mut out, 2, 7);
            (GRPC_OK, String::new(), out)
        }
        "GetDefaultLogLevel" => {
            // LogLevel enum: PANIC0 FATAL1 ERROR2 WARN3 INFO4 DEBUG5 TRACE6
            let level = match engine.logger().level() {
                LogLevel::Panic => 0,
                LogLevel::Fatal => 1,
                LogLevel::Error => 2,
                LogLevel::Warn => 3,
                LogLevel::Info => 4,
                LogLevel::Debug => 5,
                LogLevel::Trace => 6,
            };
            let mut out = Vec::new();
            pw::int32(&mut out, 1, level);
            (GRPC_OK, String::new(), out)
        }
        "ClearLogs" => {
            engine.logger().clear();
            (GRPC_OK, String::new(), Vec::new())
        }
        "GetClashModeStatus" => {
            let mut out = Vec::new();
            for mode in engine.clash_mode_list() {
                pw::string(&mut out, 1, &mode);
            }
            pw::string(&mut out, 2, &engine.clash_mode());
            (GRPC_OK, String::new(), out)
        }
        "SetClashMode" => {
            // ClashMode{mode=3}
            let mut reader = pw::Reader::new(request);
            if let Some(mode) = reader.string_field(3) {
                engine.set_clash_mode(&mode);
            }
            (GRPC_OK, String::new(), Vec::new())
        }
        "SelectOutbound" => {
            // SelectOutboundRequest{groupTag=1, outboundTag=2}
            let mut group = String::new();
            let mut member = String::new();
            let mut reader = pw::Reader::new(request);
            while let Some((field, _, value)) = reader.next_field() {
                if let pw::FieldValue::Bytes(bytes) = value {
                    match field {
                        1 => group = String::from_utf8_lossy(bytes).into_owned(),
                        2 => member = String::from_utf8_lossy(bytes).into_owned(),
                        _ => {}
                    }
                }
            }
            match engine.host().select(&group, &member) {
                Ok(()) => (GRPC_OK, String::new(), Vec::new()),
                Err(e) => (GRPC_INVALID_ARGUMENT, e.to_string(), Vec::new()),
            }
        }
        "URLTest" => {
            let mut reader = pw::Reader::new(request);
            let tag = reader.string_field(1).unwrap_or_default();
            match engine.host().urltest_check(&tag).await {
                Ok(_) => (GRPC_OK, String::new(), Vec::new()),
                Err(e) => (GRPC_INVALID_ARGUMENT, e.to_string(), Vec::new()),
            }
        }
        "SetGroupExpand" => {
            // SetGroupExpandRequest{groupTag=1, isExpand=2};
            // persisted to cache_file group_expand bucket.
            let mut group = String::new();
            let mut expand = false;
            let mut reader = pw::Reader::new(request);
            while let Some((field, _, value)) = reader.next_field() {
                match (field, value) {
                    (1, pw::FieldValue::Bytes(bytes)) => {
                        group = String::from_utf8_lossy(bytes).into_owned()
                    }
                    (2, pw::FieldValue::Varint(v)) => expand = v != 0,
                    _ => {}
                }
            }
            engine.store_group_expand(&group, expand);
            api_group_expand_map().lock().unwrap().insert(
                (engine.as_ref() as *const ServiceManager as usize, group),
                expand,
            );
            (GRPC_OK, String::new(), Vec::new())
        }
        "CloseConnection" => {
            let mut reader = pw::Reader::new(request);
            let id = reader.string_field(1).unwrap_or_default();
            engine.host().close_connection(&id);
            (GRPC_OK, String::new(), Vec::new())
        }
        "CloseAllConnections" => {
            engine.host().close_all_connections();
            (GRPC_OK, String::new(), Vec::new())
        }
        "GetDeprecatedWarnings" => (GRPC_OK, String::new(), Vec::new()),
        "GetStartedAt" => {
            let mut out = Vec::new();
            pw::uint64(&mut out, 1, engine.started_at_unix());
            (GRPC_OK, String::new(), out)
        }
        "GetEBPFDiagnostics" => {
            // daemon/started_service_ebpf.go: response carries
            // schemaVersion (adapter.EBPFDiagnosticsSchemaVersion)
            // plus one entry per inbound implementing
            // EBPFDiagnosticsProvider. This kernel has no eBPF
            // inbound runtime (ebpf inbound was removed),
            // so inbounds/kernelRuntime stay empty, deep or not.
            let mut out = Vec::new();
            pw::int32(&mut out, 3, 40);
            (GRPC_OK, String::new(), out)
        }
        "SubmitOpenConnectAuthResponse"
        | "CancelOpenConnectAuthChallenge"
        | "SubmitOpenVPNChallengeResponse"
        | "CancelOpenVPNChallenge"
        | "SubmitVPNAuthResponse"
        | "CancelVPNAuthChallenge" => {
            // daemon started_service_vpn.go Submit/Cancel +
            // legacy openconnect/openvpn delegates (no type
            // check beyond VPNAuthEndpoint support).
            api_vpn_auth_dispatch(engine, method, request)
        }
        "SetTailscaleExitNode"
        | "TailscaleLogout"
        | "TailscaleReauthenticate"
        | "GetTailscaleCertificate"
        | "MarkTaildropInboxRead"
        | "DeleteTaildropFile"
        | "CancelTaildropReceiving" => {
            let tag = api_request_endpoint_tag(request);
            let resolved = if matches!(
                method,
                "MarkTaildropInboxRead" | "DeleteTaildropFile" | "CancelTaildropReceiving"
            ) {
                api_resolve_tailscale_provider(engine, &tag)
            } else {
                api_resolve_endpoint(engine, &tag, "tailscale", "Tailscale")
            };
            match resolved {
                Err((code, message)) => (code, message, Vec::new()),
                // protocol/tailscale/taildrop.go: tsnet ABI v1 has no
                // receive hook. With a nil inbox, marking and cancelling
                // are idempotent and a named file cannot exist.
                Ok(()) if matches!(method,"MarkTaildropInboxRead"|"CancelTaildropReceiving") => (GRPC_OK,String::new(),Vec::new()),
                Ok(()) if method=="DeleteTaildropFile" => (GRPC_NOT_FOUND,"file does not exist".into(),Vec::new()),
                Ok(()) => (
                    GRPC_UNIMPLEMENTED,
                    format!(
                        "method {method} unimplemented in sing-box-rust api service: \
                         the tailscale endpoint runs via the tsnet sidecar, but this api surface is not wired to it"
                    ),
                    Vec::new(),
                ),
            }
        }
        _ => (
            GRPC_UNIMPLEMENTED,
            format!("method {method} unimplemented in sing-box-rust api service"),
            Vec::new(),
        ),
    }
}

/// Parse a VPNAuthResponseSubmission / OpenVPNChallengeSubmission /
/// VPNAuthChallengeCancel and complete or cancel the pending
/// challenge on the endpoint's broker (daemon
/// vpnAuthEndpoint + vpnAuthResult error mapping).
#[doc(hidden)]
pub fn api_vpn_auth_dispatch(
    engine: &ServiceManager,
    method: &str,
    request: &[u8],
) -> (i32, String, Vec<u8>) {
    use proto_wire as pw;
    let cancel = method.starts_with("Cancel");
    let mut tag = String::new();
    let mut challenge_id = String::new();
    let mut response = adapter::VpnAuthResponse::default();
    if method == "SubmitOpenVPNChallengeResponse" {
        // OpenVPNChallengeSubmission{endpointTag=1,
        // challengeID=2, username=3, password=4, secret=5};
        // legacy conversion always sets the three form keys.
        let mut values = HashMap::new();
        let mut reader = pw::Reader::new(request);
        while let Some((field, _, value)) = reader.next_field() {
            if let pw::FieldValue::Bytes(bytes) = value {
                let text = String::from_utf8_lossy(bytes).into_owned();
                match field {
                    1 => tag = text,
                    2 => challenge_id = text,
                    3 => {
                        values.insert("username".to_string(), text);
                    }
                    4 => {
                        values.insert("password".to_string(), text);
                    }
                    5 => {
                        values.insert("secret".to_string(), text);
                    }
                    _ => {}
                }
            }
        }
        for key in ["username", "password", "secret"] {
            values.entry(key.to_string()).or_default();
        }
        response.form = Some(values);
    } else {
        // VPNAuthResponseSubmission{endpointTag=1,
        // challengeID=2, form=3, browser=4} /
        // VPNAuthChallengeCancel{endpointTag=1, challengeID=2}.
        let mut reader = pw::Reader::new(request);
        while let Some((field, _, value)) = reader.next_field() {
            let pw::FieldValue::Bytes(bytes) = value else {
                continue;
            };
            match field {
                1 => tag = String::from_utf8_lossy(bytes).into_owned(),
                2 => challenge_id = String::from_utf8_lossy(bytes).into_owned(),
                3 if !cancel => {
                    // VPNAuthFormResponse{values=1 map<string,string>}
                    let mut values = HashMap::new();
                    let mut form_reader = pw::Reader::new(bytes);
                    while let Some((entry_field, _, entry_value)) = form_reader.next_field() {
                        if entry_field == 1 {
                            if let pw::FieldValue::Bytes(entry) = entry_value {
                                let mut key = String::new();
                                let mut val = String::new();
                                let mut entry_reader = pw::Reader::new(entry);
                                while let Some((f, _, v)) = entry_reader.next_field() {
                                    if let pw::FieldValue::Bytes(b) = v {
                                        match f {
                                            1 => key = String::from_utf8_lossy(b).into_owned(),
                                            2 => val = String::from_utf8_lossy(b).into_owned(),
                                            _ => {}
                                        }
                                    }
                                }
                                values.insert(key, val);
                            }
                        }
                    }
                    response.form = Some(values);
                }
                4 if !cancel => {
                    // VPNBrowserResult{finalURL=1,
                    // cookies=2{name,value}, headers=3{name,values}}
                    let mut result = adapter::VpnBrowserResult::default();
                    let mut browser_reader = pw::Reader::new(bytes);
                    while let Some((f, _, v)) = browser_reader.next_field() {
                        let pw::FieldValue::Bytes(b) = v else {
                            continue;
                        };
                        match f {
                            1 => result.final_url = String::from_utf8_lossy(b).into_owned(),
                            2 => {
                                let mut name = String::new();
                                let mut val = String::new();
                                let mut cookie_reader = pw::Reader::new(b);
                                while let Some((cf, _, cv)) = cookie_reader.next_field() {
                                    if let pw::FieldValue::Bytes(cb) = cv {
                                        match cf {
                                            1 => name = String::from_utf8_lossy(cb).into_owned(),
                                            2 => val = String::from_utf8_lossy(cb).into_owned(),
                                            _ => {}
                                        }
                                    }
                                }
                                result.cookies.push((name, val));
                            }
                            3 => {
                                let mut name = String::new();
                                let mut values = Vec::new();
                                let mut header_reader = pw::Reader::new(b);
                                while let Some((hf, _, hv)) = header_reader.next_field() {
                                    if let pw::FieldValue::Bytes(hb) = hv {
                                        match hf {
                                            1 => name = String::from_utf8_lossy(hb).into_owned(),
                                            2 => values
                                                .push(String::from_utf8_lossy(hb).into_owned()),
                                            _ => {}
                                        }
                                    }
                                }
                                result.headers.push((name, values));
                            }
                            _ => {}
                        }
                    }
                    response.browser = Some(result);
                }
                _ => {}
            }
        }
    }
    // vpnAuthEndpoint resolve.
    let Some(endpoint) = engine.host().endpoint_clone(&tag) else {
        return (
            GRPC_NOT_FOUND_EARLY,
            format!("endpoint not found: {tag}"),
            Vec::new(),
        );
    };
    if !matches!(
        endpoint.kind,
        common::EndpointKind::OpenConnect(_) | common::EndpointKind::OpenVpnClient(_)
    ) {
        return (
            GRPC_INVALID_ARGUMENT,
            format!("endpoint does not support the requested VPN authentication: {tag}"),
            Vec::new(),
        );
    }
    let broker = engine.vpn_auth_brokers.lock().unwrap().get(&tag).cloned();
    let Some(broker) = broker else {
        // Endpoint configured but not started yet: no
        // pending challenge (official CompleteAuthChallenge
        // on an idle client).
        return (
            GRPC_FAILED_PRECONDITION,
            "no pending VPN authentication challenge".into(),
            Vec::new(),
        );
    };
    if cancel {
        return match broker.cancel(&challenge_id) {
            Ok(()) => (GRPC_OK, String::new(), Vec::new()),
            Err(error) => (GRPC_FAILED_PRECONDITION, error.to_string(), Vec::new()),
        };
    }
    // Answerability: openvpn challenges are form/open-url
    // only (ovpn.ErrChallengeNotAnswerable for a browser
    // response); a browser response does not answer a form
    // challenge. Rejected without consuming the challenge.
    if response.form.is_none() && response.browser.is_some() {
        let pending_form = broker
            .pending()
            .is_some_and(|challenge| challenge.form.is_some());
        if matches!(endpoint.kind, common::EndpointKind::OpenVpnClient(_)) || pending_form {
            return (
                2, // gRPC Unknown (raw error upstream)
                "challenge is not answerable with a browser response".into(),
                Vec::new(),
            );
        }
    }
    match broker.complete(&challenge_id, response) {
        Ok(()) => (GRPC_OK, String::new(), Vec::new()),
        Err(error) => (GRPC_FAILED_PRECONDITION, error.to_string(), Vec::new()),
    }
}
