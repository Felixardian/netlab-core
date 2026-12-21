// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) async fn api_dispatch(
    engine: &Arc<Engine>,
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
            match engine.select(&group, &member) {
                Ok(()) => (GRPC_OK, String::new(), Vec::new()),
                Err(e) => (GRPC_INVALID_ARGUMENT, e.to_string(), Vec::new()),
            }
        }
        "URLTest" => {
            let mut reader = pw::Reader::new(request);
            let tag = reader.string_field(1).unwrap_or_default();
            match engine.urltest_check(&tag).await {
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
            api_group_expand_map()
                .lock()
                .unwrap()
                .insert((engine.as_ref() as *const Engine as usize, group), expand);
            (GRPC_OK, String::new(), Vec::new())
        }
        "CloseConnection" => {
            let mut reader = pw::Reader::new(request);
            let id = reader.string_field(1).unwrap_or_default();
            engine.close_connection(&id);
            (GRPC_OK, String::new(), Vec::new())
        }
        "CloseAllConnections" => {
            engine.close_all_connections();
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
        | "CancelOpenVPNChallenge" => {
            let (endpoint_type, endpoint_name) = if method.contains("OpenConnect") {
                ("openconnect", "OpenConnect client")
            } else {
                ("openvpn-client", "OpenVPN client")
            };
            let tag = api_request_endpoint_tag(request);
            match api_resolve_endpoint(engine, &tag, endpoint_type, endpoint_name) {
                Err((code, message)) => (code, message, Vec::new()),
                // Auth is config-credential driven here; there is
                // never a pending interactive challenge.
                Ok(()) => (
                    GRPC_FAILED_PRECONDITION,
                    "no pending challenge".into(),
                    Vec::new(),
                ),
            }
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
