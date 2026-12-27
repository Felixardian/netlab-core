//! ECH config query plumbing (official: `common/tls/ech.go`
//! loadECHConfigList; split from `tls.rs`, layout batch 3,
//! pure move).

use crate::verify::{base64_decode, pem_blocks, read_pem_source};
use common::msg;
use common::CoreError;
use common::TlsOptions;
use std::pin::Pin;
use std::sync::Arc;
/// ECH config query handler (common/tls/ech.go
/// ECHClientConfig.loadECHConfigList): given the query server
/// name, return the raw ECHConfigList bytes from its DNS HTTPS
/// record `ech` SvcParam. The engine installs this around
/// outbound dials, resolving through the outbound's
/// domain_resolver / route.default_domain_resolver / DNS rules
/// (common/dialer.NewDNSQueryOptions semantics).
pub type EchConfigQuery = Arc<
    dyn Fn(String) -> Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, CoreError>> + Send>>
        + Send
        + Sync,
>;

/// A single dial may offer its authenticated replacement list to the
/// exact cache entry that supplied the original HTTPS record.
pub type EchRetryUpdate = Box<dyn FnOnce(&[u8]) + Send + Sync>;
pub type EchRetrySender = tokio::sync::oneshot::Sender<EchRetryUpdate>;

tokio::task_local! {
    static ECH_CONFIG_QUERY: EchConfigQuery;
    static ECH_QUERY_SCOPE: common::tls_options::EchQueryScope;
    static ECH_RETRY_SENDER: std::cell::Cell<Option<EchRetrySender>>;
}

/// Capture the configuration when constructing the lookup future. Its
/// identity must not leak to nested DNS or detour work while awaiting it.
pub fn current_ech_query_scope() -> Option<common::tls_options::EchQueryScope> {
    ECH_QUERY_SCOPE.try_with(Clone::clone).ok()
}

/// Only the outbound handler can take this while constructing its
/// lookup. Never install it across an await or nested DNS transport.
pub fn take_ech_retry_sender() -> Option<EchRetrySender> {
    ECH_RETRY_SENDER
        .try_with(std::cell::Cell::take)
        .ok()
        .flatten()
}

/// Run `future` with `query` as the ECH DNS-HTTPS lookup handler.
/// The future is type-erased: a generic wrapper here breaks
/// Send inference in the engine's dial graph.
pub async fn with_ech_config_query<'a, T>(
    query: EchConfigQuery,
    future: Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>,
) -> T {
    ECH_CONFIG_QUERY.scope(query, future).await
}

fn ech_legacy_check(tls: &TlsOptions) -> Result<(), CoreError> {
    // common/tls/ech.go parseECHClientConfig: legacy fields were
    // removed in sing-box 1.13.0.
    if let Some(ech) = tls.ech.as_ref().filter(|e| e.enabled) {
        if ech.pq_signature_schemes_enabled || ech.dynamic_record_sizing_disabled {
            return Err(msg(
                "legacy ECH options are deprecated in sing-box 1.12.0 and removed in sing-box 1.13.0",
            ));
        }
    }
    Ok(())
}

/// Construction-time validation of user input only. common/tls/ech.go
/// parseECHClientConfig checks the PEM envelope, not the ECHConfigList
/// inside it. DNS results are internal raw lists, never input to this check.
pub fn validate_static_ech(tls: &TlsOptions, naive: bool) -> Result<(), CoreError> {
    let Some(ech) = tls.ech.as_ref().filter(|e| tls.enabled && e.enabled) else {
        return Ok(());
    };
    let Some(pem) = read_pem_source(&ech.config, &ech.config_path, "ECH config")? else {
        return Ok(());
    };
    // protocol/naive/outbound.go reads the same PEM directly, without
    // parseECHClientConfig's legacy option check.
    if !naive {
        ech_legacy_check(tls)?;
    }
    if !pem.is_empty() && !valid_ech_pem(&pem) {
        return Err(msg("invalid ECH configs pem"));
    }
    Ok(())
}

/// Go pem.Decode accepts a preamble. The first decodable block must be
/// ECH CONFIGS with no remainder, even an extra newline. The general
/// pem_blocks helper deliberately ignores other labels and trailing data.
fn valid_ech_pem(pem: &str) -> bool {
    let mut lines = pem.lines().peekable();
    let mut label = None;
    let mut headers = false;
    let mut body = String::new();
    while let Some(line) = lines.next() {
        let line = line.trim_end_matches([' ', '\t']);
        if let Some(begin) = line.strip_prefix("-----BEGIN ") {
            label = begin.strip_suffix("-----");
            headers = true;
            body.clear();
            continue;
        }
        let Some(kind) = label else { continue };
        if let Some(end) = line.strip_prefix("-----END ") {
            label = None;
            if end.strip_suffix("-----") != Some(kind)
                || body.trim_end_matches('=').contains('=')
                || common::base64_decode_strict(&body).is_none()
            {
                continue;
            }
            return kind == "ECH CONFIGS" && lines.next().is_none();
        }
        if headers && line.contains(':') {
            // encoding/pem requires a separator after the final header
            // when no body follows. A block without headers may be empty.
            if lines
                .peek()
                .is_some_and(|next| next.starts_with("-----END "))
            {
                label = None;
            }
            continue;
        }
        headers = false;
        body.extend(line.chars().filter(|c| !matches!(c, ' ' | '\t' | '\r')));
    }
    false
}

/// Query name for query-only ECH (ech.go echQueryServerName):
/// query_server_name wins, else the TLS server name (which
/// defaults to the server address).
fn ech_query_name<'a>(
    tls: &'a TlsOptions,
    server: &str,
) -> Option<(&'a common::EchOptions, String)> {
    let ech = tls.ech.as_ref().filter(|e| e.enabled)?;
    if !ech.config.is_empty() || !ech.config_path.is_empty() {
        return None;
    }
    let name = if !ech.query_server_name.is_empty() {
        ech.query_server_name.clone()
    } else if let Some(name) = tls.server_name.as_ref().filter(|n| !n.is_empty()) {
        name.clone()
    } else {
        server.to_string()
    };
    Some((ech, name))
}

/// Resolve query-only ECH before the handshake: fetch the
/// ECHConfigList via DNS HTTPS and return TLS options carrying
/// it as inline config. `None` when no query is needed
/// (ECH disabled or config/config_path configured, as official).
pub async fn resolve_ech_query(
    tls: &TlsOptions,
    server: &str,
) -> Result<Option<TlsOptions>, CoreError> {
    resolve_ech_query_inner(tls, server, None).await
}

pub(crate) async fn resolve_ech_query_inner(
    tls: &TlsOptions,
    server: &str,
    retry: Option<EchRetrySender>,
) -> Result<Option<TlsOptions>, CoreError> {
    ech_legacy_check(tls)?;
    let Some((ech, query_name)) = ech_query_name(tls, server) else {
        return Ok(None);
    };
    let handler = ECH_CONFIG_QUERY.try_with(|h| h.clone()).map_err(|_| {
        msg(format!(
            "fetch ECH config list for {query_name}: ECH config query requires `domain_resolver` or `route.default_domain_resolver` (no DNS query handler in this dial context; provide ech.config/config_path)"
        ))
    })?;
    let lookup = ECH_QUERY_SCOPE.sync_scope(ech.query_scope.clone(), || {
        ECH_RETRY_SENDER.sync_scope(std::cell::Cell::new(retry), || handler(query_name.clone()))
    });
    let der = lookup.await?;
    crate::tls13::parse_ech_config_list(&der)
        .map_err(|e| msg(format!("fetch ECH config list for {query_name}: {e}")))?;
    let mut resolved = tls.clone();
    if let Some(ech) = resolved.ech.as_mut() {
        ech.config = vec![common::base64_encode(&der)];
        ech.config_path.clear();
    }
    Ok(Some(resolved))
}

/// ECH config list bytes (common/tls/ech.go
/// parseECHClientConfig): inline config/config_path PEM
/// "ECH CONFIGS" (base64 also accepted). Query-only mode is
/// resolved asynchronously before config construction
/// (`resolve_ech_query` in tls_wrap / QUIC dial / xhttp h3);
/// reaching here query-only means a synchronous config path
/// that did not pre-resolve, which errors explicitly.
pub(crate) fn ech_config_list(tls: &TlsOptions) -> Result<Option<Vec<u8>>, CoreError> {
    ech_legacy_check(tls)?;
    let Some(ech) = tls.ech.as_ref().filter(|e| e.enabled) else {
        return Ok(None);
    };
    if let Some(pem) = read_pem_source(&ech.config, &ech.config_path, "ech config")? {
        let der = if pem.contains("-----BEGIN") {
            pem_blocks(&pem, "ECH CONFIGS")
                .into_iter()
                .next()
                .ok_or_else(|| msg("ech: no ECH CONFIGS PEM block"))?
        } else {
            base64_decode(pem.trim()).ok_or_else(|| msg("ech: decode config"))?
        };
        // Validate structure early (public_name etc.).
        crate::tls13::parse_ech_config_list(&der)?;
        Ok(Some(der))
    } else {
        Err(msg(format!(
            "tls ech: query-only ECH (query_server_name={}) is not supported on the synchronous QUIC config path; provide ech.config/config_path",
            ech.query_server_name
        )))
    }
}

#[cfg(test)]
mod ech_retry_tests {
    use super::*;

    #[test]
    fn static_ech_checks_first_pem_block_and_remainder() {
        let pem = "-----BEGIN ECH CONFIGS-----\nAQID\n-----END ECH CONFIGS-----";
        assert!(valid_ech_pem(pem));
        assert!(valid_ech_pem(&format!("comment\n{pem}\n")));
        assert!(valid_ech_pem(&pem.replace('\n', "\r\n")));
        assert!(valid_ech_pem(
            &pem.replace("AQID", "Header: value\n\nA Q\tI D")
        ));
        assert!(valid_ech_pem(&pem.replace("AQID", "AQ==")));
        assert!(valid_ech_pem(&pem.replace("AQID\n", "")));
        assert!(!valid_ech_pem(&pem.replace("AQID", "Header: value")));
        assert!(valid_ech_pem(&pem.replace("AQID", "Header: value\n")));
        for body in ["AQ==AQ==", "A===", "_-AA", "AQ", "Q==Q", "AQID===="] {
            assert!(!valid_ech_pem(&pem.replace("AQID", body)));
        }
        assert!(!valid_ech_pem(&pem.replace("END ECH", "END OTHER")));
        assert!(!valid_ech_pem(&format!("{pem}\n\n")));
        assert!(!valid_ech_pem(&format!("{pem}\njunk")));
        assert!(!valid_ech_pem(&format!("{pem}\n{pem}")));
        let other = pem.replace("ECH CONFIGS", "OTHER");
        assert!(!valid_ech_pem(&format!("{other}\n{pem}")));
        assert!(valid_ech_pem(&format!(
            "{}\n{pem}",
            pem.replace("AQID", "!")
        )));
    }

    #[test]
    fn static_ech_respects_source_precedence_and_validation_stage() {
        let mut tls = TlsOptions {
            enabled: true,
            ech: Some(common::EchOptions {
                enabled: true,
                config: vec![
                    "-----BEGIN ECH CONFIGS-----".into(),
                    "AQID".into(),
                    "-----END ECH CONFIGS-----".into(),
                ],
                config_path: "missing\0path".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        validate_static_ech(&tls, false).unwrap();
        assert!(ech_config_list(&tls).is_err());
        tls.ech.as_mut().unwrap().pq_signature_schemes_enabled = true;
        assert!(validate_static_ech(&tls, false)
            .unwrap_err()
            .to_string()
            .contains("legacy ECH options"));
        validate_static_ech(&tls, true).unwrap();
        tls.ech.as_mut().unwrap().pq_signature_schemes_enabled = false;
        tls.ech.as_mut().unwrap().config = vec!["AQID".into()];
        assert!(validate_static_ech(&tls, false)
            .unwrap_err()
            .to_string()
            .contains("invalid ECH configs pem"));
        tls.ech.as_mut().unwrap().config.clear();
        assert!(validate_static_ech(&tls, false)
            .unwrap_err()
            .to_string()
            .contains("read ECH config"));
        tls.enabled = false;
        validate_static_ech(&tls, false).unwrap();
        tls.enabled = true;
        tls.ech.as_mut().unwrap().enabled = false;
        validate_static_ech(&tls, false).unwrap();
        let ech = tls.ech.as_mut().unwrap();
        ech.enabled = true;
        ech.config_path.clear();
        ech.query_server_name = "cache.test".into();
        validate_static_ech(&tls, false).unwrap();
    }

    #[tokio::test]
    async fn ech_retry_sender_is_single_use_and_never_visible_while_awaiting_dns() {
        let tls = TlsOptions {
            enabled: true,
            ech: Some(common::EchOptions {
                enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let scope = tls.ech.as_ref().unwrap().query_scope.clone();
        let handler: EchConfigQuery = Arc::new(move |name| {
            assert_eq!(name, "inner.test");
            assert_eq!(current_ech_query_scope().as_ref(), Some(&scope));
            let sender = take_ech_retry_sender();
            assert!(take_ech_retry_sender().is_none());
            Box::pin(async move {
                assert!(current_ech_query_scope().is_none());
                assert!(take_ech_retry_sender().is_none());
                if let Some(sender) = sender {
                    assert!(sender.send(Box::new(|_| {})).is_ok());
                }
                Err(msg("lookup stopped"))
            })
        });
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let lookup = resolve_ech_query_inner(&tls, "inner.test", Some(tx));
        assert!(with_ech_config_query(handler.clone(), Box::pin(lookup))
            .await
            .is_err());
        assert!(rx.try_recv().is_ok());
        let ordinary = resolve_ech_query(&tls, "inner.test");
        assert!(with_ech_config_query(handler, Box::pin(ordinary))
            .await
            .is_err());
        assert!(take_ech_retry_sender().is_none());
    }
}
