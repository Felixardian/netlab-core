//! Split from `cert_provider.rs` (layout batch 4, pure move).

use super::*;

// ----------------------------------------------------------------
// ACME client (RFC 8555; certmagic/acmez observable behavior)
// ----------------------------------------------------------------

#[doc(hidden)]
pub struct AcmeClient {
    #[doc(hidden)]
    pub engine: Arc<ServiceManager>,
    #[doc(hidden)]
    pub state: Arc<ProviderState>,
    #[doc(hidden)]
    pub directory_url: String,
    #[doc(hidden)]
    pub directory: Value,
    #[doc(hidden)]
    pub nonce: Mutex<Option<String>>,
    #[doc(hidden)]
    pub account_key: SigningKey,
    #[doc(hidden)]
    pub account_url: Mutex<Option<String>>,
}

pub(super) struct AcmeResponse {
    pub(super) status: u16,
    pub(super) location: Option<String>,
    pub(super) retry_after: Option<Duration>,
    pub(super) body: Vec<u8>,
    pub(super) json: Value,
}

impl AcmeClient {
    pub(super) async fn new(
        engine: Arc<ServiceManager>,
        state: Arc<ProviderState>,
    ) -> Result<AcmeClient, CoreError> {
        let directory_url = acme_directory_url(&state.options);
        // Account key: configured account_key PEM wins; else
        // the stored account key; else generate P-256
        // (certmagic account keys) and persist.
        state.storage.ensure_dir()?;
        let account_key = if !state.options.account_key.is_empty() {
            SigningKey::from_pem(&state.options.account_key.0)?
        } else {
            match std::fs::read_to_string(state.storage.account_key_path()) {
                Ok(pem) => SigningKey::from_pem(&pem)?,
                // Only a missing key generates a new account
                // identity; permission/IO errors must not
                // silently rotate the account key.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let key = SigningKey::generate(KeyKind::P256)?;
                    write_private(&state.storage.account_key_path(), &key.to_pem())
                        .map_err(|e| msg(format!("store ACME account key: {e}")))?;
                    key
                }
                Err(error) => {
                    return Err(msg(format!("read ACME account key: {error}")));
                }
            }
        };
        let account_url = std::fs::read_to_string(state.storage.account_meta_path())
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .and_then(|meta| {
                if meta["directory"].as_str() == Some(directory_url.as_str()) {
                    meta["account_url"].as_str().map(str::to_string)
                } else {
                    None
                }
            });
        let response = engine
            .host()
            .http_request_raw(
                "GET",
                &directory_url,
                &state.transport,
                &[("Accept".into(), "application/json".into())],
                None,
            )
            .await
            .map_err(|e| msg(format!("acme: fetch directory: {e}")))?;
        if response.status != 200 {
            return Err(msg(format!(
                "acme: fetch directory: HTTP {}",
                response.status
            )));
        }
        let directory: Value = serde_json::from_slice(&response.body)
            .map_err(|e| msg(format!("acme: decode directory: {e}")))?;
        let nonce = response.header("replay-nonce").map(str::to_string);
        Ok(AcmeClient {
            engine,
            state,
            directory_url,
            directory,
            nonce: Mutex::new(nonce),
            account_key,
            account_url: Mutex::new(account_url),
        })
    }

    pub(super) fn directory_field(&self, name: &str) -> Result<String, CoreError> {
        self.directory[name]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| msg(format!("acme: directory missing {name}")))
    }

    pub(super) async fn fresh_nonce(&self) -> Result<String, CoreError> {
        if let Some(nonce) = self.nonce.lock().unwrap().take() {
            return Ok(nonce);
        }
        let url = self.directory_field("newNonce")?;
        let response = self
            .engine
            .host()
            .http_request_raw("HEAD", &url, &self.state.transport, &[], None)
            .await
            .map_err(|e| msg(format!("acme: new nonce: {e}")))?;
        response
            .header("replay-nonce")
            .map(str::to_string)
            .ok_or_else(|| msg("acme: new nonce response missing Replay-Nonce"))
    }

    /// Signed POST (JWS flattened). `payload` None is POST-as-GET.
    pub(super) async fn post(
        &self,
        url: &str,
        payload: Option<&Value>,
    ) -> Result<AcmeResponse, CoreError> {
        // One badNonce retry (RFC 8555 6.5).
        for attempt in 0..2 {
            let nonce = self.fresh_nonce().await?;
            let account_url = self.account_url.lock().unwrap().clone();
            let mut protected = json!({
                "alg": self.account_key.jws_alg(),
                "nonce": nonce,
                "url": url,
            });
            match &account_url {
                Some(kid) => protected["kid"] = json!(kid),
                None => protected["jwk"] = self.account_key.jwk(),
            }
            let protected_b64 = b64url(protected.to_string().as_bytes());
            let payload_b64 = match payload {
                Some(payload) => b64url(payload.to_string().as_bytes()),
                None => String::new(),
            };
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let signature = self.account_key.sign_jws(signing_input.as_bytes())?;
            let body = json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": b64url(&signature),
            });
            let response = self
                .engine
                .host()
                .http_request_raw(
                    "POST",
                    url,
                    &self.state.transport,
                    &[
                        ("Content-Type".into(), "application/jose+json".into()),
                        (
                            "User-Agent".into(),
                            format!("sing-box/{} (ACME client)", env!("CARGO_PKG_VERSION")),
                        ),
                    ],
                    Some(body.to_string().into_bytes()),
                )
                .await
                .map_err(|e| msg(format!("acme: POST {url}: {e}")))?;
            if let Some(nonce) = response.header("replay-nonce") {
                *self.nonce.lock().unwrap() = Some(nonce.to_string());
            }
            let json_body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            if attempt == 0
                && json_body["type"]
                    .as_str()
                    .is_some_and(|t| t.ends_with(":badNonce"))
            {
                *self.nonce.lock().unwrap() = None;
                continue;
            }
            let retry_after = response.header("retry-after").and_then(parse_retry_after);
            return Ok(AcmeResponse {
                status: response.status,
                location: response.location.clone(),
                retry_after,
                body: response.body,
                json: json_body,
            });
        }
        unreachable!()
    }

    pub(super) fn check(&self, response: &AcmeResponse, what: &str) -> Result<(), CoreError> {
        if (200..300).contains(&response.status) {
            return Ok(());
        }
        let detail = response.json["detail"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let problem_type = response.json["type"].as_str().unwrap_or_default();
        Err(msg(format!(
            "acme: {what}: HTTP {} {problem_type} {detail}",
            response.status
        )))
    }

    pub(super) async fn ensure_account(&self) -> Result<String, CoreError> {
        let stored_account = self.account_url.lock().unwrap().clone();
        if let Some(url) = stored_account {
            // Verify the stored account still exists; a 4xx
            // falls through to re-registration.
            let response = self.post(&url, None).await?;
            if (200..300).contains(&response.status)
                && response.json["status"].as_str() == Some("valid")
            {
                return Ok(url);
            }
            *self.account_url.lock().unwrap() = None;
        }
        let options = &self.state.options;
        // ZeroSSL without external_account: fetch EAB
        // credentials by email (service/acme
        // createZeroSSLExternalAccountBinding).
        let mut external_account: Option<Value> = None;
        if !options.external_account_key_id.is_empty() {
            external_account = Some(self.eab_jws(
                &options.external_account_key_id,
                &options.external_account_mac_key.0,
            )?);
        } else if options.acme_provider == "zerossl" && options.account_key.is_empty() {
            let email = options.email.trim();
            if email.is_empty() {
                return Err(msg(
                    "email is required to use the ZeroSSL ACME endpoint without external_account",
                ));
            }
            let response = self
                .engine
                .host()
                .http_request_raw(
                    "POST",
                    "https://api.zerossl.com/acme/eab-credentials-email",
                    &self.state.transport,
                    &[(
                        "Content-Type".into(),
                        "application/x-www-form-urlencoded".into(),
                    )],
                    Some(format!("email={}", percent_encode(email)).into_bytes()),
                )
                .await
                .map_err(|e| msg(format!("request ZeroSSL EAB: {e}")))?;
            let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            if response.status != 200 {
                return Err(msg(format!(
                    "failed getting ZeroSSL EAB credentials: HTTP {}",
                    response.status
                )));
            }
            if body["error"]["code"].as_i64().unwrap_or(0) != 0 {
                return Err(msg(format!(
                    "failed getting ZeroSSL EAB credentials: {} (code {})",
                    body["error"]["type"].as_str().unwrap_or_default(),
                    body["error"]["code"]
                )));
            }
            let key_id = body["eab_kid"].as_str().unwrap_or_default().to_string();
            let mac_key = body["eab_hmac_key"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            external_account = Some(self.eab_jws(&key_id, &mac_key)?);
        }
        let mut payload = json!({
            "termsOfServiceAgreed": true,
        });
        if !options.email.trim().is_empty() {
            payload["contact"] = json!([format!("mailto:{}", options.email.trim())]);
        }
        if let Some(external) = external_account {
            payload["externalAccountBinding"] = external;
        }
        let url = self.directory_field("newAccount")?;
        let response = self.post(&url, Some(&payload)).await?;
        self.check(&response, "new account")?;
        if response.json["status"].as_str() != Some("valid") {
            return Err(msg(format!(
                "acme: new account status is not valid: {}",
                response.json["status"].as_str().unwrap_or_default()
            )));
        }
        let account_url = response
            .location
            .clone()
            .ok_or_else(|| msg("acme: new account response missing Location"))?;
        *self.account_url.lock().unwrap() = Some(account_url.clone());
        let meta = json!({
            "directory": self.directory_url,
            "account_url": account_url,
            "email": options.email,
        });
        if let Err(error) = write_private(
            &self.state.storage.account_meta_path(),
            &serde_json::to_string_pretty(&meta).unwrap_or_default(),
        ) {
            // Account exists server-side; failing to persist
            // its URL only costs a re-registration next start,
            // but it must be visible, not silent.
            self.engine.log_tagged(
                common::LogLevel::Warn,
                "certificate-provider",
                format!("acme: store account metadata: {error}"),
            );
        }
        Ok(account_url)
    }

    /// External account binding JWS (RFC 8555 7.3.4): HS256
    /// over the account public JWK, protected carries kid+url.
    #[doc(hidden)]
    pub fn eab_jws(&self, key_id: &str, mac_key_b64: &str) -> Result<Value, CoreError> {
        let mac_key =
            b64_decode(mac_key_b64).ok_or_else(|| msg("acme: invalid external_account mac_key"))?;
        let new_account_url = self.directory_field("newAccount")?;
        let protected = json!({
            "alg": "HS256",
            "kid": key_id,
            "url": new_account_url,
        });
        let protected_b64 = b64url(protected.to_string().as_bytes());
        let payload_b64 = b64url(self.account_key.jwk().to_string().as_bytes());
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let signature = hmac_sha256(&mac_key, signing_input.as_bytes());
        Ok(json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": b64url(&signature),
        }))
    }

    /// Obtain a certificate for the configured domains.
    /// Returns (certificate PEM chain, private key PEM).
    pub(super) async fn obtain(&self) -> Result<(String, String), CoreError> {
        // RAII: challenge material is single-use and must be
        // cleared on success, error, and cancellation alike.
        // Snapshot existing keys: drop removes only entries
        // inserted by this obtain, never another flow's.
        struct ChallengeGuard {
            state: Arc<ProviderState>,
            tokens: std::collections::HashSet<String>,
            certs: std::collections::HashSet<String>,
        }
        impl Drop for ChallengeGuard {
            fn drop(&mut self) {
                self.state
                    .http_tokens
                    .lock()
                    .unwrap()
                    .retain(|key, _| self.tokens.contains(key));
                self.state
                    .challenge_certs
                    .write()
                    .unwrap()
                    .retain(|key, _| self.certs.contains(key));
            }
        }
        let _challenge_guard = ChallengeGuard {
            tokens: self
                .state
                .http_tokens
                .lock()
                .unwrap()
                .keys()
                .cloned()
                .collect(),
            certs: self
                .state
                .challenge_certs
                .read()
                .unwrap()
                .keys()
                .cloned()
                .collect(),
            state: self.state.clone(),
        };
        self.ensure_account().await?;
        let options = &self.state.options;
        let identifiers: Vec<Value> = options
            .domain
            .iter()
            .map(|domain| {
                if domain.parse::<std::net::IpAddr>().is_ok() {
                    json!({"type": "ip", "value": domain})
                } else {
                    json!({"type": "dns", "value": domain})
                }
            })
            .collect();
        let mut order_payload = json!({ "identifiers": identifiers });
        if !options.profile.is_empty() {
            order_payload["profile"] = json!(options.profile);
        }
        let new_order = self.directory_field("newOrder")?;
        let response = self.post(&new_order, Some(&order_payload)).await?;
        self.check(&response, "new order")?;
        let order_url = response
            .location
            .clone()
            .ok_or_else(|| msg("acme: new order response missing Location"))?;
        let mut order = response.json;
        // Authorizations.
        // Strict: authorizations must be an array of
        // non-empty strings (empty array is legal: order
        // already authorized). Silently dropping malformed
        // entries would skip required challenges.
        let authz_urls: Vec<String> = match order["authorizations"].as_array() {
            Some(urls)
                if urls
                    .iter()
                    .all(|u| u.as_str().is_some_and(|s| !s.trim().is_empty())) =>
            {
                urls.iter()
                    .map(|u| u.as_str().unwrap().to_string())
                    .collect()
            }
            _ => {
                return Err(msg(
                    "acme: order authorizations must be an array of non-empty strings",
                ));
            }
        };
        let mut cleanups: Vec<Dns01Record> = Vec::new();
        let result = async {
            for authz_url in &authz_urls {
                self.solve_authorization(authz_url, &mut cleanups).await?;
            }
            // Poll order until ready.
            order = self
                .poll_order(&order_url, &["ready", "valid", "processing"])
                .await?;
            if order["status"].as_str() == Some("ready") {
                let cert_key = SigningKey::generate(KeyKind::from_key_type(&options.key_type))?;
                let csr = build_csr(&cert_key, &options.domain)?;
                let finalize_url = order["finalize"]
                    .as_str()
                    .ok_or_else(|| msg("acme: order missing finalize URL"))?
                    .to_string();
                let response = self
                    .post(&finalize_url, Some(&json!({ "csr": b64url(&csr) })))
                    .await?;
                self.check(&response, "finalize order")?;
                order = self.poll_order(&order_url, &["valid"]).await?;
                let cert_url = order["certificate"]
                    .as_str()
                    .ok_or_else(|| msg("acme: order missing certificate URL"))?
                    .to_string();
                let response = self.post(&cert_url, None).await?;
                self.check(&response, "download certificate")?;
                let cert_pem = String::from_utf8_lossy(&response.body).into_owned();
                if pem_blocks(&cert_pem, "CERTIFICATE").is_empty() {
                    return Err(msg("acme: downloaded certificate is not PEM"));
                }
                return Ok((cert_pem, cert_key.to_pem()));
            }
            Err(msg(format!(
                "acme: order not ready: {}",
                order["status"].as_str().unwrap_or_default()
            )))
        }
        .await;
        for record in &mut cleanups {
            record.cleanup_async().await;
        }
        result
    }

    pub(super) async fn poll_order(
        &self,
        order_url: &str,
        wanted: &[&str],
    ) -> Result<Value, CoreError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            let response = self.post(order_url, None).await?;
            self.check(&response, "poll order")?;
            let status = response.json["status"].as_str().unwrap_or_default();
            if wanted.contains(&status) {
                return Ok(response.json);
            }
            if status == "invalid" {
                return Err(msg(format!(
                    "acme: order invalid: {}",
                    response.json["error"]["detail"]
                        .as_str()
                        .unwrap_or_default()
                )));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(msg("acme: order polling timeout"));
            }
            tokio::time::sleep(
                response
                    .retry_after
                    .unwrap_or(Duration::from_secs(2))
                    // Local cap 60s: never shorten a server
                    // wait below this bound.
                    .min(Duration::from_secs(60)),
            )
            .await;
        }
    }

    pub(super) async fn solve_authorization(
        &self,
        authz_url: &str,
        cleanups: &mut Vec<Dns01Record>,
    ) -> Result<(), CoreError> {
        let response = self.post(authz_url, None).await?;
        self.check(&response, "fetch authorization")?;
        let authz = response.json;
        if authz["status"].as_str() == Some("valid") {
            return Ok(());
        }
        if matches!(
            authz["status"].as_str(),
            Some("invalid" | "expired" | "deactivated" | "revoked")
        ) {
            return Err(msg(format!(
                "acme: authorization {} for {}",
                authz["status"].as_str().unwrap_or_default(),
                authz["identifier"]["value"].as_str().unwrap_or_default()
            )));
        }
        let domain = authz["identifier"]["value"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let wildcard = authz["wildcard"].as_bool().unwrap_or(false);
        let challenges = authz["challenges"].as_array().cloned().unwrap_or_default();
        let options = &self.state.options;
        // Challenge preference: dns-01 when configured (and
        // required for wildcard), else http-01, else
        // tls-alpn-01 (certmagic solver selection).
        let pick = |kind: &str| {
            challenges
                .iter()
                .find(|c| c["type"].as_str() == Some(kind))
                .cloned()
        };
        let (kind, challenge) = if options.dns01.is_some() || wildcard {
            match pick("dns-01") {
                Some(challenge) => ("dns-01", challenge),
                None if wildcard => {
                    return Err(msg(format!(
                        "acme: wildcard domain {domain} requires dns01_challenge"
                    )))
                }
                None => return Err(msg("acme: no dns-01 challenge offered")),
            }
        } else if !options.disable_http_challenge {
            match pick("http-01").or_else(|| pick("tls-alpn-01")) {
                Some(challenge) => (
                    if challenge["type"].as_str() == Some("http-01") {
                        "http-01"
                    } else {
                        "tls-alpn-01"
                    },
                    challenge,
                ),
                None => return Err(msg("acme: no usable challenge offered")),
            }
        } else if !options.disable_tls_alpn_challenge {
            match pick("tls-alpn-01") {
                Some(challenge) => ("tls-alpn-01", challenge),
                None => return Err(msg("acme: no tls-alpn-01 challenge offered")),
            }
        } else {
            return Err(msg(
                "acme: all challenge types disabled and no dns01_challenge configured",
            ));
        };
        let token = challenge["token"].as_str().unwrap_or_default().to_string();
        let challenge_url = challenge["url"].as_str().unwrap_or_default().to_string();
        let key_authorization = format!("{token}.{}", self.account_key.thumbprint());
        match kind {
            "http-01" => {
                self.state.ensure_challenge_listeners(&self.engine);
                self.state
                    .http_tokens
                    .lock()
                    .unwrap()
                    .insert(token.clone(), key_authorization);
            }
            "tls-alpn-01" => {
                self.state.ensure_challenge_listeners(&self.engine);
                let cert = tls_alpn_challenge_cert(&domain, &key_authorization)?;
                self.state
                    .challenge_certs
                    .write()
                    .unwrap()
                    .insert(domain.to_ascii_lowercase(), cert);
            }
            _ => {
                let dns_domain = if wildcard {
                    format!("*.{domain}")
                } else {
                    domain.clone()
                };
                let record =
                    dns01_present(&self.engine, &self.state, &dns_domain, &key_authorization)
                        .await?;
                cleanups.push(record);
            }
        }
        // Trigger validation, then poll the authorization.
        let response = self.post(&challenge_url, Some(&json!({}))).await?;
        self.check(&response, "trigger challenge")?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        loop {
            let response = self.post(authz_url, None).await?;
            self.check(&response, "poll authorization")?;
            match response.json["status"].as_str() {
                Some("valid") => return Ok(()),
                Some("invalid" | "expired" | "deactivated" | "revoked") => {
                    let detail = response.json["challenges"]
                        .as_array()
                        .and_then(|challenges| {
                            challenges
                                .iter()
                                .find_map(|c| c["error"]["detail"].as_str())
                        })
                        .unwrap_or_default()
                        .to_string();
                    return Err(msg(format!(
                        "acme: authorization {} for {domain}: {detail}",
                        response.json["status"].as_str().unwrap_or_default()
                    )));
                }
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(msg(format!(
                    "acme: authorization polling timeout for {domain}"
                )));
            }
            tokio::time::sleep(
                response
                    .retry_after
                    .unwrap_or(Duration::from_secs(2))
                    // Local cap 60s: never shorten a server
                    // wait below this bound.
                    .min(Duration::from_secs(60)),
            )
            .await;
        }
    }

    /// ARI renewalInfo (RFC 9773): suggested window start as
    /// unix time, when the directory advertises it.
    pub(super) async fn ari_renew_at(&self, leaf: &LeafInfo) -> Option<i64> {
        let base = self.directory["renewalInfo"].as_str()?;
        // certID = base64url(AKI keyIdentifier) + "." +
        // base64url(serial DER integer bytes). AKI is read
        // from the stored leaf when present.
        let cert_pem = self.state.storage.load()?.0;
        let leaf_der = pem_blocks(&cert_pem, "CERTIFICATE").into_iter().next()?;
        let (_, cert) = x509_parser::parse_x509_certificate(&leaf_der).ok()?;
        let aki = cert
            .extensions()
            .iter()
            .find(|ext| ext.oid.to_id_string() == "2.5.29.35")
            .and_then(|ext| {
                // AuthorityKeyIdentifier ::= SEQUENCE { [0]
                // keyIdentifier OCTET STRING, ... }
                let (_, content, _) = der_read(ext.value)?;
                der_children(content)
                    .into_iter()
                    .find(|part| part.0 == 0x80)
                    .map(|part| part.1.to_vec())
            })?;
        let cert_id = format!("{}.{}", b64url(&aki), b64url(&leaf.serial_der));
        let url = format!("{}/{cert_id}", base.trim_end_matches('/'));
        let response = self
            .engine
            .host()
            .http_request_raw("GET", &url, &self.state.transport, &[], None)
            .await
            .ok()?;
        if response.status != 200 {
            return None;
        }
        let body: Value = serde_json::from_slice(&response.body).ok()?;
        let start = body["suggestedWindow"]["start"].as_str()?;
        parse_rfc3339(start)
    }
}

#[doc(hidden)]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
    aws_lc_rs::hmac::sign(&key, data).as_ref().to_vec()
}

/// RFC 3339 timestamp to unix seconds (ARI windows, order
/// expiry); fractional seconds and offsets handled.
pub(super) fn parse_rfc3339(text: &str) -> Option<i64> {
    let (date, rest) = text.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    let (time, offset) = if let Some(stripped) = rest.strip_suffix('Z') {
        (stripped, 0i64)
    } else if let Some(pos) = rest.rfind(['+', '-']) {
        let (time, offset_text) = rest.split_at(pos);
        let mut parts = offset_text[1..].split(':');
        let hours: i64 = parts.next()?.parse().ok()?;
        let minutes: i64 = parts.next().unwrap_or("0").parse().ok()?;
        let sign = if offset_text.starts_with('-') { -1 } else { 1 };
        (time, sign * (hours * 3600 + minutes * 60))
    } else {
        (rest, 0)
    };
    let time = time.split('.').next()?;
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second: i64 = time_parts.next().unwrap_or("0").parse().ok()?;
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second - offset)
}

// ----------------------------------------------------------------
// Cloudflare Origin CA (service/origin_ca/service.go)
// ----------------------------------------------------------------

pub(super) const ORIGIN_CA_ENDPOINT: &str = "https://api.cloudflare.com/client/v4/certificates";

pub(super) async fn origin_ca_obtain(
    engine: &Arc<ServiceManager>,
    state: &Arc<ProviderState>,
) -> Result<(String, String), CoreError> {
    origin_ca_obtain_at(engine, state, ORIGIN_CA_ENDPOINT).await
}

#[doc(hidden)]
pub async fn origin_ca_obtain_at(
    engine: &Arc<ServiceManager>,
    state: &Arc<ProviderState>,
    endpoint: &str,
) -> Result<(String, String), CoreError> {
    let options = &state.options;
    let key_kind = if options.request_type == "origin-ecc" {
        KeyKind::P256
    } else {
        KeyKind::Rsa2048
    };
    let key = SigningKey::generate(key_kind)?;
    let csr_der = build_csr(&key, &options.domain)?;
    let body = json!({
        "csr": pem_encode("CERTIFICATE REQUEST", &csr_der),
        "hostnames": options.domain,
        "request_type": options.request_type,
        "requested_validity": options.requested_validity,
    });
    let mut headers = vec![
        ("Accept".to_string(), "application/json".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
        (
            "User-Agent".to_string(),
            format!("sing-box/{}", env!("CARGO_PKG_VERSION")),
        ),
    ];
    if !options.api_token.is_empty() {
        headers.push((
            "Authorization".to_string(),
            format!("Bearer {}", options.api_token.0),
        ));
    } else {
        headers.push((
            "X-Auth-User-Service-Key".to_string(),
            options.origin_ca_key.0.clone(),
        ));
    }
    let response = engine
        .host()
        .http_request_raw(
            "POST",
            endpoint,
            &state.transport,
            &headers,
            Some(body.to_string().into_bytes()),
        )
        .await
        .map_err(|e| msg(format!("request certificate from Cloudflare: {e}")))?;
    let envelope: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let build_error = |status: u16| -> CoreError {
        let messages: Vec<String> = envelope["errors"]
            .as_array()
            .map(|errors| {
                errors
                    .iter()
                    .filter_map(|error| {
                        let message = error["message"].as_str()?;
                        if message.is_empty() {
                            return None;
                        }
                        match error["code"].as_i64() {
                            Some(code) if code != 0 => Some(format!("{message} (code {code})")),
                            _ => Some(message.to_string()),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !messages.is_empty() {
            return msg(format!(
                "Cloudflare Origin CA request failed: HTTP {status} {}",
                messages.join(", ")
            ));
        }
        let text = String::from_utf8_lossy(&response.body).trim().to_string();
        if text.is_empty() {
            msg(format!(
                "Cloudflare Origin CA request failed: HTTP {status}"
            ))
        } else {
            msg(format!(
                "Cloudflare Origin CA request failed: HTTP {status} {text}"
            ))
        }
    };
    if !(200..300).contains(&response.status) || envelope["success"].as_bool() != Some(true) {
        return Err(build_error(response.status));
    }
    let cert_pem = envelope["result"]["certificate"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if cert_pem.is_empty() {
        return Err(msg(
            "Cloudflare Origin CA response is missing certificate data",
        ));
    }
    let key_pem = key.to_pem();
    let leaf_der = pem_blocks(&cert_pem, "CERTIFICATE")
        .into_iter()
        .next()
        .ok_or_else(|| msg("parse issued certificate: empty chain"))?;
    let leaf =
        parse_leaf(&leaf_der).ok_or_else(|| msg("parse issued certificate: invalid leaf"))?;
    if !state.matches_domains(&leaf) {
        return Err(msg(
            "issued Cloudflare Origin CA certificate does not match requested hostnames or key type",
        ));
    }
    Ok((cert_pem, key_pem))
}
