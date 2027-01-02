//! One ACME account per native node, one in-flight order at a time. All HTTP
//! uses the guarded host transport. DNS updates use the registered TS2021 link.
use super::*;
use bytes::Bytes;
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, HttpClient,
    Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    RootCertStore,
};
use sdk::Zeroizing;
use sha2::{Digest, Sha256};

fn roots() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}
fn acme_error(_: instant_acme::Error) -> CoreError {
    msg("native ACME request failed")
}
struct Https(Underlay);
impl HttpClient for Https {
    fn request(
        &self,
        mut req: http::Request<BodyWrapper<Bytes>>,
    ) -> adapter::BoxFuture<'static, Result<BytesResponse, instant_acme::Error>> {
        let network = self.0.clone();
        Box::pin(async move {
            use hyper_util::rt::TokioIo;
            use instant_acme::Error::Str;
            const HOST: &str = "acme-v02.api.letsencrypt.org";
            if req.uri().scheme_str() != Some("https")
                || req.uri().authority().map(|a| a.as_str()) != Some(HOST)
            {
                return Err(Str("unexpected ACME origin"));
            }
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| Str("ACME TLS configuration"))?
            .with_root_certificates(roots())
            .with_no_client_auth();
            let tcp = network
                .connect_control(HOST, 443)
                .await
                .map_err(|_| Str("ACME dial"))?;
            let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                .connect(
                    ServerName::try_from(HOST).map_err(|_| Str("ACME name"))?,
                    tcp,
                )
                .await
                .map_err(|_| Str("ACME TLS"))?;
            let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|_| Str("ACME HTTP"))?;
            runtime::spawn_scoped(async move {
                let _ = connection.await;
            });
            *req.uri_mut() = req
                .uri()
                .path_and_query()
                .ok_or(Str("ACME path"))?
                .as_str()
                .parse()?;
            req.headers_mut()
                .insert(http::header::HOST, http::HeaderValue::from_static(HOST));
            req.headers_mut().insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("close"),
            );
            let rsp = sender
                .send_request(req)
                .await
                .map_err(|_| Str("ACME transport"))?;
            Ok(BytesResponse::from(
                rsp.map(|b| http_body_util::Limited::new(b, 1024 * 1024)),
            ))
        })
    }
}

fn authorized(domains: &[String], input: &str) -> Result<String, CoreError> {
    let name = input.strip_suffix('.').unwrap_or(input);
    let valid = |d: &str| {
        let host = d.strip_prefix("*.").unwrap_or(d);
        d.len() <= 253
            && host.contains('.')
            && host.split('.').all(|part| {
                !part.is_empty()
                    && part.len() <= 63
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    };
    let mut candidates = domains.iter().filter(|d| {
        valid(d)
            && (name.eq_ignore_ascii_case(d)
                || d.split_once('.')
                    .is_some_and(|(label, _)| label != "*" && label.eq_ignore_ascii_case(name)))
    });
    let result = candidates
        .next()
        .ok_or_else(|| msg("no certificate grant for this domain"))?;
    if candidates.any(|d| !d.eq_ignore_ascii_case(result)) {
        return Err(msg("ambiguous certificate label"));
    }
    Ok(result.to_ascii_lowercase())
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Pair {
    chain: String,
    key: String,
}
impl Drop for Pair {
    fn drop(&mut self) {
        use native_ts::node::Zeroize;
        self.key.zeroize();
    }
}
impl Pair {
    fn export(&self) -> (String, String) {
        (self.chain.clone(), self.key.clone())
    }
    #[cfg(test)]
    fn check(&self, domain: &str, roots: RootCertStore) -> Result<bool, CoreError> {
        self.check_for(domain, roots, Duration::ZERO)
    }
    fn check_for(
        &self,
        domain: &str,
        roots: RootCertStore,
        minimum: Duration,
    ) -> Result<bool, CoreError> {
        use rustls::client::danger::ServerCertVerifier;
        let invalid = || msg("invalid native certificate chain, name, validity or key");
        let chain = CertificateDer::pem_slice_iter(self.chain.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid())?;
        let leaf = chain.first().ok_or_else(invalid)?;
        let key = PrivateKeyDer::from_pem_slice(self.key.as_bytes()).map_err(|_| invalid())?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certified = rustls::sign::CertifiedKey::from_der(chain.clone(), key, &provider)
            .map_err(|_| invalid())?;
        certified.keys_match().map_err(|_| invalid())?;
        let now = UnixTime::now();
        let (_, parsed) =
            x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|_| invalid())?;
        let start = parsed.validity().not_before.timestamp();
        let end = parsed.validity().not_after.timestamp();
        let sans = parsed
            .subject_alternative_name()
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        let has_name = sans.value.general_names.iter().any(|n| match n {
            x509_parser::extensions::GeneralName::DNSName(d) => d.eq_ignore_ascii_case(domain),
            _ => false,
        });
        if !has_name {
            return Err(invalid());
        }
        let name = domain.replacen("*.", "probe.", 1);
        let verifier =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|_| invalid())?;
        verifier
            .verify_server_cert(
                leaf,
                &chain[1..],
                &ServerName::try_from(name).map_err(|_| invalid())?,
                &[],
                now,
            )
            .map_err(|_| invalid())?;
        let remaining = end.saturating_sub(now.as_secs() as i64);
        Ok(remaining > (end - start) / 3 && remaining.max(0) as u64 >= minimum.as_secs())
    }
}

#[derive(Default)]
struct State {
    account: Option<Account>,
    pairs: HashMap<String, Pair>,
}
pub(super) struct Manager {
    state: tokio::sync::Mutex<State>,
    directory: Option<PathBuf>,
    crypto: Option<platform::HostStorageCrypto>,
}
impl Manager {
    pub(super) fn new(
        opts: &TailscaleOptions,
        crypto: Option<platform::HostStorageCrypto>,
    ) -> Self {
        let directory = if opts.ephemeral {
            None
        } else {
            let state = expand_env(&opts.state_directory);
            let path = if state.is_empty() {
                PathBuf::from("tailscale")
            } else {
                PathBuf::from(state.trim())
            };
            Some(path.join("native-certs"))
        };
        Self {
            state: Default::default(),
            directory,
            crypto,
        }
    }
    fn load<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<Option<T>, CoreError> {
        let Some(path) = &self.directory else {
            return Ok(None);
        };
        #[cfg(not(unix))]
        {
            let _ = (path, name);
            Err(msg("certificate storage requires Unix"))
        }
        #[cfg(unix)]
        {
            let Some(raw) = files::Dir::open(path)?.read_secret(name)? else {
                return Ok(None);
            };
            let clear = match &self.crypto {
                Some(provider) => Zeroizing::new(
                    provider(false, name.as_bytes(), &raw)
                        .map_err(|_| msg("open native certificate cache"))?,
                ),
                None => raw,
            };
            serde_json::from_slice(&clear)
                .map(Some)
                .map_err(|_| msg("invalid native certificate cache"))
        }
    }
    fn store(&self, name: &str, data: &impl serde::Serialize) -> Result<(), CoreError> {
        let Some(path) = &self.directory else {
            return Ok(());
        };
        #[cfg(not(unix))]
        {
            let _ = (name, path, data);
            Err(msg("certificate storage requires Unix"))
        }
        #[cfg(unix)]
        {
            let clear = Zeroizing::new(
                serde_json::to_vec(data).map_err(|_| msg("serialize certificate cache"))?,
            );
            let raw = match &self.crypto {
                Some(provider) => Zeroizing::new(
                    provider(true, name.as_bytes(), &clear)
                        .map_err(|_| msg("seal native certificate cache"))?,
                ),
                None => clear,
            };
            Arc::new(files::Dir::open(path)?).replace_secret(name, &raw)?;
            Ok(())
        }
    }
    async fn account(&self, http: Box<dyn HttpClient>) -> Result<Account, CoreError> {
        let builder = Account::builder_with_http(http);
        const ACCOUNT: &str = "account.v1";
        if let Some(credentials) = self.load(ACCOUNT)? {
            return builder
                .from_credentials(credentials)
                .await
                .map_err(acme_error);
        }
        let request = NewAccount {
            contact: &[],
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let (account, credentials) = builder
            .create(&request, LetsEncrypt::Production.url().to_owned(), None)
            .await
            .map_err(acme_error)?;
        self.store(ACCOUNT, &credentials)?;
        Ok(account)
    }
    pub(super) async fn get(
        &self,
        node: &Node,
        input: &str,
        minimum: Duration,
    ) -> Result<(String, String), CoreError> {
        let mut cache = self.state.lock().await;
        let grant = || {
            node.snapshot()
                .map(|s| s.cert_domains)
                .ok_or_else(|| msg("native control map unavailable"))
        };
        let domains = grant()?;
        let domain = authorized(&domains, input)?;
        cache.pairs.retain(|k, _| domains.contains(k));
        let name = format!("pair-{:x}.v1", Sha256::digest(domain.as_bytes()));
        if !cache.pairs.contains_key(&domain) {
            if let Some(pair) = self.load(&name)? {
                cache.pairs.insert(domain.clone(), pair);
            }
        }
        if let Some(pair) = cache.pairs.get(&domain) {
            if pair.check_for(&domain, roots(), minimum).unwrap_or(false)
                && grant()?.contains(&domain)
            {
                return Ok(pair.export());
            }
        }
        if cache.account.is_none() {
            cache.account = Some(self.account(Box::new(Https(node.underlay()))).await?);
        }
        let account = cache
            .account
            .as_ref()
            .ok_or_else(|| msg("missing ACME account"))?;
        let pair = issue(account, &domain, |txt| {
            let domain = &domain;
            async move { node.set_challenge(domain, &txt).await.map_err(msg) }
        })
        .await?;
        if !pair.check_for(&domain, roots(), minimum)? || !grant()?.contains(&domain) {
            return Err(msg("certificate renewal invalid or grant withdrawn"));
        }
        self.store(&name, &pair)?;
        let result = pair.export();
        cache.pairs.insert(domain, pair);
        Ok(result)
    }
}

async fn issue<F: std::future::Future<Output = Result<(), CoreError>>>(
    account: &Account,
    domain: &str,
    publish: impl Fn(String) -> F,
) -> Result<Pair, CoreError> {
    let ids = [Identifier::Dns(domain.to_owned())];
    let mut order = account
        .new_order(&NewOrder::new(&ids))
        .await
        .map_err(acme_error)?;
    let mut authorizations = order.authorizations();
    let mut count = 0;
    while let Some(auth) = authorizations.next().await {
        let mut auth = auth.map_err(acme_error)?;
        count += 1;
        if count > 1 || !auth.identifier().to_string().eq_ignore_ascii_case(domain) {
            return Err(msg("unexpected ACME authorization"));
        }
        match auth.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            _ => return Err(msg("ACME authorization refused")),
        }
        let mut challenge = auth
            .challenge(ChallengeType::Dns01)
            .ok_or_else(|| msg("DNS-01 challenge unavailable"))?;
        publish(challenge.key_authorization().dns_value()).await?;
        challenge.set_ready().await.map_err(acme_error)?;
    }
    let retry = RetryPolicy::default();
    if count != 1 || order.poll_ready(&retry).await.map_err(acme_error)? != OrderStatus::Ready {
        return Err(msg("ACME order not ready"));
    }
    let mut params = rcgen::CertificateParams::new(vec![domain.to_owned()])
        .map_err(|_| msg("certificate domain"))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key = rcgen::KeyPair::generate().map_err(|_| msg("generate certificate key"))?;
    let csr = params
        .serialize_request(&key)
        .map_err(|_| msg("generate CSR"))?;
    order
        .finalize_csr(csr.der().as_ref())
        .await
        .map_err(acme_error)?;
    let chain = order.poll_certificate(&retry).await.map_err(acme_error)?;
    Ok(Pair {
        chain,
        key: key.serialize_pem(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use http_body_util::{BodyExt, Full};
    use std::sync::atomic::{AtomicBool, Ordering};
    const DOMAIN: &str = "box.lab.invalid";
    #[test]
    fn exact_grant_and_unambiguous_short_name_only() {
        let mut grants = vec![DOMAIN.to_owned()];
        assert_eq!(authorized(&grants, "BOX.").unwrap(), DOMAIN);
        assert_eq!(authorized(&grants, "BOX.Lab.INVALID.").unwrap(), DOMAIN);
        for bad in [
            "",
            "*",
            "extra.box.lab.invalid",
            "box.lab.invalid..",
            "a/b",
            "bad\\0name",
        ] {
            assert!(authorized(&grants, bad).is_err());
        }
        grants.push("box.other.invalid".to_owned());
        assert!(authorized(&grants, "box").is_err());
        assert!(authorized(&[], DOMAIN).is_err());
    }

    struct Ca {
        key: rcgen::KeyPair,
        root: rcgen::Certificate,
        published: AtomicBool,
        certificate: Mutex<Option<String>>,
    }
    struct Mock(Arc<Ca>);
    impl HttpClient for Mock {
        fn request(
            &self,
            req: http::Request<BodyWrapper<Bytes>>,
        ) -> adapter::BoxFuture<'static, Result<BytesResponse, instant_acme::Error>> {
            let ca = self.0.clone();
            Box::pin(async move {
                let path = req.uri().path().to_owned();
                let mut response = http::Response::builder().header("replay-nonce", "bm9uY2U");
                let url = |p: &str| format!("https://ca.invalid/{p}");
                let order = |s: &str| json!({"status":s,"authorizations":[url("auth")],"finalize":url("final"),"certificate":url("chain")});
                let challenge = json!({"type":"dns-01","status":"pending","url":url("challenge"),"token":"synthetic"});
                let body=match path.as_str(){
                    "/directory"=>json!({"newNonce":url("nonce"),"newAccount":url("account"),"newOrder":url("new")}).to_string(),
                    "/nonce"=>String::new(),
                    "/account"=>{response=response.status(201).header("location",url("user")); "{}".into()},
                    "/new"=>{response=response.status(201).header("location",url("order")); order("pending").to_string()},
                    "/auth"=>json!({"identifier":{"type":"dns","value":DOMAIN},"status":"pending","challenges":[challenge]}).to_string(),
                    "/challenge"=>{
                        assert!(ca.published.load(Ordering::SeqCst));
                        challenge.to_string()
                    }
                    "/order"=>order(if ca.certificate.lock().unwrap().is_some(){"valid"}else{"ready"}).to_string(),
                    "/final"=>{
                        let data=req.into_body().collect().await.unwrap().to_bytes();
                        let jws:Value=serde_json::from_slice(&data).unwrap();
                        let payload=URL_SAFE_NO_PAD.decode(jws["payload"].as_str().unwrap()).unwrap();
                        let payload:Value=serde_json::from_slice(&payload).unwrap();
                        let csr=URL_SAFE_NO_PAD.decode(payload["csr"].as_str().unwrap()).unwrap();
                        let csr=rcgen::CertificateSigningRequestParams::from_der(&csr.into()).unwrap();
                        let issued=csr.signed_by(&ca.root,&ca.key).unwrap();
                        *ca.certificate.lock().unwrap()=Some(issued.pem());
                        order("valid").to_string()
                    }
                    "/chain"=>ca.certificate.lock().unwrap().clone().unwrap(),
                    _=>return Err(instant_acme::Error::Str("unexpected URL")),
                };
                Ok(response.body(Full::new(Bytes::from(body))).unwrap().into())
            })
        }
    }
    #[tokio::test]
    async fn acme_dns01_real_csr_chain_key_and_tls() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = params.self_signed(&key).unwrap();
        let mut trust = RootCertStore::empty();
        trust.add(root.der().clone()).unwrap();
        let ca = Arc::new(Ca {
            key,
            root,
            published: AtomicBool::new(false),
            certificate: Default::default(),
        });
        let manager = Manager::new(
            &TailscaleOptions {
                ephemeral: true,
                ..Default::default()
            },
            None,
        );
        let account = manager.account(Box::new(Mock(ca.clone()))).await.unwrap();
        assert!(issue(&account, DOMAIN, |_| async { Err(msg("withdrawn")) })
            .await
            .is_err());
        assert!(!ca.published.load(Ordering::SeqCst));
        let mut pair = issue(&account, DOMAIN, |txt| {
            let ca = ca.clone();
            async move {
                assert_eq!(URL_SAFE_NO_PAD.decode(txt).unwrap().len(), 32);
                ca.published.store(true, Ordering::SeqCst);
                Ok(())
            }
        })
        .await
        .unwrap();
        assert!(pair.check(DOMAIN, trust.clone()).unwrap());
        assert!(pair
            .check_for(DOMAIN, trust.clone(), Duration::from_secs(1))
            .unwrap());
        assert!(!pair
            .check_for(DOMAIN, trust.clone(), Duration::MAX)
            .unwrap());
        assert!(pair.check("other.invalid", trust.clone()).is_err());
        assert!(pair.check(DOMAIN, roots()).is_err());
        let (cert, key) = pair.export();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(trust.clone())
            .with_no_client_auth();
        let (a, b) = tokio::io::duplex(65536);
        let (left, right) = tokio::join!(
            tokio_rustls::TlsAcceptor::from(Arc::new(server)).accept(a),
            tokio_rustls::TlsConnector::from(Arc::new(client))
                .connect(ServerName::try_from(DOMAIN).unwrap(), b)
        );
        let (left, right) = (left.unwrap(), right.unwrap());
        assert_eq!(
            right.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            left.get_ref().1.negotiated_cipher_suite(),
            right.get_ref().1.negotiated_cipher_suite()
        );
        assert_eq!(right.get_ref().1.alpn_protocol(), None);
        pair.key = rcgen::KeyPair::generate().unwrap().serialize_pem();
        assert!(pair.check(DOMAIN, trust).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn private_atomic_cache_rejects_symlinks_and_failed_decryption() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("netlab-cache-{}", u64::from_le_bytes(random)));
        let opts = TailscaleOptions {
            state_directory: dir.display().to_string(),
            ..Default::default()
        };
        let manager = Manager::new(&opts, None);
        manager.store("sample", &1u32).unwrap();
        manager.store("sample", &2u32).unwrap();
        let file = dir.join("native-certs/sample");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(manager.load::<u32>("sample").unwrap(), Some(2));
        let denied = Manager::new(
            &opts,
            Some(Arc::new(|_, _, _| {
                Err(io::ErrorKind::PermissionDenied.into())
            })),
        );
        assert!(denied.load::<u32>("sample").is_err());
        symlink(&file, dir.join("native-certs/alias")).unwrap();
        assert!(manager.load::<u32>("alias").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
