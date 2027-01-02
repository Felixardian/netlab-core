//! The Rust node is the only Tailscale backend. The former Go tsnet
//! sidecar was removed; selecting it is an explicit start error,
//! never a silent fallback.
use super::*;

pub const BACKEND_ENV: &str = "SING_BOX_TAILSCALE_BACKEND";

pub struct TailscaleEndpoint {
    tag: String,
    #[cfg(feature = "with_tailscale")]
    native: std::sync::RwLock<Arc<native::Native>>,
    #[cfg(feature = "with_tailscale")]
    management: tokio::sync::Mutex<()>,
    #[cfg(feature = "with_tailscale")]
    restart: Restart,
}

#[cfg(feature = "with_tailscale")]
struct Restart {
    key_auth: bool,
    engine: std::sync::Weak<dyn DialContext>,
    options: TailscaleOptions,
    dialer: common::DialerOptions,
}

fn check_backend(value: Option<&std::ffi::OsStr>) -> Result<(), CoreError> {
    match value.map(|s| s.to_str()) {
        None | Some(Some("rust")) => {
            if cfg!(feature = "with_tailscale") {
                Ok(())
            } else {
                Err(msg(
                    "tailscale endpoint requires the with_tailscale feature",
                ))
            }
        }
        Some(Some("go")) => Err(msg(format!(
            "{BACKEND_ENV}=go is unsupported: the Go tsnet sidecar was removed; \
             unset it or set it to rust"
        ))),
        _ => Err(msg(format!("{BACKEND_ENV} must be rust"))),
    }
}

pub async fn start_endpoint(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: TailscaleOptions,
    dialer: common::DialerOptions,
) -> Result<Arc<TailscaleEndpoint>, CoreError> {
    check_backend(std::env::var_os(BACKEND_ENV).as_deref())?;
    #[cfg(feature = "with_tailscale")]
    {
        let mut options = options;
        let credential = std::mem::take(&mut options.auth_key);
        let restart = Restart {
            key_auth: !credential.is_empty(),
            engine: Arc::downgrade(&engine),
            options: options.clone(),
            dialer: dialer.clone(),
        };
        options.auth_key = credential;
        let native = native::Native::start(engine, tag.clone(), options, dialer).await?;
        Ok(Arc::new(TailscaleEndpoint {
            tag,
            native: std::sync::RwLock::new(Arc::new(native)),
            management: Default::default(),
            restart,
        }))
    }
    #[cfg(not(feature = "with_tailscale"))]
    {
        let _ = (engine, tag, options, dialer);
        unreachable!("check_backend rejects builds without with_tailscale")
    }
}

#[cfg(not(feature = "with_tailscale"))]
fn unavailable<T>() -> Result<T, CoreError> {
    Err(msg(
        "tailscale endpoint requires the with_tailscale feature",
    ))
}

impl TailscaleEndpoint {
    #[cfg(feature = "with_tailscale")]
    fn current(&self) -> Arc<native::Native> {
        self.native.read().unwrap().clone()
    }

    pub async fn select_exit(&self, id: &str) -> Result<(), CoreError> {
        #[cfg(feature = "with_tailscale")]
        {
            let _guard = self.management.lock().await;
            self.current().select_exit(id).await
        }
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = id;
            unavailable()
        }
    }

    pub async fn ping(&self, peer: IpAddr) -> Result<Duration, CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().ping(peer).await;
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = peer;
            unavailable()
        }
    }

    pub async fn change_login(&self, logout: bool) -> Result<(), CoreError> {
        #[cfg(all(feature = "with_tailscale", any(unix, windows)))]
        {
            let _guard = self.management.lock().await;
            let old = self.current();
            let engine = self
                .restart
                .engine
                .upgrade()
                .ok_or_else(|| msg("endpoint closed"))?;
            let options = self.restart.options.clone();
            if options.ephemeral && !logout {
                return Err(msg("interactive login requires persistent storage"));
            }
            if !old.is_closed() {
                old.end_session(logout).await?;
            }
            if options.ephemeral {
                return Ok(());
            }
            // An explicit login uses fresh interactive enrollment, never the
            // configured bootstrap credential. Keep the registry handle stable.
            let next = native::Native::start(
                engine,
                self.tag.clone(),
                options,
                self.restart.dialer.clone(),
            )
            .await?;
            *self.native.write().unwrap() = Arc::new(next);
            Ok(())
        }
        #[cfg(not(all(feature = "with_tailscale", any(unix, windows))))]
        {
            let _ = logout;
            Err(msg("Tailscale login unavailable on this platform"))
        }
    }

    pub async fn managed_certificate(
        &self,
        domain: &str,
        minimum: Duration,
    ) -> Result<(String, String), CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().managed_certificate(domain, minimum).await;
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = (domain, minimum);
            unavailable()
        }
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }
    pub fn prefers_name(&self, name: &str, search: bool) -> bool {
        #[cfg(feature = "with_tailscale")]
        return self.current().node.prefers_name(name, search);
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = (name, search);
            false
        }
    }
    pub(super) fn prefers_ip(&self, ip: IpAddr) -> bool {
        #[cfg(feature = "with_tailscale")]
        return self.current().node.prefers_address(ip);
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = ip;
            false
        }
    }

    pub fn interface_updated(&self) -> Result<(), CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().rebind();
        #[cfg(not(feature = "with_tailscale"))]
        unavailable()
    }
    pub fn management_status(&self) -> Result<adapter::service::ManagementStatus, CoreError> {
        #[cfg(feature = "with_tailscale")]
        return Ok(self.current().management_status(self.restart.key_auth));
        #[cfg(not(feature = "with_tailscale"))]
        unavailable()
    }

    pub fn cached_status(&self) -> TailscaleStatus {
        #[cfg(feature = "with_tailscale")]
        return self.current().status();
        #[cfg(not(feature = "with_tailscale"))]
        TailscaleStatus::default()
    }
    pub async fn status(&self) -> Result<TailscaleStatus, CoreError> {
        #[cfg(feature = "with_tailscale")]
        return Ok(self.current().status());
        #[cfg(not(feature = "with_tailscale"))]
        unavailable()
    }
    /// Only used by the encrypted netmap DNS transport.
    pub async fn dial_dns_resolver(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().dial_resolver(dst).await;
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = dst;
            unavailable()
        }
    }
    pub async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxStream, CoreError> {
        self.dial_tcp_exit(dst, None).await
    }
    pub async fn dial_tcp_exit(
        &self,
        dst: SocketAddr,
        exit: Option<&str>,
    ) -> Result<BoxStream, CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().dial(dst, exit).await;
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = (dst, exit);
            unavailable()
        }
    }
    pub async fn listen_packet(&self) -> Result<PacketConn, CoreError> {
        self.listen_packet_exit(None).await
    }
    pub async fn listen_packet_exit(&self, exit: Option<&str>) -> Result<PacketConn, CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().packet(exit).await;
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = exit;
            unavailable()
        }
    }
    pub async fn listen_udp(&self, address: &str) -> Result<i64, CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().listen_udp(address).await;
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = address;
            unavailable()
        }
    }
    pub async fn close_listener(&self, id: i64) -> Result<(), CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().close_listener(id).await;
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = id;
            unavailable()
        }
    }
    pub async fn dns_exchange(
        &self,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, CoreError> {
        #[cfg(feature = "with_tailscale")]
        {
            let _ = timeout;
            self.current().magic(query)
        }
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = (query, timeout);
            unavailable()
        }
    }
    pub async fn cert_pair(&self, domain: &str) -> Result<(String, String), CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().cert_pair(domain).await;
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = domain;
            unavailable()
        }
    }
    pub fn set_keep_idle_connections(&self, keep: bool) {
        #[cfg(feature = "with_tailscale")]
        self.current().on_demand.set_keep_idle_connections(keep);
        #[cfg(not(feature = "with_tailscale"))]
        let _ = keep;
    }
    pub async fn peers(&self) -> Result<TailscalePeers, CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().peers();
        #[cfg(not(feature = "with_tailscale"))]
        unavailable()
    }
    pub async fn node_keys(&self) -> Result<Vec<[u8; 32]>, CoreError> {
        #[cfg(feature = "with_tailscale")]
        return self.current().keys();
        #[cfg(not(feature = "with_tailscale"))]
        unavailable()
    }
    pub async fn ssh_session(&self, request: Value) -> Result<SidecarSession, CoreError> {
        #[cfg(all(feature = "with_tailscale", unix))]
        return self.current().ssh_session(request).await;
        #[cfg(all(feature = "with_tailscale", not(unix)))]
        {
            let _ = request;
            Err(msg("native Tailscale needs Unix socket protection"))
        }
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = request;
            unavailable()
        }
    }
    pub async fn taildrop_send(&self, request: Value) -> Result<SidecarSession, CoreError> {
        #[cfg(all(feature = "with_tailscale", unix))]
        return self.current().taildrop_send(request).await;
        #[cfg(all(feature = "with_tailscale", not(unix)))]
        {
            let _ = request;
            Err(msg("native Tailscale needs Unix socket protection"))
        }
        #[cfg(not(feature = "with_tailscale"))]
        {
            let _ = request;
            unavailable()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backend_choice_is_explicit_and_fail_closed() {
        assert_eq!(
            check_backend(None).is_ok(),
            cfg!(feature = "with_tailscale")
        );
        assert_eq!(
            check_backend(Some("rust".as_ref())).is_ok(),
            cfg!(feature = "with_tailscale")
        );
        let err = check_backend(Some("go".as_ref())).unwrap_err().to_string();
        assert!(
            err.contains("unsupported") && err.contains("removed"),
            "{err}"
        );
        assert!(check_backend(Some("auto".as_ref())).is_err());
        assert!(check_backend(Some("".as_ref())).is_err());
    }
}
