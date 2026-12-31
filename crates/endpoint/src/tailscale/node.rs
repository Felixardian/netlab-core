//! Split from `tailscale.rs` (layout batch 6a, pure move).

#[allow(unused_imports)]
use super::*;

pub const LIB_ENV: &str = "SING_BOX_TSNET_LIB";
pub(super) const ABI_VERSION: i64 = 1;
pub(super) const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

// ----------------------------------------------------------------
// Sidecar library loading (dlopen via libc; no link-time Go)
// ----------------------------------------------------------------

pub(super) type FnVersion = unsafe extern "C" fn() -> *mut c_char;
pub(super) type FnStart = unsafe extern "C" fn(*const c_char) -> *mut c_char;
pub(super) type FnHandle = unsafe extern "C" fn(i64) -> *mut c_char;
pub(super) type FnHandleReq = unsafe extern "C" fn(i64, *const c_char) -> *mut c_char;
pub(super) type FnCloseListener = unsafe extern "C" fn(i64, i64) -> *mut c_char;
pub(super) type FnFree = unsafe extern "C" fn(*mut c_char);

pub(super) struct Sidecar {
    pub(super) path: PathBuf,
    // Kept alive for the process lifetime: unloading a Go
    // c-shared library is not supported by the Go runtime.
    pub(super) _lib: *mut c_void,
    pub(super) version: FnVersion,
    ssh_child: Option<FnStart>,
    pub(super) start: FnStart,
    pub(super) status: FnHandle,
    pub(super) dial: FnHandleReq,
    pub(super) listen: FnHandleReq,
    pub(super) close_listener: FnCloseListener,
    pub(super) dns: FnHandleReq,
    pub(super) cert: FnHandleReq,
    pub(super) set_suspended: FnHandleReq,
    pub(super) close: FnHandle,
    pub(super) free: FnFree,
    // Optional ABI v1 extensions; None when the loaded
    // library predates them.
    pub(super) rebind: Option<FnHandle>,
    pub(super) peers: Option<FnHandle>,
    pub(super) ssh: Option<FnHandleReq>,
    pub(super) taildrop_send: Option<FnHandleReq>,
}

// The function pointers are immutable after load and the Go
// sidecar is internally synchronized.
unsafe impl Send for Sidecar {}
unsafe impl Sync for Sidecar {}

pub(super) fn lib_file_names() -> &'static [&'static str] {
    if cfg!(target_os = "macos") || cfg!(target_os = "ios") {
        &["libsbtsnet.dylib", "libsbtsnet.so"]
    } else if cfg!(windows) {
        &["sbtsnet.dll"]
    } else {
        &["libsbtsnet.so"]
    }
}

/// Candidate library paths in search order. An explicit
/// `$SING_BOX_TSNET_LIB` is the only candidate: a typo there
/// must fail loudly instead of silently loading another copy.
pub fn sidecar_candidates() -> Vec<PathBuf> {
    if let Ok(explicit) = std::env::var(LIB_ENV) {
        if !explicit.is_empty() {
            return vec![PathBuf::from(explicit)];
        }
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in lib_file_names() {
                candidates.push(dir.join(name));
            }
        }
    }
    for name in lib_file_names() {
        candidates.push(PathBuf::from(name));
    }
    candidates
}

pub(super) fn load_sidecar() -> Result<Arc<Sidecar>, CoreError> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<Sidecar>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let candidates = sidecar_candidates();
    {
        let cache = cache.lock().unwrap();
        for candidate in &candidates {
            if let Some(sidecar) = cache.get(candidate) {
                return Ok(sidecar.clone());
            }
        }
    }
    let mut errors = Vec::new();
    for candidate in &candidates {
        match Sidecar::open(candidate) {
            Ok(sidecar) => {
                let sidecar = Arc::new(sidecar);
                cache
                    .lock()
                    .unwrap()
                    .insert(candidate.clone(), sidecar.clone());
                return Ok(sidecar);
            }
            Err(error) => errors.push(format!("{}: {error}", candidate.display())),
        }
    }
    Err(msg(format!(
        "tailscale endpoint: tsnet sidecar library not found/loadable (set {LIB_ENV} to the libsbtsnet path or place it beside the executable); tried: {}",
        errors.join("; ")
    )))
}

impl Sidecar {
    #[cfg(unix)]
    pub(super) fn open(path: &Path) -> Result<Sidecar, String> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| "path contains NUL".to_string())?;
        let lib = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if lib.is_null() {
            return Err(dl_error());
        }
        macro_rules! optional_symbol {
            ($name:literal, $ty:ty) => {{
                let c_name = CString::new($name).unwrap();
                let ptr = unsafe { libc::dlsym(lib, c_name.as_ptr()) };
                if ptr.is_null() {
                    None
                } else {
                    Some(unsafe { std::mem::transmute::<*mut c_void, $ty>(ptr) })
                }
            }};
        }
        macro_rules! symbol {
            ($name:literal, $ty:ty) => {{
                let c_name = CString::new($name).unwrap();
                let ptr = unsafe { libc::dlsym(lib, c_name.as_ptr()) };
                if ptr.is_null() {
                    return Err(format!("missing symbol {} ({})", $name, dl_error()));
                }
                unsafe { std::mem::transmute::<*mut c_void, $ty>(ptr) }
            }};
        }
        let sidecar = Sidecar {
            path: path.to_path_buf(),
            _lib: lib,
            version: symbol!("SbTsnetVersion", FnVersion),
            ssh_child: optional_symbol!("SbTsnetSSHChild", FnStart),
            start: symbol!("SbTsnetStart", FnStart),
            status: symbol!("SbTsnetStatus", FnHandle),
            dial: symbol!("SbTsnetDial", FnHandleReq),
            listen: symbol!("SbTsnetListen", FnHandleReq),
            close_listener: symbol!("SbTsnetCloseListener", FnCloseListener),
            dns: symbol!("SbTsnetDNS", FnHandleReq),
            cert: symbol!("SbTsnetCert", FnHandleReq),
            set_suspended: symbol!("SbTsnetSetSuspended", FnHandleReq),
            close: symbol!("SbTsnetClose", FnHandle),
            free: symbol!("SbTsnetFree", FnFree),
            rebind: optional_symbol!("SbTsnetRebind", FnHandle),
            peers: optional_symbol!("SbTsnetPeers", FnHandle),
            ssh: optional_symbol!("SbTsnetSSH", FnHandleReq),
            taildrop_send: optional_symbol!("SbTsnetTaildropSend", FnHandleReq),
        };
        let version = sidecar.call0(sidecar.version)?;
        let abi = version.get("abi").and_then(Value::as_i64).unwrap_or(0);
        if abi != ABI_VERSION {
            return Err(format!(
                "ABI version mismatch: library reports {abi}, host requires {ABI_VERSION}"
            ));
        }
        Ok(sidecar)
    }

    #[cfg(not(unix))]
    pub(super) fn open(_path: &Path) -> Result<Sidecar, String> {
        Err("dynamic loading of the tsnet sidecar is not implemented on this platform".into())
    }

    pub(super) fn take_reply(&self, ptr: *mut c_char) -> Result<Value, String> {
        if ptr.is_null() {
            return Err("sidecar returned null".into());
        }
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { (self.free)(ptr) };
        let value: Value =
            serde_json::from_str(&text).map_err(|e| format!("sidecar reply is not JSON: {e}"))?;
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            return Err(error.to_string());
        }
        Ok(value)
    }

    pub(super) fn call0(&self, f: FnVersion) -> Result<Value, String> {
        self.take_reply(unsafe { f() })
    }

    pub(super) fn call_start(&self, config: &Value) -> Result<Value, CoreError> {
        let raw = CString::new(config.to_string()).map_err(|_| msg("config contains NUL"))?;
        self.take_reply(unsafe { (self.start)(raw.as_ptr()) })
            .map_err(msg)
    }

    pub(super) fn call_handle(&self, f: FnHandle, handle: i64) -> Result<Value, CoreError> {
        self.take_reply(unsafe { f(handle) }).map_err(msg)
    }

    pub(super) fn call_req(
        &self,
        f: FnHandleReq,
        handle: i64,
        request: &Value,
    ) -> Result<Value, CoreError> {
        let raw = CString::new(request.to_string()).map_err(|_| msg("request contains NUL"))?;
        self.take_reply(unsafe { f(handle, raw.as_ptr()) })
            .map_err(msg)
    }
}

#[cfg(unix)]
pub(super) fn dl_error() -> String {
    let ptr = unsafe { libc::dlerror() };
    if ptr.is_null() {
        "dlopen failed".into()
    } else {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

// ----------------------------------------------------------------
// Endpoint
// ----------------------------------------------------------------

pub(super) struct GoEndpoint {
    pub(super) tag: String,
    pub(super) sidecar: Arc<Sidecar>,
    pub(super) handle: i64,
    // Weak: the engine owns this endpoint; a strong reference
    // would cycle and the sidecar node would never close.
    pub(super) engine: std::sync::Weak<dyn DialContext>,
    pub(super) on_demand: Arc<OnDemandController>,
    pub(super) udp_timeout: Option<Duration>,
    pub(super) dial_timeout: Duration,
    pub(super) status: Mutex<TailscaleStatus>,
    pub(super) tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    /// DERP admission node keys, refreshed at most every
    /// few seconds (official HasNodeKey reads the live
    /// netmap; the sidecar status call is the expensive
    /// part).
    pub(super) node_keys_cache: Mutex<Option<(std::time::Instant, Vec<[u8; 32]>)>>,
}

impl Drop for GoEndpoint {
    fn drop(&mut self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        // Closing tsnet can block; never block a drop.
        std::thread::spawn(move || {
            let _ = sidecar.call_handle(sidecar.close, handle);
        });
    }
}

impl GoEndpoint {
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Called from the engine's blocking pool, never under the endpoint
    /// registry lock. Older ABI v1 libraries lack this optional operation.
    pub fn interface_updated(&self) -> Result<(), CoreError> {
        let rebind = self.require_symbol(self.sidecar.rebind, "SbTsnetRebind")?;
        let reply = self.sidecar.call_handle(rebind, self.handle)?;
        if reply.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(msg("tsnet rebind was not acknowledged"));
        }
        Ok(())
    }

    pub fn cached_status(&self) -> TailscaleStatus {
        self.status.lock().unwrap().clone()
    }

    /// Fresh status from the sidecar (also refreshes the
    /// cached copy used for local_addresses).
    pub async fn status(&self) -> Result<TailscaleStatus, CoreError> {
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        let value =
            tokio::task::spawn_blocking(move || sidecar.call_handle(sidecar.status, handle))
                .await
                .map_err(|e| msg(format!("tailscale status task: {e}")))??;
        let status = TailscaleStatus::from_json(&value);
        *self.status.lock().unwrap() = status.clone();
        Ok(status)
    }

    pub(super) async fn sidecar_req(
        &self,
        f: FnHandleReq,
        request: Value,
    ) -> Result<Value, CoreError> {
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        tokio::task::spawn_blocking(move || sidecar.call_req(f, handle, &request))
            .await
            .map_err(|e| msg(format!("tailscale sidecar task: {e}")))?
    }

    /// Dial with a parameterized-reference exit_node
    /// selection; the sidecar validates it against the
    /// configured exit node and errors explicitly when it
    /// cannot select it (tsnet has no per-dial exit node).
    pub async fn dial_tcp_exit(
        &self,
        dst: SocketAddr,
        exit_node: Option<&str>,
    ) -> Result<BoxStream, CoreError> {
        let lease = self
            .on_demand
            .acquire()
            .ok_or_else(|| msg(format!("tailscale endpoint {}: closed", self.tag)))?;
        let reply = self
            .sidecar_req(
                self.sidecar.dial,
                json!({
                    "network": "tcp",
                    "address": dst.to_string(),
                    "timeout_ms": self.dial_timeout.as_millis() as u64,
                    "exit_node": exit_node.unwrap_or_default(),
                }),
            )
            .await?;
        let stream = connect_loopback(&reply).await?;
        if self.on_demand.enabled() {
            Ok(Box::pin(LeaseStream {
                inner: stream,
                _lease: lease,
            }))
        } else {
            Ok(stream)
        }
    }

    pub async fn listen_packet_exit(
        &self,
        exit_node: Option<&str>,
    ) -> Result<PacketConn, CoreError> {
        let lease = self
            .on_demand
            .acquire()
            .ok_or_else(|| msg(format!("tailscale endpoint {}: closed", self.tag)))?;
        let reply = self
            .sidecar_req(
                self.sidecar.dial,
                json!({
                    "network": "udp",
                    "address": "0.0.0.0:0",
                    "timeout_ms": self.dial_timeout.as_millis() as u64,
                    "exit_node": exit_node.unwrap_or_default(),
                }),
            )
            .await?;
        let conn = framed_conn(&reply, self.udp_timeout, None).await?;
        if self.on_demand.enabled() {
            Ok(Arc::new(LeasePacketConn {
                inner: conn,
                _lease: lease,
            }))
        } else {
            Ok(conn)
        }
    }

    /// Explicit UDP listener on the tailnet; datagrams are
    /// forwarded to the engine router (official device
    /// handler). Returns the sidecar listener id.
    pub async fn listen_udp(&self, address: &str) -> Result<i64, CoreError> {
        let token = new_token();
        let reply = self
            .sidecar_req(
                self.sidecar.listen,
                json!({
                    "network": "udp",
                    "address": address,
                    "callback": "127.0.0.1:0",
                    "token": token,
                }),
            )
            .await?;
        let listener_id = reply
            .get("listener_id")
            .and_then(Value::as_i64)
            .ok_or_else(|| msg("tailscale listen udp: missing listener_id"))?;
        let listen_addr = reply
            .get("address")
            .and_then(Value::as_str)
            .and_then(parse_host_port)
            .map(|(host, port)| UdpAddr::new(host, port))
            .ok_or_else(|| msg("tailscale listen udp: missing address"))?;
        let conn = framed_conn(&reply, None, Some(token)).await?;
        let engine = self.engine.clone();
        let tag = self.tag.clone();
        let udp_timeout = self.udp_timeout.unwrap_or(Duration::from_secs(5 * 60));
        let task = runtime::spawn_scoped(async move {
            while let Ok((src, payload)) = conn.recv_from().await {
                let Some(src_ip) = src.ip() else { continue };
                let (reply_tx, mut reply_rx) =
                    tokio::sync::mpsc::channel::<(UdpAddr, Vec<u8>)>(1024);
                let reply_conn = conn.clone();
                let reply_src = src.clone();
                runtime::spawn_scoped(async move {
                    while let Some((_source, payload)) = reply_rx.recv().await {
                        if reply_conn.send_to(&payload, &reply_src).await.is_err() {
                            return;
                        }
                    }
                });
                let dst = listen_addr.clone();
                let Some(engine) = engine.upgrade() else {
                    return;
                };
                let tag = tag.clone();
                runtime::spawn_scoped(async move {
                    let _ = engine
                        .udp_forward(
                            &tag,
                            (src_ip, src.port),
                            &dst,
                            &payload,
                            udp_timeout,
                            adapter::NatBehavior::EndpointIndependent,
                            adapter::NatBehavior::EndpointIndependent,
                            0,
                            adapter::ReplySink::Channel(reply_tx),
                        )
                        .await;
                });
            }
        });
        self.tasks.lock().unwrap().push(task.abort_handle());
        Ok(listener_id)
    }

    pub async fn close_listener(&self, listener_id: i64) -> Result<(), CoreError> {
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        tokio::task::spawn_blocking(move || {
            sidecar
                .take_reply(unsafe { (sidecar.close_listener)(handle, listener_id) })
                .map_err(msg)
        })
        .await
        .map_err(|e| msg(format!("tailscale sidecar task: {e}")))??;
        Ok(())
    }

    /// Raw DNS exchange against MagicDNS (100.100.100.100).
    pub async fn dns_exchange(
        &self,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, CoreError> {
        let reply = self
            .sidecar_req(
                self.sidecar.dns,
                json!({
                    "query_b64": common::base64_encode(query),
                    "timeout_ms": timeout.as_millis() as u64,
                }),
            )
            .await?;
        let encoded = reply
            .get("response_b64")
            .and_then(Value::as_str)
            .ok_or_else(|| msg("tailscale dns: missing response_b64"))?;
        base64_decode(encoded).ok_or_else(|| msg("tailscale dns response_b64: invalid base64"))
    }

    /// Certificate pair (PEM) for a tailnet domain
    /// (protocol/tailscale/certificate_provider.go).
    pub async fn cert_pair(&self, domain: &str) -> Result<(String, String), CoreError> {
        let reply = self
            .sidecar_req(self.sidecar.cert, json!({ "domain": domain }))
            .await?;
        let cert = reply
            .get("cert_pem")
            .and_then(Value::as_str)
            .ok_or_else(|| msg("tailscale cert: missing cert_pem"))?;
        let key = reply
            .get("key_pem")
            .and_then(Value::as_str)
            .ok_or_else(|| msg("tailscale cert: missing key_pem"))?;
        Ok((cert.to_string(), key.to_string()))
    }

    pub fn set_keep_idle_connections(&self, keep: bool) {
        self.on_demand.set_keep_idle_connections(keep);
    }

    pub(super) fn require_symbol<T>(&self, symbol: Option<T>, name: &str) -> Result<T, CoreError> {
        symbol.ok_or_else(|| {
            msg(format!(
                "tailscale endpoint {}: tsnet sidecar {} lacks {name}; \
                 rebuild the sidecar (endpoint/tsnet-go) to enable this feature",
                self.tag,
                self.sidecar.path.display()
            ))
        })
    }

    /// Netmap view (self + peers) from the sidecar local
    /// status API.
    pub async fn peers(&self) -> Result<TailscalePeers, CoreError> {
        let peers_fn = self.require_symbol(self.sidecar.peers, "SbTsnetPeers")?;
        let sidecar = self.sidecar.clone();
        let handle = self.handle;
        let value = tokio::task::spawn_blocking(move || sidecar.call_handle(peers_fn, handle))
            .await
            .map_err(|e| msg(format!("tailscale peers task: {e}")))??;
        Ok(TailscalePeers::from_json(&value))
    }

    /// Node keys admitted by DERP `verify_client_endpoint`
    /// (official derp.Admission Sources / HasNodeKey: self
    /// plus every netmap peer). Empty before login, so
    /// admission fails closed.
    pub async fn node_keys(&self) -> Result<Vec<[u8; 32]>, CoreError> {
        const TTL: Duration = Duration::from_secs(5);
        if let Some((at, keys)) = &*self.node_keys_cache.lock().unwrap() {
            if at.elapsed() < TTL {
                return Ok(keys.clone());
            }
        }
        let peers = self.peers().await?;
        let mut keys = Vec::new();
        if let Some(self_peer) = &peers.self_peer {
            if let Some(key) = self_peer.node_key_bytes() {
                keys.push(key);
            }
        }
        for peer in &peers.peers {
            if let Some(key) = peer.node_key_bytes() {
                keys.push(key);
            }
        }
        *self.node_keys_cache.lock().unwrap() = Some((std::time::Instant::now(), keys.clone()));
        Ok(keys)
    }

    /// Start an SSH client session to a peer (daemon
    /// StartTailscaleSSHSession); frames are exchanged over
    /// the returned session. Setup failures arrive as an
    /// in-band `error` frame, matching the official daemon.
    pub async fn ssh_session(&self, request: Value) -> Result<SidecarSession, CoreError> {
        let ssh_fn = self.require_symbol(self.sidecar.ssh, "SbTsnetSSH")?;
        self.framed_session(ssh_fn, request).await
    }

    /// Start a taildrop file send to a peer (daemon
    /// SendTaildropFiles, one file per session).
    pub async fn taildrop_send(&self, request: Value) -> Result<SidecarSession, CoreError> {
        let send_fn = self.require_symbol(self.sidecar.taildrop_send, "SbTsnetTaildropSend")?;
        self.framed_session(send_fn, request).await
    }

    pub(super) async fn framed_session(
        &self,
        start_fn: FnHandleReq,
        mut request: Value,
    ) -> Result<SidecarSession, CoreError> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let callback = listener.local_addr()?.to_string();
        let token = new_token();
        request["callback"] = json!(callback);
        request["token"] = json!(token);
        self.sidecar_req(start_fn, request).await?;
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(15), listener.accept())
            .await
            .map_err(|_| msg("tailscale sidecar session: callback timeout"))??;
        let header = read_header_line(&mut stream).await?;
        if header.get("token").and_then(Value::as_str) != Some(token.as_str()) {
            return Err(msg("tailscale sidecar session: bad callback token"));
        }
        let (read_half, write_half) = stream.into_split();
        Ok(SidecarSession {
            reader: tokio::io::BufReader::new(read_half),
            writer: write_half,
        })
    }
}

/// One framed session to the sidecar (SSH / taildrop send):
/// newline-delimited JSON frames in both directions (see
/// `crates/endpoint/tsnet-go/api.go`). Dropping the session closes
/// the callback connection and aborts the sidecar session.
pub struct SidecarSession {
    pub(super) reader: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
    pub(super) writer: tokio::net::tcp::OwnedWriteHalf,
}

impl SidecarSession {
    pub async fn send_frame(&mut self, frame: &Value) -> Result<(), CoreError> {
        let mut line = frame.to_string();
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Next sidecar frame, or None at end of session.
    pub async fn recv_frame(&mut self) -> Result<Option<Value>, CoreError> {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let read = self.reader.read_line(&mut line).await?;
        if read == 0 {
            return Ok(None);
        }
        let value: Value = serde_json::from_str(line.trim_end())
            .map_err(|e| msg(format!("tailscale sidecar frame: {e}")))?;
        Ok(Some(value))
    }

    /// Split for concurrent send/receive pumps.
    pub fn split(
        self,
    ) -> (
        tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
        tokio::net::tcp::OwnedWriteHalf,
    ) {
        (self.reader, self.writer)
    }
}

pub async fn read_session_frame(
    reader: &mut tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<Option<Value>, CoreError> {
    use tokio::io::AsyncBufReadExt;
    let mut line = String::new();
    let read = reader.read_line(&mut line).await?;
    if read == 0 {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(line.trim_end())
        .map_err(|e| msg(format!("tailscale sidecar frame: {e}")))?;
    Ok(Some(value))
}

pub async fn write_session_frame(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    frame: &Value,
) -> Result<(), CoreError> {
    let mut line = frame.to_string();
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

impl adapter::Endpoint for TailscaleEndpoint {
    fn dial_tcp<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move { TailscaleEndpoint::dial_tcp(self, dst).await })
    }
    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move { TailscaleEndpoint::listen_packet(self).await })
    }
    fn local_addresses(&self) -> Vec<IpAddr> {
        self.cached_status().ips
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        TailscaleEndpoint::set_keep_idle_connections(self, keep);
    }
}

/// Derived exit-node endpoint (beta.5+ Tag Options,
/// official protocol/tailscale/exit.go DeriveOutbound):
/// shares the base tsnet node and carries the exit_node
/// selection into every dial. The sidecar selects it
/// only when it names the endpoint's configured exit
/// node and errors explicitly otherwise (tsnet prefs are
/// node-global; there is no per-dial exit node), so a
/// mismatched selection never silently dials direct.
pub struct ExitNodeEndpoint {
    base: Arc<TailscaleEndpoint>,
    exit_node: String,
}

impl ExitNodeEndpoint {
    pub fn new(base: Arc<TailscaleEndpoint>, exit_node: String) -> Self {
        Self { base, exit_node }
    }
}

impl adapter::Endpoint for ExitNodeEndpoint {
    fn dial_tcp<'a>(
        &'a self,
        dst: SocketAddr,
    ) -> adapter::BoxFuture<'a, Result<BoxStream, CoreError>> {
        Box::pin(async move { self.base.dial_tcp_exit(dst, Some(&self.exit_node)).await })
    }
    fn listen_packet<'a>(&'a self) -> adapter::BoxFuture<'a, Result<PacketConn, CoreError>> {
        Box::pin(async move { self.base.listen_packet_exit(Some(&self.exit_node)).await })
    }
    fn local_addresses(&self) -> Vec<IpAddr> {
        adapter::Endpoint::local_addresses(&*self.base)
    }
    fn set_keep_idle_connections(&self, keep: bool) {
        self.base.set_keep_idle_connections(keep);
    }
}

// The SDK re-execs os.Executable() for its audited session helpers.
// An embedding host must actually implement this dispatch to enable SSH.
static SSH_HELPERS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Call once at executable entry, before starting an async runtime.
/// A helper invocation must exit immediately with the returned status.
pub fn tsnet_cli_entry(args: &[String]) -> Option<std::process::ExitCode> {
    use std::process::ExitCode;
    if args.first().map(String::as_str) != Some("be-child") {
        SSH_HELPERS.store(true, std::sync::atomic::Ordering::Release);
        return None;
    }
    if !matches!(
        args.get(1).map(String::as_str),
        Some("ssh" | "sftp" | "ssh-monitor" | "ssh-fwd")
    ) {
        return Some(ExitCode::FAILURE);
    }
    let run = || -> Result<(), CoreError> {
        let sidecar = load_sidecar()?;
        let child = sidecar
            .ssh_child
            .ok_or_else(|| msg("missing SSH child handler"))?;
        let request = CString::new(json!(&args[1..]).to_string())
            .map_err(|_| msg("bad helper parameters"))?;
        sidecar
            .take_reply(unsafe { child(request.as_ptr()) })
            .map_err(msg)?;
        Ok(())
    };
    Some(if run().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn service_preflight(
    options: &TailscaleOptions,
    version: &Value,
    has_child: bool,
) -> Result<(), CoreError> {
    let mut problems = vec![];
    if options.ssh_server_enabled && (!has_child || version["ssh_server"] != true) {
        problems.push(
            "ssh_server requires a policy-capable tsnet sidecar and executable SSH helper support",
        );
    }
    if !options.taildrop_directory.is_empty() && version["taildrop_receive"] != true {
        problems.push("taildrop_directory requires tsnet Taildrop receive support");
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(msg(problems.join("; ")))
    }
}

#[test]
fn batch135_services_gate_old_and_partial_hosts() {
    let options = TailscaleOptions {
        ssh_server_enabled: true,
        taildrop_directory: "inbox".into(),
        ..Default::default()
    };
    let config = sidecar_config(&options, None).unwrap();
    assert_eq!(config["ssh_server"], true);
    assert_eq!(config["taildrop_directory"], "inbox");
    let old = json!({"abi":1});
    let new = json!({"abi":1,"ssh_server":true,"taildrop_receive":true});
    let err = service_preflight(&options, &old, true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("ssh_server") && err.contains("taildrop_directory"));
    assert!(service_preflight(&options, &new, false).is_err());
    service_preflight(&options, &new, true).unwrap();
    service_preflight(&TailscaleOptions::default(), &old, false).unwrap();
    assert_eq!(
        sidecar_config(&TailscaleOptions::default(), None).unwrap()["taildrop_directory"],
        "Taildrop"
    );
    assert_eq!(
        tsnet_cli_entry(&["be-child".into(), "invalid".into()]),
        Some(std::process::ExitCode::FAILURE)
    );
}

/// Start the endpoint: load the sidecar, start the tsnet
/// node, register the inbound fallback forwarder. Start does
/// not block on authentication (official endpoint start does
/// not either); dial/DNS/cert wait in the sidecar and the
/// auth URL is logged + exposed in status.
pub(super) async fn start_go(
    engine: Arc<dyn DialContext>,
    tag: String,
    options: TailscaleOptions,
    dialer: common::DialerOptions,
) -> Result<Arc<GoEndpoint>, CoreError> {
    let problems = dialer_problems(&dialer);
    if !problems.is_empty() {
        return Err(msg(format!(
            "tailscale endpoint {tag}: unimplemented dialer fields: {} (the tsnet sidecar dials peer/DERP traffic directly)",
            problems.join(", ")
        )));
    }
    // Config problems surface before library problems.
    let _ = sidecar_config(&options, None)?;
    let sidecar = tokio::task::spawn_blocking(load_sidecar)
        .await
        .map_err(|e| msg(format!("tailscale sidecar load task: {e}")))??;

    let version = sidecar.call0(sidecar.version).map_err(msg)?;
    service_preflight(
        &options,
        &version,
        sidecar.ssh_child.is_some() && SSH_HELPERS.load(std::sync::atomic::Ordering::Acquire),
    )?;
    let mut tasks: Vec<tokio::task::AbortHandle> = Vec::new();

    // Control-plane system dial callback (detour /
    // domain_resolver through tsnet SystemDial).
    let system_dial = if options.detour.is_some() || options.domain_resolver.is_some() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let callback = listener.local_addr()?.to_string();
        let token = new_token();
        let engine = Arc::downgrade(&engine);
        let detour = options.detour.clone();
        let resolver = options.domain_resolver.clone();
        let inbound = tag.clone();
        let expected = token.clone();
        let task = runtime::spawn_scoped(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Some(engine) = engine.upgrade() else {
                    return;
                };
                let detour = detour.clone();
                let resolver = resolver.clone();
                let inbound = inbound.clone();
                let expected = expected.clone();
                runtime::spawn_scoped(async move {
                    let header = match read_header_line(&mut stream).await {
                        Ok(header) => header,
                        Err(_) => return,
                    };
                    if header.get("token").and_then(Value::as_str) != Some(expected.as_str()) {
                        return;
                    }
                    let network = header
                        .get("network")
                        .and_then(Value::as_str)
                        .unwrap_or("tcp");
                    let address = header
                        .get("address")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if !matches!(network, "tcp" | "tcp4" | "tcp6") {
                        engine.log_tagged(
                            LogLevel::Warn,
                            &common::instance_log_tag("endpoint", "tailscale", &inbound),
                            format!(
                                "system dial {network} {address}: only tcp control dials are forwarded through detour"
                            ),
                        );
                        return;
                    }
                    let Some((host, port)) = parse_host_port(address) else {
                        return;
                    };
                    let target = Target {
                        host,
                        port,
                        network: "tcp".into(),
                        inbound: inbound.clone(),
                        meta: Default::default(),
                    };
                    let upstream = dial_control(
                        &*engine,
                        network,
                        detour.as_deref(),
                        resolver.as_ref(),
                        &target,
                    )
                    .await;
                    match upstream {
                        Ok(upstream) => proxy_stream(stream, upstream).await,
                        Err(error) => {
                            engine.log_tagged(
                                LogLevel::Warn,
                                &common::instance_log_tag("endpoint", "tailscale", &inbound),
                                format!(
                                    "system dial failed class={}",
                                    common::error_class(&error.to_string())
                                ),
                            );
                        }
                    }
                });
            }
        });
        tasks.push(task.abort_handle());
        Some((callback, token))
    } else {
        None
    };

    let mut config = sidecar_config(
        &options,
        system_dial
            .as_ref()
            .map(|(callback, token)| (callback.as_str(), token.as_str())),
    )?;
    if version["taildrop_receive"] != true {
        config.as_object_mut().unwrap().remove("taildrop_directory");
    }
    if version.get("ssh_server").is_none() {
        config.as_object_mut().unwrap().remove("ssh_server");
    }
    let start_sidecar = sidecar.clone();
    let reply = match tokio::task::spawn_blocking(move || start_sidecar.call_start(&config)).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => {
            for task in tasks {
                task.abort();
            }
            return Err(error);
        }
        Err(error) => {
            for task in tasks {
                task.abort();
            }
            return Err(msg(format!("tailscale start task: {error}")));
        }
    };
    let handle = reply
        .get("handle")
        .and_then(Value::as_i64)
        .ok_or_else(|| msg("tailscale start: missing handle"))?;
    let status = TailscaleStatus::from_json(&reply);
    if !status.auth_url.is_empty() {
        engine.log_tagged(
            LogLevel::Info,
            &common::instance_log_tag("endpoint", "tailscale", &tag),
            "waiting for Tailscale authentication".to_string(),
        );
    }
    if !status.prefs_error.is_empty() {
        engine.log_tagged(
            LogLevel::Warn,
            &common::instance_log_tag("endpoint", "tailscale", &tag),
            format!("apply prefs: {}", status.prefs_error),
        );
    }

    let suspend_sidecar = sidecar.clone();
    let resume_sidecar = sidecar.clone();
    let on_demand = OnDemandController::new(
        options.on_demand,
        move || {
            let sidecar = suspend_sidecar.clone();
            std::thread::spawn(move || {
                let _ =
                    sidecar.call_req(sidecar.set_suspended, handle, &json!({ "suspended": true }));
            });
            true
        },
        move || {
            let sidecar = resume_sidecar.clone();
            std::thread::spawn(move || {
                let _ = sidecar.call_req(
                    sidecar.set_suspended,
                    handle,
                    &json!({ "suspended": false }),
                );
            });
        },
    );

    let endpoint = Arc::new(GoEndpoint {
        tag: tag.clone(),
        sidecar: sidecar.clone(),
        handle,
        engine: Arc::downgrade(&engine),
        on_demand,
        udp_timeout: options
            .udp_timeout
            .as_deref()
            .and_then(common::parse_duration),
        dial_timeout: dialer.connect_timeout.unwrap_or(DEFAULT_DIAL_TIMEOUT),
        status: Mutex::new(status),
        tasks: Mutex::new(tasks),
        node_keys_cache: Mutex::new(None),
    });

    // Inbound fallback TCP forwarding to the engine router.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let callback = listener.local_addr()?.to_string();
    let token = new_token();
    endpoint
        .sidecar_req(
            endpoint.sidecar.listen,
            json!({
                "network": "tcp-fallback",
                "address": "",
                "callback": callback,
                "token": token,
            }),
        )
        .await?;
    let forward_engine = Arc::downgrade(&engine);
    let forward_tag = tag.clone();
    let task = runtime::spawn_scoped(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let Some(engine) = forward_engine.upgrade() else {
                return;
            };
            let tag = forward_tag.clone();
            let token = token.clone();
            runtime::spawn_scoped(async move {
                let header = match read_header_line(&mut stream).await {
                    Ok(header) => header,
                    Err(_) => return,
                };
                if header.get("token").and_then(Value::as_str) != Some(token.as_str()) {
                    return;
                }
                let src = header
                    .get("src")
                    .and_then(Value::as_str)
                    .and_then(|src| src.parse::<SocketAddr>().ok());
                let dst = header
                    .get("dst")
                    .and_then(Value::as_str)
                    .and_then(parse_host_port);
                let Some((host, port)) = dst else { return };
                let target = Target {
                    host,
                    port,
                    network: "tcp".into(),
                    inbound: tag.clone(),
                    meta: common::TargetMeta {
                        source_ip: src.map(|addr| addr.ip()),
                        source_port: src.map(|addr| addr.port()),
                        ..Default::default()
                    },
                };
                match engine.dial(&target).await {
                    Ok(upstream) => proxy_stream(stream, upstream).await,
                    Err(error) => {
                        engine.log_tagged(
                            LogLevel::Warn,
                            &common::instance_log_tag("endpoint", "tailscale", &tag),
                            format!("inbound {}:{}: {error}", target.host, target.port),
                        );
                    }
                }
            });
        }
    });
    endpoint.tasks.lock().unwrap().push(task.abort_handle());
    // Keep cached status (IPs, DNS config, cert domains, auth
    // URL) fresh for local_addresses/DNS/cert consumers.
    {
        let weak = Arc::downgrade(&endpoint);
        let engine = engine.clone();
        let tag = tag.clone();
        let task = runtime::spawn_scoped(async move {
            let mut last_auth_url = weak
                .upgrade()
                .map(|endpoint| endpoint.cached_status().auth_url)
                .unwrap_or_default();
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let Some(endpoint) = weak.upgrade() else {
                    return;
                };
                match endpoint.status().await {
                    Ok(status) => {
                        if !status.auth_url.is_empty() && status.auth_url != last_auth_url {
                            engine.log_tagged(
                                LogLevel::Info,
                                &common::instance_log_tag("endpoint", "tailscale", &tag),
                                "waiting for Tailscale authentication".to_string(),
                            );
                            last_auth_url = status.auth_url;
                        }
                    }
                    Err(_) => return,
                }
            }
        });
        endpoint.tasks.lock().unwrap().push(task.abort_handle());
    }
    engine.log_tagged(
        LogLevel::Info,
        &common::instance_log_tag("endpoint", "tailscale", &tag),
        format!(
            "tsnet sidecar {} started (state: {})",
            sidecar.path.display(),
            endpoint.cached_status().state
        ),
    );
    Ok(endpoint)
}

/// SystemDial can pass a TCP family constraint. Keep it across resolution
/// and send every candidate through the configured control-plane dialer.
pub(super) async fn dial_control(
    engine: &dyn DialContext,
    network: &str,
    detour: Option<&str>,
    resolver: Option<&common::DomainResolver>,
    target: &Target,
) -> Result<BoxStream, CoreError> {
    let ipv6 = match network {
        "tcp" => return engine.dial_resolved_server(detour, resolver, target).await,
        "tcp4" => false,
        "tcp6" => true,
        _ => return Err(msg("tailscale control dial requires TCP")),
    };
    let ips = engine
        .resolve_server(&target.host, resolver, &target.inbound)
        .await?;
    let mut errors = Vec::new();
    for ip in ips
        .into_iter()
        .map(|ip| ip.to_canonical())
        .filter(|ip| ip.is_ipv6() == ipv6)
    {
        let hop = Target {
            host: ip.to_string(),
            ..target.clone()
        };
        match engine.dial_detour(detour, &hop).await {
            Ok(stream) => return Ok(stream),
            Err(e) => errors.push(e),
        }
    }
    Err(common::error::dial_errors(errors))
}
