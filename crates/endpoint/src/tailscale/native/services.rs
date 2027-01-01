//! Overlay listeners and daemon sessions share the device lifetime.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader, DuplexStream, ReadBuf};
use tokio_util::sync::CancellationToken;

pub(super) struct Prepared {
    inbox: Arc<files::Dir>,
    port: u16,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    ssh: Option<Arc<ssh_server::Server>>,
}

pub(super) struct Owner {
    pub stop: CancellationToken,
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Prepared {
    pub fn new(opts: &TailscaleOptions) -> Result<Self, CoreError> {
        let path = if opts.taildrop_directory.is_empty() {
            "Taildrop".into()
        } else {
            expand_env(&opts.taildrop_directory)
        };
        let inbox = Arc::new(
            files::Dir::open(Path::new(&path))
                .map_err(|_| msg("taildrop_directory: unsafe or inaccessible directory"))?,
        );
        let mut bytes = [0u8; 2];
        getrandom::fill(&mut bytes).map_err(|_| msg("PeerAPI: no entropy"))?;
        Ok(Self {
            inbox,
            port: 40000 + u16::from_be_bytes(bytes) % 8000,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            ssh: opts
                .ssh_server_enabled
                .then(|| ssh_server::Server::new(opts))
                .transpose()?
                .map(Arc::new),
        })
    }
    pub fn advertisement(&self) -> sdk::Advertisement {
        sdk::Advertisement {
            peer_api: Some(self.port),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            ssh_keys: self.ssh.iter().map(|s| s.public.clone()).collect(),
            #[cfg(any(target_os = "android", target_os = "ios"))]
            ssh_keys: vec![],
        }
    }
    pub async fn start(self, node: Arc<Node>) -> Result<Owner, CoreError> {
        let owner = Owner {
            stop: CancellationToken::new(),
        };
        let view = node
            .snapshot()
            .ok_or_else(|| msg("service map unavailable"))?;
        let mut listeners = Vec::new();
        for ip in view.me.ips {
            listeners.push(
                node.tcp_listen((ip, self.port).into())
                    .await
                    .map_err(|_| msg("native PeerAPI listen failed"))?,
            );
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if self.ssh.is_some() {
                listeners.push(
                    node.tcp_listen((ip, 22).into())
                        .await
                        .map_err(|_| msg("native SSH listen failed"))?,
                );
            }
        }
        let app = Arc::new(self);
        let limit = Arc::new(tokio::sync::Semaphore::new(64));
        for listener in listeners {
            let (app, node, stop, limit) =
                (app.clone(), node.clone(), owner.stop.clone(), limit.clone());
            runtime::spawn_scoped(async move {
                loop {
                    let stream = tokio::select! {
                        _=stop.cancelled()=>return,
                        result=listener.accept()=>match result {Ok(s)=>s,Err(_)=>{stop.cancel();return;}}
                    };
                    let Ok(permit) = limit.clone().try_acquire_owned() else {
                        continue;
                    };
                    let remote = stream.remote_addr().ip();
                    let Some(peer) = source(&node, remote) else {
                        continue;
                    };
                    let (app, node, stop) = (app.clone(), node.clone(), stop.clone());
                    runtime::spawn_scoped(async move {
                        let _permit = permit;
                        let local = stream.local_addr();
                        let current = move || {
                            source(&node, remote).filter(|p| p.id == peer.id && p.key == peer.key)
                        };
                        let run = async {
                            #[cfg(not(any(target_os = "android", target_os = "ios")))]
                            if local.port() == 22 {
                                if let Some(server) = &app.ssh {
                                    server.serve(stream, remote, current).await;
                                }
                                return;
                            }
                            taildrop::receive(stream, local, app.inbox.clone(), move || {
                                current().is_some_and(|s| s.services.receive_from)
                            })
                            .await;
                        };
                        tokio::select! {_=stop.cancelled()=>{},_=run=>{}}
                    });
                }
            });
        }
        Ok(owner)
    }
}

pub(super) struct Source {
    pub(super) id: String,
    pub(super) key: [u8; 32],
    pub services: sdk::ServicePeer,
    pub policy: Option<Arc<Value>>,
}
impl Source {
    pub fn id(&self) -> &str {
        &self.id
    }
}
fn source(node: &Node, ip: IpAddr) -> Option<Source> {
    let view = node.snapshot()?;
    if !view.me.services.valid {
        return None;
    }
    let peer = view
        .peers
        .into_iter()
        .find(|p| p.ips.contains(&ip) && p.services.valid)?;
    if node.route(ip).as_deref() != Some(&peer.id) {
        return None;
    }
    Some(Source {
        id: peer.id,
        key: peer.key,
        services: peer.services,
        policy: view.ssh_policy.filter(|_| view.me.services.ssh),
    })
}

struct Response {
    pipe: DuplexStream,
    _guard: tokio_util::sync::DropGuard,
}
impl AsyncRead for Response {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_read(cx, buf)
    }
}

pub(super) type Output = DuplexStream;
pub(super) struct Input(BufReader<DuplexStream>);
impl Input {
    pub async fn next(&mut self) -> Result<Option<Value>, CoreError> {
        let mut line = Vec::new();
        let n = (&mut self.0)
            .take(8 * 1024 * 1024)
            .read_until(b'\n', &mut line)
            .await?;
        if n == 0 {
            return Ok(None);
        }
        if line.last() != Some(&b'\n') {
            return Err(msg("oversized or truncated session frame"));
        }
        serde_json::from_slice(&line)
            .map(Some)
            .map_err(|_| msg("invalid session frame"))
    }
}
pub(super) fn data(frame: &Value) -> Result<Vec<u8>, CoreError> {
    STANDARD
        .decode(
            frame["data_b64"]
                .as_str()
                .ok_or_else(|| msg("missing frame data"))?,
        )
        .map_err(|_| msg("invalid frame data"))
}
pub(super) fn session(
    stop: CancellationToken,
    f: impl for<'a> FnOnce(Input, &'a mut Output) -> adapter::BoxFuture<'a, Result<(), CoreError>>
        + Send
        + 'static,
) -> SidecarSession {
    // Separate bounded pipes: dropping the request writer must signal EOF
    // while the response reader remains alive. Split SimplexStream halves
    // share ownership and do not propagate that drop.
    let (input, writer) = tokio::io::duplex(128 * 1024);
    let (pipe, mut out) = tokio::io::duplex(128 * 1024);
    let response = Response {
        pipe,
        _guard: stop.clone().drop_guard(),
    };
    runtime::spawn_scoped(async move {
        let run = async {
            if let Err(e) = f(Input(BufReader::new(input)), &mut out).await {
                let _ =
                    write_session_frame(&mut out, &json!({"type":"error","message":e.to_string()}))
                        .await;
            }
        };
        tokio::select! {_=stop.cancelled()=>{},_=run=>{}}
    });
    SidecarSession::new(response, writer)
}
