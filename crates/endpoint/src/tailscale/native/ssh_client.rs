//! A Tailscale SSH session authenticates the host against explicit pins and
//! the user via the peer's tailnet policy. No host resolver or user secrets.
use super::{
    services::{self, Input, Output},
    *,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use russh::{
    client,
    keys::{PublicKey, PublicKeyOrCertificate},
    Channel, ChannelMsg, Pty,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
};

#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct Window {
    columns: u32,
    rows: u32,
    width_pixels: u32,
    height_pixels: u32,
}

#[derive(serde::Deserialize)]
struct Start {
    peer_address: String,
    username: String,
    #[serde(default)]
    terminal_type: String,
    #[serde(flatten)]
    window: Window,
    host_keys: Vec<String>,
    #[serde(default)]
    forward_agent: bool,
}

struct HostCheck {
    keys: Vec<PublicKey>,
    banners: mpsc::Sender<String>,
}
impl client::Handler for HostCheck {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(
            matches!(key,PublicKeyOrCertificate::PublicKey{key,..} if self.keys.iter().any(|k|k.key_data()==key.key_data())),
        )
    }
    async fn auth_banner(
        &mut self,
        banner: &str,
        _: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.banners
            .send(banner.to_owned())
            .await
            .map_err(|_| russh::Error::SendError)
    }
}

impl Start {
    fn parse(req: Value) -> Result<(Self, Vec<PublicKey>), CoreError> {
        let start: Self = serde_json::from_value(req).map_err(|_| msg("invalid SSH request"))?;
        if start.peer_address.is_empty() || start.username.is_empty() || start.host_keys.is_empty()
        {
            return Err(msg(
                "SSH requires peer_address, username and trusted host_keys",
            ));
        }
        if start.forward_agent {
            return Err(msg("SSH agent forwarding requires a host agent provider"));
        }
        let keys = start
            .host_keys
            .iter()
            .map(|k| PublicKey::from_openssh(k.trim()).map_err(|_| msg("invalid SSH host key")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((start, keys))
    }
    fn address(&self, node: &Node) -> Result<SocketAddr, CoreError> {
        let name = &self.peer_address;
        if let Ok(addr) = name.parse::<SocketAddr>() {
            return Ok(addr);
        }
        if let Ok(ip) = name.trim_matches(['[', ']']).parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, 22));
        }
        let (host, port) = match name.rsplit_once(':') {
            Some((host, port)) => (
                host,
                port.parse::<u16>().map_err(|_| msg("invalid SSH port"))?,
            ),
            None => (name.as_str(), 22),
        };
        node.resolve(host)
            .into_iter()
            .flatten()
            .find(|ip| node.route(*ip).is_some())
            .map(|ip| SocketAddr::new(ip, port))
            .ok_or_else(|| msg("SSH MagicDNS miss"))
    }
}

impl Native {
    pub(in crate::tailscale) async fn ssh_session(
        &self,
        req: Value,
    ) -> Result<SidecarSession, CoreError> {
        let (start, keys) = Start::parse(req)?;
        let node = self.node.clone();
        let lease = self.lease().await?;
        Ok(services::session(
            self.services.stop.child_token(),
            move |input, out| {
                Box::pin(async move {
                    let _lease = lease;
                    let addr = start.address(&node)?;
                    let stream = timeout(Duration::from_secs(30), node.tcp_connect(addr))
                        .await
                        .map_err(|_| msg("SSH dial timeout"))?
                        .map_err(msg)?;
                    run(stream, start, keys, input, out).await
                })
            },
        ))
    }
}

async fn confirm(
    channel: &mut Channel<client::Msg>,
    failure: &'static str,
) -> Result<(), CoreError> {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::WindowAdjusted { .. }) => {}
            _ => return Err(msg(failure)),
        }
    }
}
fn ssh_error(_: russh::Error) -> CoreError {
    msg("SSH transport error")
}

async fn run(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    start: Start,
    keys: Vec<PublicKey>,
    mut input: Input,
    out: &mut Output,
) -> Result<(), CoreError> {
    let (banners, mut messages) = mpsc::channel(4);
    let handler = HostCheck { keys, banners };
    let setup = async {
        let config = client::Config {
            keepalive_interval: Some(Duration::from_secs(30)),
            ..Default::default()
        };
        let mut conn = client::connect_stream(Arc::new(config), stream, handler)
            .await
            .map_err(|_| msg("SSH handshake or host key verification failed"))?;
        if !conn
            .authenticate_none(start.username)
            .await
            .map_err(ssh_error)?
            .success()
        {
            return Err(msg("SSH access denied"));
        }
        let mut channel = conn.channel_open_session().await.map_err(ssh_error)?;
        let w = start.window;
        let modes = [
            (Pty::ECHO, 1),
            (Pty::ECHOE, 1),
            (Pty::ECHOK, 1),
            (Pty::ECHOKE, 1),
            (Pty::ECHOCTL, 1),
            (Pty::ICANON, 1),
            (Pty::ISIG, 1),
            (Pty::IEXTEN, 1),
            (Pty::ICRNL, 1),
            (Pty::IXON, 1),
            (Pty::IXANY, 1),
            (Pty::IMAXBEL, 1),
            (Pty::OPOST, 1),
            (Pty::ONLCR, 1),
            (Pty::TTY_OP_ISPEED, 14400),
            (Pty::TTY_OP_OSPEED, 14400),
        ];
        channel
            .request_pty(
                true,
                &start.terminal_type,
                w.columns,
                w.rows,
                w.width_pixels,
                w.height_pixels,
                &modes,
            )
            .await
            .map_err(ssh_error)?;
        confirm(&mut channel, "SSH PTY denied").await?;
        if w.width_pixels != 0 || w.height_pixels != 0 {
            channel
                .window_change(w.columns, w.rows, w.width_pixels, w.height_pixels)
                .await
                .map_err(ssh_error)?;
        }
        channel.request_shell(true).await.map_err(ssh_error)?;
        confirm(&mut channel, "SSH shell denied").await?;
        Ok::<_, CoreError>((conn, channel))
    };
    let setup = timeout(Duration::from_secs(30), setup);
    tokio::pin!(setup);
    let (_conn, channel) = loop {
        tokio::select! {biased;
            Some(banner)=messages.recv()=>write_session_frame(out,&json!({"type":"banner","message":banner})).await?,
            result=&mut setup=>break result.map_err(|_|msg("SSH setup timeout"))??,
        }
    };
    write_session_frame(out, &json!({"type":"ready"})).await?;
    let (mut reader, writer) = channel.split();
    let stdin = async {
        while let Some(frame) = input.next().await? {
            match frame["type"].as_str() {
                Some("input") => writer
                    .data_bytes(services::data(&frame)?)
                    .await
                    .map_err(ssh_error)?,
                Some("resize") => {
                    let w: Window =
                        serde_json::from_value(frame).map_err(|_| msg("invalid terminal size"))?;
                    writer
                        .window_change(w.columns, w.rows, w.width_pixels, w.height_pixels)
                        .await
                        .map_err(ssh_error)?;
                }
                _ => return Err(msg("unexpected SSH frame")),
            }
        }
        writer.eof().await.map_err(ssh_error)?;
        std::future::pending::<Result<(), CoreError>>().await
    };
    let stdout = async {
        let mut exit = None;
        while let Some(event) = reader.wait().await {
            match event {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                    write_session_frame(
                        out,
                        &json!({"type":"output","data_b64":STANDARD.encode(data)}),
                    )
                    .await?
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    exit = Some(
                        json!({"type":"exit","exit_code":exit_status,"signal":"","error_message":""}),
                    )
                }
                ChannelMsg::ExitSignal {
                    signal_name,
                    error_message,
                    ..
                } => {
                    let name = match signal_name {
                        russh::Sig::Custom(s) => s,
                        signal => format!("{signal:?}"),
                    };
                    exit = Some(
                        json!({"type":"exit","exit_code":-1,"signal":name,"error_message":error_message}),
                    );
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        write_session_frame(
            out,
            &exit.ok_or_else(|| msg("SSH disconnected without exit status"))?,
        )
        .await
    };
    tokio::select! {res=stdin=>res,res=stdout=>res}
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod tests {
    use super::*;
    use crate::tailscale::native::{
        service_tests::{allow, pair, peer, Sandbox},
        ssh_server::Server,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    fn config(path: &Path, pty: bool, sftp: bool, forwarding: bool) -> Arc<Server> {
        let options = TailscaleOptions {
            ssh_server_enabled: true,
            ephemeral: true,
            ssh_disable_pty: !pty,
            ssh_disable_sftp: !sftp,
            ssh_disable_forwarding: !forwarding,
            ..Default::default()
        };
        let mut server = Server::new(&options).unwrap();
        server.test_home = Some(path.into());
        Arc::new(server)
    }
    async fn framed(server: Arc<Server>, trusted: String, rule: Value) -> SidecarSession {
        let (c, s) = pair(false, 22).await;
        tokio::spawn(async move {
            server
                .serve(s, "100.64.0.1".parse().unwrap(), move || {
                    Some(peer(rule.clone()))
                })
                .await;
        });
        let (start,keys)=Start::parse(json!({"peer_address":"100.64.0.2","username":"demo","terminal_type":"xterm","columns":80,"rows":24,"host_keys":[trusted]})).unwrap();
        services::session(Default::default(), move |input, out| {
            Box::pin(run(c, start, keys, input, out))
        })
    }
    async fn connected(server: Arc<Server>, valid: Arc<AtomicBool>) -> client::Handle<HostCheck> {
        let (c, s) = tokio::io::duplex(128 * 1024);
        let rule = allow();
        let keys = vec![PublicKey::from_openssh(&server.public).unwrap()];
        tokio::spawn(async move {
            server
                .serve(s, "100.64.0.1".parse().unwrap(), move || {
                    valid.load(Ordering::SeqCst).then(|| peer(rule.clone()))
                })
                .await;
        });
        let (banners, _) = mpsc::channel(1);
        let mut conn = client::connect_stream(Default::default(), c, HostCheck { keys, banners })
            .await
            .unwrap();
        assert!(conn.authenticate_none("demo").await.unwrap().success());
        conn
    }
    #[tokio::test]
    async fn pinned_overlay_shell_resize_binary_frames_and_exit() {
        timeout(Duration::from_secs(12),async{
            let home=Sandbox::new();
            let server=config(&home.0,true,false,false);
            let mut shell=framed(server.clone(),server.public.clone(),allow()).await;
            let first=shell.recv_frame().await.unwrap().unwrap();
            assert_eq!(first["type"],"ready","{}",first["message"]);
            shell.send_frame(&json!({"type":"resize","columns":95,"rows":37})).await.unwrap();
            shell.send_frame(&json!({"type":"input","data_b64":STANDARD.encode(b"stty size; printf 'round%s' trip; exit 7\n")})).await.unwrap();
            let mut bytes=Vec::new();
            loop{
                let f=shell.recv_frame().await.unwrap().unwrap();
                match f["type"].as_str(){
                    Some("output")=>bytes.extend(services::data(&f).unwrap()),
                    Some("exit")=>{assert_eq!(f["exit_code"],7);break;}
                    _=>panic!("unexpected SSH frame")
                }
            }
            assert!(bytes.windows(5).any(|s|s==b"37 95"));
            assert!(bytes.windows(9).any(|s|s==b"roundtrip"));
        }).await.expect("shell timeout");
    }
    #[tokio::test]
    async fn untrusted_key_policy_reject_and_disabled_pty_never_ready() {
        timeout(Duration::from_secs(12), async {
            let home = Sandbox::new();
            let s = config(&home.0, false, true, true);
            let other = config(&home.0, true, true, true);
            for (key, policy) in [
                (other.public.clone(), allow()),
                (s.public.clone(), json!({"rules":[]})),
                (s.public.clone(), allow()),
            ] {
                let mut session = framed(s.clone(), key, policy).await;
                assert_eq!(
                    session.recv_frame().await.unwrap().unwrap()["type"],
                    "error"
                );
                assert!(session.recv_frame().await.unwrap().is_none());
            }
        })
        .await
        .expect("SSH negative test timeout");
    }
    #[tokio::test]
    async fn disabled_subsystem_and_forwarding_still_allow_exec_then_revoke() {
        timeout(Duration::from_secs(10), async {
            let home = Sandbox::new();
            let valid = Arc::new(AtomicBool::new(true));
            let conn = connected(config(&home.0, false, false, false), valid.clone()).await;
            let mut ch = conn.channel_open_session().await.unwrap();
            ch.request_subsystem(true, "sftp").await.unwrap();
            assert!(matches!(ch.wait().await, Some(ChannelMsg::Failure)));
            assert!(conn
                .channel_open_direct_tcpip("127.0.0.1", 22, "127.0.0.1", 1)
                .await
                .is_err());
            assert!(conn.tcpip_forward("127.0.0.1", 0).await.is_err());
            ch.exec(true, "printf netlab; exit 4").await.unwrap();
            confirm(&mut ch, "exec rejected").await.unwrap();
            let mut bytes = vec![];
            let mut exit = None;
            while let Some(m) = ch.wait().await {
                match m {
                    ChannelMsg::Data { data } => bytes.extend_from_slice(&data),
                    ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
            assert_eq!(bytes, b"netlab");
            assert_eq!(exit, Some(4));
            valid.store(false, Ordering::SeqCst);
            assert!(conn.channel_open_session().await.is_err());
        })
        .await
        .expect("exec or revoke timeout");
    }
    #[tokio::test]
    async fn enabled_forwarding_loopback_and_cancel() {
        timeout(Duration::from_secs(10), async {
            let home = Sandbox::new();
            let conn = connected(
                config(&home.0, false, false, true),
                Arc::new(AtomicBool::new(true)),
            )
            .await;
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ch = conn
                .channel_open_direct_tcpip(
                    "127.0.0.1",
                    l.local_addr().unwrap().port().into(),
                    "127.0.0.1",
                    1,
                )
                .await
                .unwrap();
            let (mut socket, _) = l.accept().await.unwrap();
            ch.data(&b"test"[..]).await.unwrap();
            let mut bytes = [0; 4];
            socket.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"test");
            assert!(conn.tcpip_forward("0.0.0.0", 0).await.is_err());
            let port = conn.tcpip_forward("127.0.0.1", 0).await.unwrap();
            assert!(port > 0);
            conn.cancel_tcpip_forward("127.0.0.1", port).await.unwrap();
        })
        .await
        .expect("forward timeout");
    }
    #[tokio::test]
    async fn sftp_v3_handshake_with_host_subsystem() {
        timeout(Duration::from_secs(10), async {
            let home = Sandbox::new();
            let conn = connected(
                config(&home.0, false, true, false),
                Arc::new(AtomicBool::new(true)),
            )
            .await;
            let mut ch = conn.channel_open_session().await.unwrap();
            ch.request_subsystem(true, "sftp").await.unwrap();
            confirm(&mut ch, "system SFTP unavailable").await.unwrap();
            let mut stream = ch.into_stream();
            stream
                .write_all(&[0, 0, 0, 5, 1, 0, 0, 0, 3])
                .await
                .unwrap();
            assert!(stream.read_u32().await.unwrap() >= 5);
            assert_eq!(stream.read_u8().await.unwrap(), 2);
            assert_eq!(stream.read_u32().await.unwrap(), 3);
        })
        .await
        .expect("SFTP timeout");
    }
}
