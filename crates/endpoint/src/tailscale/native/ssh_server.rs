//! Tailnet-only SSH. The server never binds a host SSH port.
use super::{services::Source, *};
use nix::unistd::{Uid, User};
use russh::{
    keys::{ssh_key::private::Ed25519Keypair, PrivateKey},
    server::{self, Auth, ChannelOpenHandle, Msg, Session},
    Channel, ChannelId, ChannelOpenFailure,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
mod policy;
mod process;
use policy::{authorize, Grant};
use process::{Program, Terminal};

pub(super) struct Server {
    pub public: String,
    #[cfg(test)]
    pub test_home: Option<PathBuf>,
    cfg: Arc<server::Config>,
    disable_pty: bool,
    disable_sftp: bool,
    disable_forwarding: bool,
}
type Check = Arc<dyn Fn() -> Option<Source> + Send + Sync>;
type ResultS<T = ()> = Result<T, russh::Error>;

#[derive(Clone)]
struct Login {
    username: String,
    grant: Grant,
    start: Instant,
}
impl Login {
    fn valid(&self, current: &Check, ip: IpAddr) -> bool {
        self.grant
            .lifetime
            .is_none_or(|limit| self.start.elapsed() < limit)
            && current()
                .and_then(|p| authorize(&p, ip, &self.username))
                .as_ref()
                == Some(&self.grant)
    }
}
impl Server {
    pub fn new(opts: &TailscaleOptions) -> Result<Self, CoreError> {
        let seed = if opts.ephemeral {
            let mut key = sdk::Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *key).map_err(|_| msg("SSH host key entropy unavailable"))?;
            key
        } else {
            let state = if opts.state_directory.is_empty() {
                "tailscale".into()
            } else {
                expand_env(&opts.state_directory)
            };
            let dir = Arc::new(files::Dir::open(Path::new(&state))?);
            dir.host_key()
                .map_err(|_| msg("SSH host key unreadable or unsafe"))?
        };
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
        Ok(Self {
            #[cfg(test)]
            test_home: None,
            public: key
                .public_key()
                .to_openssh()
                .map_err(|_| msg("SSH host key encoding"))?,
            cfg: Arc::new(server::Config {
                keys: vec![key],
                max_auth_attempts: 3,
                keepalive_interval: Some(Duration::from_secs(30)),
                ..Default::default()
            }),
            disable_pty: opts.ssh_disable_pty,
            disable_sftp: opts.ssh_disable_sftp,
            disable_forwarding: opts.ssh_disable_forwarding,
        })
    }

    pub async fn serve(
        self: &Arc<Self>,
        mut stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        remote: IpAddr,
        source: impl Fn() -> Option<Source> + Send + Sync + 'static,
    ) {
        let check: Check = Arc::new(source);
        if !check().is_some_and(|s| s.policy.is_some()) {
            return;
        }
        let (login, mut observer) = watch::channel(None::<Login>);
        let handler = Connection {
            remote,
            server: self.clone(),
            check: check.clone(),
            login,
            account: None,
            pending: Default::default(),
            active: Default::default(),
            reverse: Default::default(),
            workers: JoinSet::new(),
        };
        // russh owns a background reader. This bridge ties its transport to
        // the endpoint task even during a stalled handshake or policy revoke.
        let (mut proxy, ssh) = tokio::io::duplex(128 * 1024);
        let server = async {
            if let Ok(session) = server::run_stream(self.cfg.clone(), ssh, handler).await {
                let _ = session.await;
            }
        };
        let revoke = async {
            if !matches!(
                timeout(Duration::from_secs(60), observer.changed()).await,
                Ok(Ok(()))
            ) {
                return;
            }
            let Some(login) = observer.borrow().clone() else {
                return;
            };
            while login.valid(&check, remote) {
                let tick = Duration::from_secs(1);
                let wait = login
                    .grant
                    .lifetime
                    .map_or(tick, |d| tick.min(d.saturating_sub(login.start.elapsed())));
                tokio::time::sleep(wait).await;
            }
        };
        tokio::select! {_=server=>{},_=revoke=>{},_=tokio::io::copy_bidirectional(&mut proxy,&mut stream)=>{}}
    }
}

struct Pending {
    channel: Channel<Msg>,
    pty: Option<Terminal>,
}
struct Active {
    stop: CancellationToken,
    pty: Option<Terminal>,
}
struct Connection {
    remote: IpAddr,
    server: Arc<Server>,
    check: Check,
    login: watch::Sender<Option<Login>>,
    account: Option<User>,
    pending: HashMap<ChannelId, Pending>,
    active: HashMap<ChannelId, Active>,
    reverse: HashMap<(String, u32), CancellationToken>,
    workers: JoinSet<()>,
}

impl Connection {
    fn grant(&self) -> Option<Grant> {
        let auth = self.login.borrow();
        let login = auth.as_ref()?;
        login
            .valid(&self.check, self.remote)
            .then(|| login.grant.clone())
    }
    fn capacity(&mut self) -> bool {
        while self.workers.try_join_next().is_some() {}
        self.workers.len() + self.pending.len() < 32
    }
    fn launch(&mut self, id: ChannelId, program: Program, session: &mut Session) -> ResultS {
        if self.grant().is_none() {
            return session.channel_failure(id);
        }
        let Some(account) = &self.account else {
            return session.channel_failure(id);
        };
        let Some(Pending { channel, mut pty }) = self.pending.remove(&id) else {
            return session.channel_failure(id);
        };
        let Ok(job) = process::spawn(account, program, pty.clone()) else {
            return session.channel_failure(id);
        };
        if let Some(t) = pty.as_mut() {
            t.release_slave();
        }
        let stop = CancellationToken::new();
        self.active.insert(
            id,
            Active {
                pty,
                stop: stop.clone(),
            },
        );
        session.channel_success(id)?;
        self.workers.spawn(async move {
            tokio::select! {_=stop.cancelled()=>{},_=job.run(channel)=>{}}
        });
        Ok(())
    }
}

impl server::Handler for Connection {
    type Error = russh::Error;
    async fn auth_none(&mut self, user: &str) -> ResultS<Auth> {
        let Some(grant) = (self.check)().and_then(|p| authorize(&p, self.remote, user)) else {
            return Ok(Auth::reject());
        };
        let name = grant.local_user.clone();
        let Ok(Ok(Some(account))) =
            tokio::task::spawn_blocking(move || User::from_name(&name)).await
        else {
            return Ok(Auth::reject());
        };
        let uid = Uid::effective();
        if account.uid.is_root() && grant.nonroot
            || (!uid.is_root() && uid != account.uid)
            || !account.shell.is_absolute()
            || account.shell.ends_with("nologin")
            || account.shell.ends_with("false")
        {
            return Ok(Auth::reject());
        }
        let login = Login {
            username: user.into(),
            grant,
            start: Instant::now(),
        };
        if !login.valid(&self.check, self.remote) {
            return Ok(Auth::reject());
        }
        // Tests still resolve the OS account and check the uid. Isolate shell
        // startup from the developer's home directory and interactive profile.
        #[cfg(test)]
        let account = match &self.server.test_home {
            Some(home) => User {
                dir: home.clone(),
                shell: "/bin/sh".into(),
                ..account
            },
            None => account,
        };
        self.account = Some(account);
        self.login.send_replace(Some(login));
        Ok(Auth::Accept)
    }
    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> ResultS {
        if self.grant().is_some() && self.capacity() {
            self.pending
                .insert(channel.id(), Pending { channel, pty: None });
            reply.accept().await;
        }
        Ok(())
    }
    async fn channel_close(&mut self, id: ChannelId, _: &mut Session) -> ResultS {
        self.pending.remove(&id);
        if let Some(active) = self.active.remove(&id) {
            active.stop.cancel();
        }
        Ok(())
    }
    async fn pty_request(
        &mut self,
        id: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        w: u32,
        h: u32,
        modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> ResultS {
        if !self.server.disable_pty && self.grant().is_some() {
            if let Some(p) = self.pending.get_mut(&id).filter(|p| p.pty.is_none()) {
                if let Ok(pty) = Terminal::open(term, [cols, rows, w, h], modes) {
                    p.pty = Some(pty);
                    return session.channel_success(id);
                }
            }
        }
        session.channel_failure(id)
    }
    async fn window_change_request(
        &mut self,
        id: ChannelId,
        cols: u32,
        rows: u32,
        w: u32,
        h: u32,
        session: &mut Session,
    ) -> ResultS {
        let pty = self
            .pending
            .get(&id)
            .and_then(|p| p.pty.as_ref())
            .or_else(|| self.active.get(&id).and_then(|p| p.pty.as_ref()));
        if pty.is_some_and(|p| p.resize([cols, rows, w, h]).is_ok()) {
            session.channel_success(id)
        } else {
            session.channel_failure(id)
        }
    }
    async fn shell_request(&mut self, id: ChannelId, s: &mut Session) -> ResultS {
        self.launch(id, Program::Shell, s)
    }
    async fn exec_request(&mut self, id: ChannelId, data: &[u8], s: &mut Session) -> ResultS {
        self.launch(id, Program::Exec(data.to_vec()), s)
    }
    async fn subsystem_request(&mut self, id: ChannelId, name: &str, s: &mut Session) -> ResultS {
        if self.server.disable_sftp
            || name != "sftp"
            || self.pending.get(&id).is_some_and(|p| p.pty.is_some())
        {
            return s.channel_failure(id);
        }
        self.launch(id, Program::Sftp, s)
    }
    async fn env_request(&mut self, id: ChannelId, _: &str, _: &str, s: &mut Session) -> ResultS {
        s.channel_failure(id)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> ResultS {
        if self.server.disable_forwarding
            || !self.grant().is_some_and(|g| g.direct)
            || !self.capacity()
        {
            return Ok(());
        }
        let Ok(port) = u16::try_from(port) else {
            return Ok(());
        };
        let host = host.to_owned();
        self.workers.spawn(async move {
            let Ok(Ok(mut socket)) = timeout(
                Duration::from_secs(15),
                tokio::net::TcpStream::connect((host.as_str(), port)),
            )
            .await
            else {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return;
            };
            reply.accept().await;
            let _ = tokio::io::copy_bidirectional(&mut socket, &mut channel.into_stream()).await;
        });
        Ok(())
    }
    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> ResultS<bool> {
        if self.server.disable_forwarding
            || !self.grant().is_some_and(|g| g.reverse)
            || !self.capacity()
        {
            return Ok(false);
        }
        let ip = if address == "localhost" {
            IpAddr::from([127, 0, 0, 1])
        } else if let Ok(ip) = address.parse::<IpAddr>() {
            ip
        } else {
            return Ok(false);
        };
        let Ok(requested) = u16::try_from(*port) else {
            return Ok(false);
        };
        if !ip.is_loopback()
            || (requested != 0
                && requested < 1024
                && !self.account.as_ref().is_some_and(|a| a.uid.is_root()))
        {
            return Ok(false);
        }
        let Ok(listener) = tokio::net::TcpListener::bind((ip, requested)).await else {
            return Ok(false);
        };
        let Ok(bound) = listener.local_addr() else {
            return Ok(false);
        };
        *port = bound.port().into();
        let key = (address.to_owned(), *port);
        let stop = CancellationToken::new();
        self.reverse.insert(key.clone(), stop.clone());
        let handle = session.handle();
        self.workers.spawn(async move{
            let mut clients=JoinSet::new();
            loop{
                tokio::select!{
                    _=stop.cancelled()=>break,
                    _=clients.join_next(),if !clients.is_empty()=>{},
                    result=listener.accept(),if clients.len()<32=>{
                        let Ok((mut socket,origin))=result else{break};
                        let (handle,key)=(handle.clone(),key.clone());
                        clients.spawn(async move{
                            if let Ok(channel)=handle.channel_open_forwarded_tcpip(key.0,key.1,origin.ip().to_string(),origin.port().into()).await{
                                let _=tokio::io::copy_bidirectional(&mut socket,&mut channel.into_stream()).await;
                            }
                        });
                    }
                }
            }
        });
        Ok(true)
    }
    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _: &mut Session,
    ) -> ResultS<bool> {
        let Some(stop) = self.reverse.remove(&(address.into(), port)) else {
            return Ok(false);
        };
        stop.cancel();
        Ok(true)
    }
}
