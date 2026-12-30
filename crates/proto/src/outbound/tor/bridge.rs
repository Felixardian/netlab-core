//! protocol/tor/outbound.go and common/proxybridge/bridge.go. The upstream
//! SOCKS listener accepts Tor relay connections, never application targets.
use super::*;
use std::{io, net::SocketAddr};
use tor_rtcompat::{NetStreamProvider, PreferredRuntime};

type Dial =
    Arc<dyn Fn(Target) -> adapter::BoxFuture<'static, Result<BoxStream, CoreError>> + Send + Sync>;
pub(super) struct Bridge {
    endpoint: Endpoint,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct Endpoint {
    addr: SocketAddr,
    auth: Arc<str>,
}

impl Bridge {
    pub(super) async fn start(
        tag: String,
        ctx: std::sync::Weak<dyn adapter::DialContext>,
    ) -> Result<Self, CoreError> {
        Self::bind(Arc::new(move |target| {
            let ctx = ctx.clone();
            let tag = tag.clone();
            Box::pin(async move {
                let ctx = ctx.upgrade().ok_or_else(|| msg("tor: outbound stopped"))?;
                ctx.dial_detour(Some(&tag), &target).await
            })
        }))
        .await
    }
    async fn bind(dial: Dial) -> Result<Self, CoreError> {
        use futures::StreamExt;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let mut entropy = [0; 24];
        getrandom::fill(&mut entropy).map_err(|_| msg("tor: bridge initialization failed"))?;
        let auth: Arc<str> = entropy
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into();
        let endpoint = Endpoint {
            addr: listener.local_addr()?,
            auth: auth.clone(),
        };
        let task = runtime::spawn_scoped(async move {
            // Dropping the listener task drops every in-flight connection.
            let mut jobs = futures::stream::FuturesUnordered::new();
            loop {
                tokio::select! {
                    inbound=listener.accept()=>{
                        let Ok((socket,_))=inbound else {break};
                        jobs.push(serve(Box::pin(socket),auth.clone(),dial.clone()));
                    }
                    _=jobs.next(), if !jobs.is_empty()=>{}
                }
            }
        });
        Ok(Self { endpoint, task })
    }
    // Supplied over a private pipe. Never put per-run authentication in argv or logs.
    pub(super) fn config(&self) -> String {
        format!(
            "Socks5Proxy {}\nSocks5ProxyUsername relay\nSocks5ProxyPassword {}\n",
            self.endpoint.addr, self.endpoint.auth
        )
    }
}
async fn serve(mut socket: BoxStream, auth: Arc<str>, dial: Dial) -> Result<(), CoreError> {
    use crate::inbound::relay::{read_exact_vec, read_socksaddr};
    let handshake = async {
        let greeting = read_exact_vec(&mut socket, 2).await?;
        if greeting[0] != 5
            || !read_exact_vec(&mut socket, greeting[1] as usize)
                .await?
                .contains(&2)
        {
            socket.write_all(&[5, 255]).await?;
            return Err(msg("tor: bridge authentication required"));
        }
        socket.write_all(&[5, 2]).await?;
        let h = read_exact_vec(&mut socket, 2).await?;
        let name = read_exact_vec(&mut socket, h[1] as usize).await?;
        let n = socket.read_u8().await?;
        let value = read_exact_vec(&mut socket, n as usize).await?;
        if h[0] != 1 || name != b"relay" || value != auth.as_bytes() {
            socket.write_all(&[1, 1]).await?;
            return Err(msg("tor: bridge authentication failed"));
        }
        socket.write_all(&[1, 0]).await?;
        if read_exact_vec(&mut socket, 3).await? != [5, 1, 0] {
            socket.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Err(msg("tor: expected SOCKS CONNECT"));
        }
        read_socksaddr(&mut socket).await
    };
    let dst = tokio::time::timeout(std::time::Duration::from_secs(10), handshake)
        .await
        .map_err(|_| msg("tor: bridge handshake timeout"))??;
    let result = dial(Target {
        host: dst.host,
        port: dst.port,
        network: "tcp".into(),
        inbound: "proxy".into(),
        meta: Default::default(),
    })
    .await;
    socket
        .write_all(&[5, u8::from(result.is_err()), 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut relay = result?;
    tokio::io::copy_bidirectional(&mut socket, &mut relay).await?;
    Ok(())
}

#[derive(Clone)]
pub struct Provider {
    inner: PreferredRuntime,
    endpoint: Option<Endpoint>,
}
pub type Runtime = tor_rtcompat::CompoundRuntime<
    PreferredRuntime,
    PreferredRuntime,
    PreferredRuntime,
    Provider,
    PreferredRuntime,
    PreferredRuntime,
    PreferredRuntime,
>;
pub(super) fn runtime(bridge: Option<&Bridge>) -> io::Result<Runtime> {
    use tor_rtcompat::RuntimeSubstExt;
    let inner = PreferredRuntime::current()?;
    Ok(inner.with_tcp_provider(Provider {
        inner: inner.clone(),
        endpoint: bridge.map(|b| b.endpoint.clone()),
    }))
}

#[async_trait::async_trait]
impl NetStreamProvider for Provider {
    type Stream = <PreferredRuntime as NetStreamProvider>::Stream;
    type Listener = <PreferredRuntime as NetStreamProvider>::Listener;
    type ConnectOptions = <PreferredRuntime as NetStreamProvider>::ConnectOptions;
    type ListenOptions = <PreferredRuntime as NetStreamProvider>::ListenOptions;
    async fn connect(
        &self,
        addr: &SocketAddr,
        options: &Self::ConnectOptions,
    ) -> io::Result<Self::Stream> {
        use futures::io::{AsyncReadExt, AsyncWriteExt};
        let Some(proxy) = &self.endpoint else {
            return self.inner.connect(addr, options).await;
        };
        let mut conn = self.inner.connect(&proxy.addr, &Default::default()).await?;
        let mut reply = [0; 2];
        conn.write_all(&[5, 1, 2]).await?;
        conn.read_exact(&mut reply).await?;
        if reply != [5, 2] {
            return Err(io::Error::other("tor: upstream authentication required"));
        }
        let mut packet = b"\x01\x05relay".to_vec();
        packet.push(proxy.auth.len() as u8);
        packet.extend_from_slice(proxy.auth.as_bytes());
        conn.write_all(&packet).await?;
        conn.read_exact(&mut reply).await?;
        if reply != [1, 0] {
            return Err(io::Error::other("tor: upstream authentication failed"));
        }
        let mut req = vec![5, 1, 0];
        req.extend(common::socksaddr(&addr.ip().to_string(), addr.port()));
        conn.write_all(&req).await?;
        let mut status = [0; 10];
        conn.read_exact(&mut status).await?;
        if status[..4] != [5, 0, 0, 1] {
            return Err(io::Error::other("tor: upstream dial failed"));
        }
        Ok(conn)
    }
    async fn listen(
        &self,
        addr: &SocketAddr,
        options: &Self::ListenOptions,
    ) -> io::Result<Self::Listener> {
        self.inner.listen(addr, options).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn batch112_tor_relay_only() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let bridge = Bridge::bind(Arc::new(move |target| {
            tx.send((target.host.clone(), target.port)).unwrap();
            Box::pin(async move {
                if target.port == 9002 {
                    return Err(msg("synthetic rejection"));
                }
                let (a, mut b) = tokio::io::duplex(64);
                b.write_all(b"ok").await?;
                Ok(Box::pin(a) as BoxStream)
            })
        }))
        .await
        .unwrap();
        let rt = runtime(Some(&bridge)).unwrap();
        let mut client = rt
            .connect(
                &"192.0.2.1:9001".parse::<SocketAddr>().unwrap(),
                &Default::default(),
            )
            .await
            .unwrap();
        let mut read = [0; 2];
        futures::io::AsyncReadExt::read_exact(&mut client, &mut read)
            .await
            .unwrap();
        assert_eq!(&read, b"ok");
        assert_eq!(rx.recv().await.unwrap(), ("192.0.2.1".into(), 9001));
        assert!(rt
            .connect(
                &"[2001:db8::1]:9002".parse::<SocketAddr>().unwrap(),
                &Default::default()
            )
            .await
            .is_err());
        assert_eq!(rx.recv().await.unwrap(), ("2001:db8::1".into(), 9002));
        let mut unauthorized = tokio::net::TcpStream::connect(bridge.endpoint.addr)
            .await
            .unwrap();
        unauthorized.write_all(&[5, 1, 0]).await.unwrap();
        unauthorized.read_exact(&mut read).await.unwrap();
        assert_eq!(read, [5, 255]);
        assert!(rx.try_recv().is_err());
    }
}
