//! Logic for connecting to a derp server.

use core::net::{IpAddr, SocketAddr};
use slice_underlay::GuardedTcp as TcpStream;
use std::io;

use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinSet,
};
use ts_tls_util::ServerName;

use crate::{IpUsage, ServerConnInfo, TlsValidationConfig};

/// Error that may occur while dialing a derp server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Permission was denied before any connection could be attempted.
    #[error("socket protection failed")]
    Protect,
    /// IO error occurred.
    #[error("io error occurred")]
    Io,

    /// Bad parameter.
    #[error("invalid parameter")]
    InvalidParam,
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::PermissionDenied {
            Error::Protect
        } else {
            Error::Io
        }
    }
}

/// Dial a TLS connection to the first server that can successfully establish a TCP
/// connection (they are tried serially in the order presented).
///
/// A returned error is specifically an error constructing the TLS connection.
///
/// Returns `Ok(None)` iff no server could be reached, either due to connectivity errors or
/// because they were not configured to be reachable (see the note in [`dial_region_tcp`]).
/// Currently, self-signed server certs are unsupported, so servers with that configuration
/// are filtered out of the server set.
pub async fn dial_region_tls<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<
    Option<(
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        &'c ServerConnInfo,
        SocketAddr,
    )>,
    Error,
> {
    dial_region_tls_with_underlay(&slice_underlay::Underlay::default(), servers).await
}

/// Use the per-device network for every connection attempt.
pub async fn dial_region_tls_with_underlay<'c, I: IntoIterator<Item = &'c ServerConnInfo>>(
    network: &slice_underlay::Underlay,
    servers: I,
) -> Result<
    Option<(
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static + use<I>,
        &'c ServerConnInfo,
        SocketAddr,
    )>,
    Error,
> {
    let Some((conn, server)) = dial_region_tcp_with_underlay(network, servers).await? else {
        return Ok(None);
    };
    let remote_addr = conn.peer_addr()?;

    let tls_conn = match &server.tls_validation_config {
        TlsValidationConfig::CommonName { common_name } => {
            ts_tls_util::connect(
                ServerName::try_from(common_name.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp common name");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        #[cfg(feature = "insecure-for-tests")]
        TlsValidationConfig::InsecureForTests => {
            tracing::warn!(%server.hostname, "using insecure TLS for tests");

            ts_tls_util::connect_insecure(
                ServerName::try_from(server.hostname.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp hostname");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        TlsValidationConfig::SelfSigned { .. } => {
            // These should be filtered out in `dial_region_tcp`, so we want this to panic.
            unimplemented!("self-signed derp server certs are currently unsupported");
        }
    };

    Ok(Some((tls_conn, server, remote_addr)))
}

/// Attempt to establish a TCP connection to one of the listed servers.
///
/// The servers are attempted serially; both IPv4 and IPv6 connections are concurrently
/// attempted for each server (if respectively enabled in the [`ServerConnInfo`]).
///
/// Returns `None` if no server could be dialed, whether due to encountered errors or
/// because they were not configured to be reachable (both ipv4/ipv6 disabled or stun_only).
/// As a temporary measure, a self-signed TLS certificate configuration also causes server
/// disablement, as this is unsupported.
pub async fn dial_region_tcp<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Option<(TcpStream, &'c ServerConnInfo)> {
    dial_region_tcp_with_underlay(&slice_underlay::Underlay::default(), servers)
        .await
        .inspect_err(|e| tracing::error!(error=%e,"DERP dial failed"))
        .ok()
        .flatten()
}

/// Use the per-device network for every connection attempt.
pub async fn dial_region_tcp_with_underlay<'c>(
    network: &slice_underlay::Underlay,
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<Option<(TcpStream, &'c ServerConnInfo)>, Error> {
    for server in servers {
        if server.stun_only {
            tracing::trace!(%server.hostname, "server is stun only, skip");
            continue;
        }

        // TODO(npry): self-signed certs
        if matches!(
            server.tls_validation_config,
            TlsValidationConfig::SelfSigned { .. }
        ) {
            tracing::warn!(
                %server.hostname,
                "self-signed derp server certs are currently unsupported, skipping server",
            );
            continue;
        }

        // InsecureForTests is allowed through -- TLS verification is skipped in dial_region_tls.

        match dial_server_with_underlay(network, server).await {
            Err(Error::Protect) => return Err(Error::Protect),
            Ok(Some(conn)) => {
                tracing::trace!(
                    remote_addr = %conn.peer_addr().unwrap_or((core::net::Ipv4Addr::UNSPECIFIED, 0).into()),
                    %server.hostname,
                    "derp tcp dial ok",
                );
                return Ok(Some((conn, server)));
            }
            Ok(None) => {
                continue;
            }
            Err(e) => {
                tracing::error!(error = %e, %server.hostname, "failed tcp dialing server");
                continue;
            }
        }
    }

    Ok(None)
}

/// Attempt a TCP connection to a single server.
///
/// IPv4 and IPv6 connections are raced concurrently: the first one to establish wins and is
/// used.
///
/// Returns `None` iff the server has both IPv4 and IPv6 configured as [`IpUsage::Disable`].
pub async fn dial_server(server: &ServerConnInfo) -> Result<Option<TcpStream>, Error> {
    dial_server_with_underlay(&slice_underlay::Underlay::default(), server).await
}

/// Use the per-device network for every connection attempt.
pub async fn dial_server_with_underlay(
    network: &slice_underlay::Underlay,
    server: &ServerConnInfo,
) -> Result<Option<TcpStream>, Error> {
    let mut js = JoinSet::new();

    // TODO(npry): respect ipv6 preference. The go client just adds a flat 200ms sleep to
    //  the ipv4 sample in this case.

    js.spawn(dial_by_ipusage(
        network.clone(),
        server.ipv4,
        server.hostname.clone(),
        server.https_port,
    ));
    js.spawn(dial_by_ipusage(
        network.clone(),
        server.ipv6,
        server.hostname.clone(),
        server.https_port,
    ));

    first_connected(js).await
}

async fn first_connected(
    mut js: JoinSet<io::Result<Option<TcpStream>>>,
) -> Result<Option<TcpStream>, Error> {
    let mut last_error = None;

    while let Some(task) = js.join_next().await {
        let task = match task {
            Ok(task) => task,
            Err(e) => match e.try_into_panic() {
                Ok(payload) => std::panic::resume_unwind(payload),
                Err(_) => continue, // cancellation during runtime teardown
            },
        };
        match task {
            Ok(Some(stream)) => return Ok(Some(stream)),
            Ok(None) => {
                continue;
            }
            Err(e) => {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    return Err(Error::Protect);
                }
                last_error = Some(e);
                continue;
            }
        }
    }

    if let Some(e) = last_error {
        Err(e.into())
    } else {
        Ok(None)
    }
}

#[tracing::instrument(skip_all, level = "trace")]
async fn dial_by_ipusage(
    network: slice_underlay::Underlay,
    ip: IpUsage<impl Into<IpAddr>>,
    hostname: String,
    port: u16,
) -> io::Result<Option<TcpStream>> {
    match ip {
        IpUsage::Disable => Ok(None),
        IpUsage::FixedAddr(ip) => {
            let ip = ip.into();

            network.connect_addr((ip, port).into()).await.map(Some)
        }
        IpUsage::UseDns => network.connect(&hostname, port).await.map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_racing_dial_is_not_a_panic() {
        let mut js = JoinSet::new();
        js.spawn(std::future::pending());
        js.abort_all();
        assert!(matches!(first_connected(js).await, Ok(None)));
    }

    #[tokio::test]
    async fn cancellation_does_not_hide_io_failure() {
        let mut js = JoinSet::new();
        let cancelled = js.spawn(std::future::pending());
        cancelled.abort();
        js.spawn(async { Err(io::ErrorKind::ConnectionRefused.into()) });
        assert!(matches!(first_connected(js).await, Err(Error::Io)));
    }

    #[tokio::test]
    #[should_panic(expected = "dial worker failed")]
    async fn preserves_worker_panic() {
        let mut js = JoinSet::new();
        js.spawn(async { panic!("dial worker failed") });
        drop(first_connected(js).await);
    }
}
