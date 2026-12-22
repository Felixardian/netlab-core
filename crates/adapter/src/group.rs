//! Group boundary (official: `protocol/group/`,
//! `common/interrupt`, `common/urltest` as seen from the
//! assembled engine).
//!
//! Phase 3d (docs/architecture-phase3-audit.md §4): the
//! group domain (selector/urltest/loadbalance selection,
//! URLTest health checking, provider dynamic nodes) lives
//! in `crates/group`; everything it needs from the
//! assembled engine that can be said with common/primitive
//! types — leaf dials, logging, the per-box scope, member
//! network support — crosses [`GroupContext`]. The engine
//! implements it; the group crate depends only on the
//! trait and never on the engine. Option-typed queries
//! (outbound kind clones, provider configuration, the
//! dynamic-node factory) are typed in the group crate,
//! which already carries the transitional option
//! dependency (adapter sees no option types, Phase 1b;
//! same split as the dns crate's conditions matcher).
//!
//! Interrupt registration is the reverse direction: dial
//! paths (engine/tunnel) register each connection under
//! the selector/urltest groups resolved along the way
//! through [`GroupConnectionRegistry`], implemented by the
//! group domain, which owns the per-group connection
//! table. [`GROUP_CHAIN`] records those groups during a
//! dial; switching a selection interrupts internal
//! connections always and external (routed inbound) ones
//! only when `interrupt_exist_connections` is set
//! (common/interrupt.Group.Interrupt).

use crate::context::BoxFuture;
use crate::outbound::PacketConn;
use common::{msg, BoxStream, CoreError, LogLevel, Target, UdpAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

tokio::task_local! {
    /// (groups resolved in this dial, external flag).
    /// Arc<Mutex> keeps the scope Send across await points.
    /// Lives in adapter (Phase 3d) so the group crate
    /// (which records selector/urltest picks) and the
    /// engine dial paths (which open the scope and register
    /// the resulting connection) share one chain; the
    /// semantics are unchanged from the former engine
    /// task-local.
    pub static GROUP_CHAIN: Arc<Mutex<(Vec<String>, bool)>>;
}

/// Groups resolved so far in the current dial scope;
/// empty outside a scope.
pub fn group_chain_snapshot() -> Vec<String> {
    GROUP_CHAIN
        .try_with(|chain| chain.lock().unwrap().0.clone())
        .unwrap_or_default()
}

/// Record a selector/urltest group resolved during this
/// dial (no-op outside a scope; duplicates recorded once).
pub fn record_group_chain(tag: &str) {
    let _ = GROUP_CHAIN.try_with(|chain| {
        let mut chain = chain.lock().unwrap();
        if !chain.0.iter().any(|g| g == tag) {
            chain.0.push(tag.to_string());
        }
    });
}

/// Interrupt handle of one registered connection
/// (common/interrupt): interrupting closes reads (EOF),
/// fails writes/sends, and wakes pending packet receives
/// with an error.
pub struct InterruptHandle {
    closed: AtomicBool,
    notify: tokio::sync::Notify,
}

impl InterruptHandle {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            closed: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        })
    }
    pub fn interrupt(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

impl crate::flow::FlowHandle for InterruptHandle {
    fn close_flow(&self) {
        self.interrupt();
    }
    fn is_closed(&self) -> bool {
        InterruptHandle::is_closed(self)
    }
}

/// Stream wrapper carrying a group interrupt handle.
pub struct InterruptStream {
    pub inner: BoxStream,
    pub handle: Arc<InterruptHandle>,
}

impl tokio::io::AsyncRead for InterruptStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.handle.is_closed() {
            return std::task::Poll::Ready(Ok(())); // EOF
        }
        // Register for interrupt wakeup; without this a switch
        // never wakes a blocked read (notify_waiters with no
        // registered waiter is lost).
        {
            let handle = self.handle.clone();
            let notified = handle.notify.notified();
            tokio::pin!(notified);
            if std::future::Future::poll(notified.as_mut(), cx).is_ready() || handle.is_closed() {
                return std::task::Poll::Ready(Ok(()));
            }
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for InterruptStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.handle.is_closed() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection interrupted by group switch",
            )));
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Packet connection wrapper carrying a group interrupt
/// handle.
pub struct InterruptPacket {
    pub inner: PacketConn,
    pub handle: Arc<InterruptHandle>,
}

impl crate::outbound::PacketConnection for InterruptPacket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        dst: &'a UdpAddr,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            self.inner.send_to(payload, dst).await
        })
    }
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, Result<(UdpAddr, Vec<u8>), CoreError>> {
        Box::pin(async move {
            if self.handle.is_closed() {
                return Err(msg("connection interrupted by group switch"));
            }
            tokio::select! {
                _ = self.handle.notify.notified() => {
                    Err(msg("connection interrupted by group switch"))
                }
                result = self.inner.recv_from() => result,
            }
        })
    }
}

/// Narrow host contract for the group domain (Phase 3d
/// extraction), primitive-typed half. Leaf dials are
/// depth-0; group-chain interrupt registration and
/// exchange-dial guarding stay engine-side, exactly as
/// the former `impl Engine` methods behaved.
pub trait GroupContext: Send + Sync {
    /// This engine's per-box scope (certificate store +
    /// NTP clock), installed around group entry points and
    /// carried into background loops.
    fn scope(&self) -> runtime::EngineScope;
    /// Tagged log point (logFactory.NewLogger(tag)).
    fn log_tagged(&self, level: LogLevel, tag: &str, message: String);
    /// Outbound logger tag (`outbound/<type>[<tag>]` form,
    /// provider-dynamic nodes included).
    fn outbound_log_tag(&self, tag: &str) -> String;
    /// Provider logger tag (`provider/<type>[<tag>]` form).
    fn provider_log_tag(&self, tag: &str) -> String;
    /// Dial TCP through a resolved leaf outbound/endpoint
    /// (depth 0; URLTest probe dial).
    fn dial_leaf<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<BoxStream, CoreError>>;
    /// Whether a group member supports a network
    /// ("tcp"/"udp"/"icmp"; urltest Select(network) member
    /// filter, adapter Network lists).
    fn member_supports_network(&self, tag: &str, network: &str) -> bool;
}

/// Interrupt registration contract (common/interrupt):
/// dial paths register a finished connection under every
/// group resolved along the way; the group domain owns
/// the table and interrupts on selection switches.
/// `external` marks routed inbound connections (closed on
/// switch only with interrupt_exist_connections);
/// DNS-client and adapter-internal dials are internal.
pub trait GroupConnectionRegistry: Send + Sync {
    /// Register one connection under `groups`; `None`
    /// when no group was resolved (nothing to interrupt).
    fn register_group_connection(
        &self,
        groups: &[String],
        external: bool,
    ) -> Option<Arc<InterruptHandle>>;

    /// Wrap a dialed stream for group interruption.
    fn wrap_group_stream(&self, stream: BoxStream, groups: &[String], external: bool) -> BoxStream {
        match self.register_group_connection(groups, external) {
            Some(handle) => Box::pin(InterruptStream {
                inner: stream,
                handle,
            }),
            None => stream,
        }
    }

    /// Wrap a packet connection for group interruption.
    fn wrap_group_packet(&self, conn: PacketConn, groups: &[String], external: bool) -> PacketConn {
        match self.register_group_connection(groups, external) {
            Some(handle) => Arc::new(InterruptPacket {
                inner: conn,
                handle,
            }),
            None => conn,
        }
    }
}
