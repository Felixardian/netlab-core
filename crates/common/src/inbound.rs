use crate::flow::{FlowJudgeRequest, FlowVerdict};
use crate::BoxFuture;
use crate::CoreError;
use crate::TunOptions;
use std::sync::atomic::AtomicU8;
use std::sync::Arc;
use tokio::sync::mpsc;

/// One device queue of a multi-queue TUN (sing-tun
/// `stack_go_io_linux.go` per-queue platform IO): packets the
/// kernel steered to this queue arrive on `rx`; egress for
/// flows hashed to this queue leaves on `tx`. The first
/// queue is the channel's own `tx`/`rx` pair.
pub struct PacketQueue {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
}

/// One raw IP packet per message, both directions. This is the host
/// boundary: Android VpnService fd, desktop TUN fd, or an in-memory
/// pair for tests.
pub struct PacketChannel {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
    /// Additional device queues beyond the first (Linux
    /// `multi_queue`, IFF_MULTI_QUEUE). Empty for single-queue
    /// devices and every host fd (Android VpnService has one
    /// queue). The stack runs one engine per queue and hashes
    /// flows across them.
    pub extra_queues: Vec<PacketQueue>,
    /// Host memory-pressure source (sing-tun
    /// `StackOptions.MemoryPressure`): 0 none, 1 warning,
    /// 2 critical — the oom-killer service state
    /// (`service/oomkiller`, armed/triggered). `None` when no
    /// oom-killer service is configured, as upstream passes a
    /// nil callback then. The engine injects its shared state
    /// before starting the stack; hosts may set their own.
    pub memory_pressure: Option<Arc<AtomicU8>>,
    /// Platform teardown guard: dropped when the channel (and
    /// thus the TUN stack task owning it) goes away. The Linux
    /// desktop platform parks its route/rule cleanup here so
    /// stop/reload removes policy routing deterministically
    /// instead of relying on pump threads noticing a closed
    /// channel (a reader blocked in `read()` never does, which
    /// left stale rules behind and broke the next start).
    pub close_guard: Option<Box<dyn Send>>,
}

impl PacketChannel {
    /// In-memory pair: packets sent on one end arrive on the other.
    pub fn pair() -> (Self, Self) {
        let (a_tx, b_rx) = mpsc::channel(1024);
        let (b_tx, a_rx) = mpsc::channel(1024);
        (
            PacketChannel {
                tx: a_tx,
                rx: a_rx,
                extra_queues: Vec::new(),
                memory_pressure: None,
                close_guard: None,
            },
            PacketChannel {
                tx: b_tx,
                rx: b_rx,
                extra_queues: Vec::new(),
                memory_pressure: None,
                close_guard: None,
            },
        )
    }

    /// Total device queues including the first.
    pub fn queue_count(&self) -> usize {
        1 + self.extra_queues.len()
    }
}

/// Hand an already collected device burst to a bounded, single-producer
/// packet queue. Reserve once and publish back-to-back. No wait for more
/// packets, no framing change. Only device threads may call this function.
/// The close guard sets `closed` and unparks the reader on shutdown.
#[cfg(unix)]
pub fn publish_packet_burst(
    tx: &mpsc::Sender<Vec<u8>>,
    batch: &mut Vec<Vec<u8>>,
    closed: &std::sync::atomic::AtomicBool,
) -> bool {
    use std::sync::atomic::Ordering;
    if batch.is_empty() {
        return true;
    }
    let n = batch.len();
    let permits = match tx.try_reserve_many(n) {
        Ok(slots) => slots,
        Err(mpsc::error::TrySendError::Closed(_)) => return false,
        Err(mpsc::error::TrySendError::Full(_)) => {
            // Backpressure must be interruptible even if a live receiver
            // stops draining before dropping the platform guard.
            use std::future::Future;
            use std::task::{Context, Poll, Wake, Waker};
            struct Resume(std::thread::Thread);
            impl Wake for Resume {
                fn wake(self: Arc<Self>) {
                    self.0.unpark();
                }
                fn wake_by_ref(self: &Arc<Self>) {
                    self.0.unpark();
                }
            }
            let waker = Waker::from(Arc::new(Resume(std::thread::current())));
            let mut cx = Context::from_waker(&waker);
            let mut reserve = std::pin::pin!(tx.reserve_many(n));
            loop {
                if closed.load(Ordering::Acquire) {
                    return false;
                }
                match reserve.as_mut().poll(&mut cx) {
                    Poll::Ready(Ok(slots)) => break slots,
                    Poll::Ready(Err(_)) => return false,
                    Poll::Pending => std::thread::park(),
                }
            }
        }
    };
    for (slot, frame) in permits.zip(batch.drain(..)) {
        slot.send(frame);
    }
    true
}

/// JudgeFlow callback handed to an auto_redirect platform
/// (sing-tun `AutoRedirectHandler.JudgeFlow`, called from the
/// nfqueue pre-match handler in `nfqueue_linux.go`).
pub type AutoRedirectJudge = Arc<
    dyn Fn(FlowJudgeRequest) -> BoxFuture<'static, Result<FlowVerdict, CoreError>> + Send + Sync,
>;

/// Everything the engine resolves before `open_tun` for the
/// auto_redirect / route-address-set platform stage
/// (`protocol/tun/inbound.go` Start: RedirectServer port,
/// `RouteAddressSet` callback prefixes from
/// `ExtractIPSet`, bridge interfaces registered by bridge
/// outbounds for the ingress-return rules).
#[derive(Clone, Default)]
pub struct AutoRedirectContext {
    /// Redirect-server TCP port (0 when auto_redirect is off).
    pub port: u16,
    /// Pre-match judge; `None` only when auto_redirect is off.
    pub judge: Option<AutoRedirectJudge>,
    /// `route_address_set` prefixes (CIDR strings, both families).
    pub route_include: Vec<String>,
    /// `route_exclude_address_set` prefixes.
    pub route_exclude: Vec<String>,
    /// Bridge outbound TUN names (ingress must not be
    /// re-judged / re-marked, sing-tun BridgeInterface).
    pub bridge_interfaces: Vec<String>,
    /// Instance logger for auto_redirect install diagnostics
    /// (inbound/tun[<tag>]).
    pub logger: Option<Arc<crate::Logger>>,
}

/// Platform interface abstraction (official: `adapter.PlatformInterface`
/// `OpenInterface`, `protocol/tun/inbound.go` Start). The host creates
/// the interface (applying address/mtu/routes itself, e.g. Android
/// VpnService.Builder) and returns the packet channel.
pub trait TunPlatform: Send + Sync {
    fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError>;
    /// Kernel-unimplemented tun fields this platform applies
    /// itself inside `open_tun` (e.g. Linux netns/multi_queue/
    /// auto_redirect in sing-tun `tun_linux.go`/`redirect_linux.go`).
    /// Named fields are exempt from the proto start-time
    /// unimplemented error; everything else still errors.
    fn handled_fields(&self) -> &'static [&'static str] {
        &[]
    }
    /// Engine bound the auto_redirect redirect listener(s) and
    /// resolved the route-address-set prefixes before
    /// `open_tun` (sing-tun `redirect_linux.go` Start /
    /// `protocol/tun/inbound.go` RouteAddressSet callback).
    /// Default: ignore (host platforms own auto_redirect).
    fn set_auto_redirect_context(&self, _context: AutoRedirectContext) {}
    /// Live `route_*_set` update (sing-tun
    /// `AutoRedirect.UpdateRouteAddressSet`, driven by the
    /// rule-set update callback upstream; here the engine
    /// polls the extracted prefixes). Default: ignore.
    fn update_route_address_set(
        &self,
        _include: &[String],
        _exclude: &[String],
    ) -> Result<(), CoreError> {
        Ok(())
    }
}

/// Inbound lifecycle as seen by the box orchestrator
/// (official: `adapter.Inbound` Start/Close).
pub trait Inbound: Send + Sync {
    fn tag(&self) -> &str;
}
