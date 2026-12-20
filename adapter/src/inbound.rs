use common::CoreError;
use option::TunOptions;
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
    /// Engine bound the auto_redirect TPROXY listener(s) on
    /// this port before `open_tun`; the platform's nftables
    /// rules redirect to it (sing-tun `redirect_linux.go`
    /// RedirectServer port). Default: ignore.
    fn set_auto_redirect_port(&self, _port: u16) {}
}

/// Inbound lifecycle as seen by the box orchestrator
/// (official: `adapter.Inbound` Start/Close).
pub trait Inbound: Send + Sync {
    fn tag(&self) -> &str;
}
