use common::CoreError;
use option::TunOptions;
use tokio::sync::mpsc;

/// One raw IP packet per message, both directions. This is the host
/// boundary: Android VpnService fd, desktop TUN fd, or an in-memory
/// pair for tests.
pub struct PacketChannel {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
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
                close_guard: None,
            },
            PacketChannel {
                tx: b_tx,
                rx: b_rx,
                close_guard: None,
            },
        )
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
