use super::*;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

type Handle = *mut std::ffi::c_void;
type AdapterHandle = Handle;
type SessionHandle = Handle;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

type WintunCreateAdapter =
    unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> AdapterHandle;
type WintunCloseAdapter = unsafe extern "system" fn(AdapterHandle);
type WintunStartSession = unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle;
type WintunEndSession = unsafe extern "system" fn(SessionHandle);
type WintunGetReadWaitEvent = unsafe extern "system" fn(SessionHandle) -> Handle;
type WintunReceivePacket = unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8;
type WintunReleaseReceivePacket = unsafe extern "system" fn(SessionHandle, *const u8);
type WintunAllocateSendPacket = unsafe extern "system" fn(SessionHandle, u32) -> *mut u8;
type WintunSendPacket = unsafe extern "system" fn(SessionHandle, *const u8);

extern "system" {
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut std::ffi::c_void;
    fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
    fn GetLastError() -> u32;
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain(Some(0)).collect()
}

/// Runtime-loaded wintun.dll API (sing-tun tun_windows.go
/// loads the same DLL; it is not linked).
struct Wintun {
    create_adapter: WintunCreateAdapter,
    close_adapter: WintunCloseAdapter,
    start_session: WintunStartSession,
    end_session: WintunEndSession,
    get_read_wait_event: WintunGetReadWaitEvent,
    receive_packet: WintunReceivePacket,
    release_receive_packet: WintunReleaseReceivePacket,
    allocate_send_packet: WintunAllocateSendPacket,
    send_packet: WintunSendPacket,
}

// SAFETY: function pointers into a loaded DLL; the module
// handle is intentionally leaked for the process lifetime
// (upstream keeps wintun.dll loaded likewise).
unsafe impl Send for Wintun {}
unsafe impl Sync for Wintun {}

fn load_wintun() -> Result<Arc<Wintun>, CoreError> {
    use std::sync::OnceLock;
    static WINTUN: OnceLock<Result<Arc<Wintun>, String>> = OnceLock::new();
    let result = WINTUN.get_or_init(|| {
        // SAFETY: LoadLibraryW with a NUL-terminated name.
        let module = unsafe { LoadLibraryW(wide("wintun.dll").as_ptr()) };
        if module.is_null() {
            return Err(format!(
                "load wintun.dll failed (error {}); wintun.dll must sit next to the executable",
                unsafe { GetLastError() }
            ));
        }
        macro_rules! symbol {
            ($name:literal, $ty:ty) => {{
                // SAFETY: GetProcAddress on the loaded module.
                let proc = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                if proc.is_null() {
                    return Err(format!("wintun.dll missing export {}", $name));
                }
                // SAFETY: export signature per wintun.h.
                unsafe { std::mem::transmute::<*mut std::ffi::c_void, $ty>(proc) }
            }};
        }
        Ok(Arc::new(Wintun {
            create_adapter: symbol!("WintunCreateAdapter", WintunCreateAdapter),
            close_adapter: symbol!("WintunCloseAdapter", WintunCloseAdapter),
            start_session: symbol!("WintunStartSession", WintunStartSession),
            end_session: symbol!("WintunEndSession", WintunEndSession),
            get_read_wait_event: symbol!("WintunGetReadWaitEvent", WintunGetReadWaitEvent),
            receive_packet: symbol!("WintunReceivePacket", WintunReceivePacket),
            release_receive_packet: symbol!(
                "WintunReleaseReceivePacket",
                WintunReleaseReceivePacket
            ),
            allocate_send_packet: symbol!("WintunAllocateSendPacket", WintunAllocateSendPacket),
            send_packet: symbol!("WintunSendPacket", WintunSendPacket),
        }))
    });
    match result {
        Ok(wintun) => Ok(wintun.clone()),
        Err(error) => Err(msg(error.clone())),
    }
}

/// One wintun adapter+session. Handles are raw pointers;
/// ownership is exclusive and teardown is explicit.
pub struct WintunDevice {
    wintun: Arc<Wintun>,
    adapter: AdapterHandle,
    session: SessionHandle,
    pub name: String,
}

// SAFETY: session send/receive are documented thread-safe
// for one reader + one writer; adapter close happens only
// in teardown after pumps stop using it via the guard.
unsafe impl Send for WintunDevice {}
unsafe impl Sync for WintunDevice {}

impl WintunDevice {
    pub fn open(name: &str) -> Result<Arc<Self>, CoreError> {
        let wintun = load_wintun()?;
        let name = if name.is_empty() {
            "sing-box".to_string()
        } else {
            name.to_string()
        };
        // SAFETY: wide NUL-terminated strings; null GUID =
        // random adapter GUID.
        let adapter = unsafe {
            (wintun.create_adapter)(
                wide(&name).as_ptr(),
                wide("sing-box").as_ptr(),
                std::ptr::null(),
            )
        };
        if adapter.is_null() {
            return Err(msg(format!(
                "WintunCreateAdapter {name} failed (error {}; administrator required)",
                unsafe { GetLastError() }
            )));
        }
        // Ring capacity 8 MiB (power of two within
        // WINTUN_MIN/MAX_RING_CAPACITY).
        // SAFETY: adapter just created.
        let session = unsafe { (wintun.start_session)(adapter, 0x80_0000) };
        if session.is_null() {
            // SAFETY: adapter owned here, no session.
            unsafe { (wintun.close_adapter)(adapter) };
            return Err(msg(format!(
                "WintunStartSession {name} failed (error {})",
                unsafe { GetLastError() }
            )));
        }
        Ok(Arc::new(Self {
            wintun,
            adapter,
            session,
            name,
        }))
    }

    pub fn read_packet(&self) -> Option<Vec<u8>> {
        loop {
            let mut size: u32 = 0;
            // SAFETY: session live while device Arc held.
            let packet = unsafe { (self.wintun.receive_packet)(self.session, &mut size) };
            if !packet.is_null() {
                // SAFETY: packet points to `size` bytes in
                // the ring until released.
                let bytes = unsafe { std::slice::from_raw_parts(packet, size as usize) }.to_vec();
                // SAFETY: releasing the received packet.
                unsafe { (self.wintun.release_receive_packet)(self.session, packet) };
                return Some(bytes);
            }
            // ERROR_NO_MORE_ITEMS: wait for the read event.
            // SAFETY: event handle owned by the session.
            let event = unsafe { (self.wintun.get_read_wait_event)(self.session) };
            if event.is_null() {
                return None;
            }
            // SAFETY: waiting on the session read event.
            let waited = unsafe { WaitForSingleObject(event, 1000) };
            if waited != 0 {
                // Timeout: loop so a closed device (session
                // ended by teardown) is re-checked by the
                // caller's closed flag between packets; a
                // hard wait failure ends the pump.
                if waited == 0xFFFF_FFFF {
                    return None;
                }
            }
        }
    }

    pub fn write_packet(&self, packet: &[u8]) -> bool {
        if packet.len() > 0xFFFF {
            return true; // drop oversize, keep pumping
        }
        // SAFETY: session live while device Arc held.
        let buffer =
            unsafe { (self.wintun.allocate_send_packet)(self.session, packet.len() as u32) };
        if buffer.is_null() {
            return true; // ring full: drop frame (sing-tun)
        }
        // SAFETY: buffer holds packet.len() bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            (self.wintun.send_packet)(self.session, buffer);
        }
        true
    }

    pub fn close(&self) {
        // SAFETY: teardown is once-only via the guard/port
        // closed flag; pumps hold Arc clones but only call
        // receive/send, which fail harmlessly after end.
        unsafe {
            (self.wintun.end_session)(self.session);
            (self.wintun.close_adapter)(self.adapter);
        }
    }
}

/// Default gateway via `netsh interface ipv4 show route`
/// is locale-dependent; use PowerShell Get-NetRoute,
/// whose output fields are stable.
pub fn default_gateway() -> Option<IpAddr> {
    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop",
        ])
        .output()
        .ok()?;
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<IpAddr>()
        .ok()
}

pub struct WindowsTunPlatform;

impl TunPlatform for WindowsTunPlatform {
    fn open_tun(&self, tag: &str, options: &TunOptions) -> Result<PacketChannel, CoreError> {
        check_supported(tag, options)?;
        let requested = options.interface_name.clone().unwrap_or_default();
        let device =
            WintunDevice::open(&requested).map_err(|e| msg(format!("tun inbound {tag}: {e}")))?;
        let plan = windows_tun_plan(&device.name, options, default_gateway())?;
        if let Err(error) = plan.apply(&format!("tun inbound {tag}")) {
            device.close();
            return Err(error);
        }
        let (host_tx, stack_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
        let (stack_tx, host_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
        let reader = device.clone();
        pump_reader(move || reader.read_packet(), host_tx);
        let writer = device.clone();
        pump_writer(host_rx, move |packet| writer.write_packet(packet));
        struct Guard {
            plan: PlatformPlan,
            device: Arc<WintunDevice>,
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                self.plan.teardown_best_effort();
                self.device.close();
            }
        }
        Ok(PacketChannel {
            tx: stack_tx,
            rx: stack_rx,
            extra_queues: Vec::new(),
            memory_pressure: None,
            close_guard: Some(Box::new(Guard { plan, device })),
        })
    }
}

/// Bridge backend (protocol/bridge backend_windows.go):
/// wintun + forwarding + netsh NAT. IPv6 port disabled
/// (netsh routing NAT is IPv4-only).
pub fn start_bridge(
    tag: &str,
    bound_interface: &str,
    bridge_name: &str,
    index: usize,
) -> Result<Arc<dyn FlowPort>, CoreError> {
    let (v4, _v6) = bridge_port_addresses(index);
    if bound_interface.is_empty() {
        return Err(msg(format!(
            "bridge outbound {tag}: windows bridge requires an explicit egress `interface` for netsh NAT (auto egress selection not ported)"
        )));
    }
    let device =
        WintunDevice::open(bridge_name).map_err(|e| msg(format!("bridge outbound {tag}: {e}")))?;
    let plan = windows_bridge_plan(&device.name, bound_interface, v4);
    if let Err(error) = plan.apply(&format!("bridge outbound {tag}")) {
        device.close();
        return Err(msg(format!(
            "{error} (windows bridge NAT needs the Routing and Remote Access role; desktop Windows without RRAS cannot NAT — explicit failure, no fake forwarding)"
        )));
    }
    let writer = device.clone();
    let teardown_device = device.clone();
    let port = DeviceBridgePort::new(
        device.name.clone(),
        v4,
        None,
        Box::new(move |packet| {
            writer.write_packet(packet);
            Ok(())
        }),
        Box::new(move || {
            plan.teardown_best_effort();
            teardown_device.close();
        }),
    );
    let weak = Arc::downgrade(&port);
    let reader = device.clone();
    std::thread::spawn(move || {
        while let Some(packet) = reader.read_packet() {
            match weak.upgrade() {
                Some(port) if !port.is_closed() => port.deliver_return(&packet),
                _ => break,
            }
        }
    });
    Ok(port as Arc<dyn FlowPort>)
}
