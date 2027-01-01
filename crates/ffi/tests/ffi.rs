//! C-ABI real-chain tests: check/start mixed inbound through the
//! extern surface, selector + clash-mode switching, platform
//! callbacks (protect / wifi / interfaces / owner / log), tun
//! open_tun fd delivery over a datagram socketpair with raw IP
//! packets, and error paths that must not crash.

use singbox_ffi::*;
use std::ffi::{c_char, c_void, CStr, CString};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

fn http_204_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
            });
        }
    });
    addr
}

fn cstring(text: &str) -> CString {
    CString::new(text).unwrap()
}

unsafe fn take_string(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "expected string out-parameter");
    let text = CStr::from_ptr(ptr).to_string_lossy().to_string();
    sbffi_free_string(ptr);
    text
}

struct CallResult {
    code: i32,
    out: Option<String>,
    err: Option<String>,
}

fn call_json(body: impl FnOnce(*mut *mut c_char, *mut *mut c_char) -> i32) -> CallResult {
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut err: *mut c_char = std::ptr::null_mut();
    let code = body(&mut out, &mut err);
    CallResult {
        code,
        out: if out.is_null() {
            None
        } else {
            Some(unsafe { take_string(out) })
        },
        err: if err.is_null() {
            None
        } else {
            Some(unsafe { take_string(err) })
        },
    }
}

fn call_void(body: impl FnOnce(*mut *mut c_char) -> i32) -> CallResult {
    call_json(|_, err| body(err))
}

#[derive(Default)]
struct MockHost {
    protect_calls: AtomicI32,
    logs: Mutex<Vec<(i32, String)>>,
    clash_modes: Mutex<Vec<String>>,
    selects: Mutex<Vec<(String, String)>>,
    owner_calls: AtomicI32,
    tun_options: Mutex<Option<String>>,
    tun_peer: Mutex<Option<std::os::unix::net::UnixDatagram>>,
    local_dns_calls: Mutex<Vec<(String, String)>>,
}

unsafe fn mock_from(user_data: *mut c_void) -> &'static MockHost {
    &*(user_data as *const MockHost)
}

unsafe extern "C" fn mock_protect(
    user_data: *mut c_void,
    fd: i32,
    _destination: *const c_char,
) -> i32 {
    assert!(fd >= 0, "protect called with invalid fd");
    mock_from(user_data)
        .protect_calls
        .fetch_add(1, Ordering::SeqCst);
    0
}

unsafe extern "C" fn mock_open_tun(
    user_data: *mut c_void,
    _tag: *const c_char,
    options_json: *const c_char,
    out_fd: *mut i32,
) -> i32 {
    let host = mock_from(user_data);
    *host.tun_options.lock().unwrap() =
        Some(CStr::from_ptr(options_json).to_string_lossy().to_string());
    let (kernel_end, host_end) = std::os::unix::net::UnixDatagram::pair().unwrap();
    host_end
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    *host.tun_peer.lock().unwrap() = Some(host_end);
    use std::os::fd::IntoRawFd;
    *out_fd = kernel_end.into_raw_fd();
    0
}

unsafe extern "C" fn mock_get_interfaces(
    _user_data: *mut c_void,
    buf: *mut c_char,
    cap: i32,
) -> i32 {
    let text = r#"[{"index":3,"mtu":1500,"name":"wlan0","addresses":["192.168.1.5/24"],"flags":0,"type":0,"dns_server":["192.168.1.1"],"dns_search_domain":[],"gateway":["192.168.1.1"],"metered":false}]"#;
    write_mock_buffer(text, buf, cap)
}

unsafe extern "C" fn mock_read_wifi(
    _user_data: *mut c_void,
    ssid_buf: *mut c_char,
    ssid_cap: i32,
    bssid_buf: *mut c_char,
    bssid_cap: i32,
) -> i32 {
    write_mock_buffer("HomeWiFi", ssid_buf, ssid_cap);
    write_mock_buffer("aa:bb:cc:dd:ee:ff", bssid_buf, bssid_cap);
    0
}

unsafe extern "C" fn mock_find_owner(
    user_data: *mut c_void,
    ip_protocol: i32,
    _source: *const c_char,
    _source_port: i32,
    _destination: *const c_char,
    _destination_port: i32,
    buf: *mut c_char,
    cap: i32,
) -> i32 {
    assert_eq!(ip_protocol, 6);
    mock_from(user_data)
        .owner_calls
        .fetch_add(1, Ordering::SeqCst);
    write_mock_buffer(
        r#"{"user_id":10123,"user_name":"u0_a123","process_path":"/data/app/com.example.app/base.apk","package_names":["com.example.app"]}"#,
        buf,
        cap,
    )
}

unsafe extern "C" fn mock_on_log(user_data: *mut c_void, level: i32, message: *const c_char) {
    mock_from(user_data)
        .logs
        .lock()
        .unwrap()
        .push((level, CStr::from_ptr(message).to_string_lossy().to_string()));
}

unsafe extern "C" fn mock_on_clash_mode(user_data: *mut c_void, mode: *const c_char) {
    mock_from(user_data)
        .clash_modes
        .lock()
        .unwrap()
        .push(CStr::from_ptr(mode).to_string_lossy().to_string());
}

unsafe extern "C" fn mock_on_select(
    user_data: *mut c_void,
    group: *const c_char,
    member: *const c_char,
) {
    mock_from(user_data).selects.lock().unwrap().push((
        CStr::from_ptr(group).to_string_lossy().to_string(),
        CStr::from_ptr(member).to_string_lossy().to_string(),
    ));
}

unsafe extern "C" fn mock_local_dns_raw(_user_data: *mut c_void) -> i32 {
    0 // lookup mode
}

unsafe extern "C" fn mock_local_dns_lookup(
    user_data: *mut c_void,
    network: *const c_char,
    domain: *const c_char,
    buf: *mut c_char,
    cap: i32,
) -> i32 {
    let network = CStr::from_ptr(network).to_string_lossy().to_string();
    let domain = CStr::from_ptr(domain).to_string_lossy().to_string();
    mock_from(user_data)
        .local_dns_calls
        .lock()
        .unwrap()
        .push((network.clone(), domain.clone()));
    if domain.trim_end_matches('.') == "echo.test" && network == "ip4" {
        write_mock_buffer("127.0.0.1\n", buf, cap)
    } else {
        write_mock_buffer("", buf, cap)
    }
}

fn write_mock_buffer(text: &str, buf: *mut c_char, cap: i32) -> i32 {
    let needed = text.len() as i32 + 1;
    if cap >= needed {
        unsafe {
            std::ptr::copy_nonoverlapping(text.as_ptr(), buf as *mut u8, text.len());
            *buf.add(text.len()) = 0;
        }
    }
    needed
}

fn mock_callbacks(host: &Arc<MockHost>) -> SbPlatformCallbacks {
    SbPlatformCallbacks {
        user_data: Arc::as_ptr(host) as *mut c_void,
        protect_socket: Some(mock_protect),
        open_tun: Some(mock_open_tun),
        get_interfaces: Some(mock_get_interfaces),
        read_wifi_state: Some(mock_read_wifi),
        find_connection_owner: Some(mock_find_owner),
        send_notification: None,
        cancel_notification: None,
        clear_dns_cache: None,
        on_log: Some(mock_on_log),
        on_clash_mode: Some(mock_on_clash_mode),
        on_select: Some(mock_on_select),
        local_dns_raw: Some(mock_local_dns_raw),
        local_dns_exchange: None,
        local_dns_lookup: Some(mock_local_dns_lookup),
        tailscale_seal: None,
        tailscale_open: None,
    }
}

fn socks5_echo(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream =
        TcpStream::connect_timeout(&proxy, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).map_err(|e| e.to_string())?;
    assert_eq!(resp, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match target.ip() {
        std::net::IpAddr::V4(ip) => req.extend_from_slice(&ip.octets()),
        _ => unreachable!(),
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[1] != 0x00 {
        return Err(format!("socks connect rejected: {head:?}"));
    }
    stream.write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).map_err(|e| e.to_string())?;
    Ok(got)
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(clippy::too_many_arguments)]
fn tcp_packet(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&dst_port.to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    segment.extend_from_slice(&[0x50, flags]);
    segment.extend_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 0]);
    segment.extend_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&segment);
    let sum = checksum(&pseudo);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    let total = 20 + segment.len();
    let mut packet = Vec::with_capacity(total);
    packet.extend_from_slice(&[0x45, 0]);
    packet.extend_from_slice(&(total as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(&segment);
    packet
}

struct TcpView {
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Vec<u8>,
}

fn parse_tcp(packet: &[u8]) -> Option<TcpView> {
    if packet.len() < 40 || packet[9] != 6 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    let segment = &packet[ihl..];
    let data_offset = (segment[12] >> 4) as usize * 4;
    Some(TcpView {
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        ack: u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]),
        flags: segment[13],
        payload: segment[data_offset..].to_vec(),
    })
}

/// The socket protector registry is process-wide (one platform
/// per process, like libbox), so service tests run serially.
static SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn ffi_service_real_chain() {
    let _serial = SERIAL.lock().unwrap();
    let echo = echo_server();
    let http = http_204_server();
    let host = Arc::new(MockHost::default());
    let callbacks = mock_callbacks(&host);

    // Bad config: error string, no crash, no service.
    let bad = cstring(r#"{"outbounds":[{"type":"nope","tag":"x"}]}"#);
    let result = call_void(|err| unsafe { sbffi_check_config(bad.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_ERROR);
    assert!(result.err.unwrap().contains("nope"));
    let mut err: *mut c_char = std::ptr::null_mut();
    let service = unsafe { sbffi_service_create(bad.as_ptr(), &callbacks, &mut err) };
    assert!(service.is_null());
    assert!(!err.is_null());
    unsafe { sbffi_free_string(err) };
    // D-02: config.check covers construction validation:
    // a hysteria2 inbound without tls.enabled fails check,
    // not just start.
    let hy2_no_tls = cstring(
        r#"{"inbounds":[{"type":"hysteria2","tag":"in","listen":"127.0.0.1","listen_port":0,"users":[{"password":"p"}]}]}"#,
    );
    let result = call_void(|err| unsafe { sbffi_check_config(hy2_no_tls.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_ERROR);
    assert!(result
        .err
        .unwrap()
        .contains("hysteria2 inbound: tls.enabled is required"));
    // Null arguments are invalid, not crashes.
    let result = call_void(|err| unsafe { sbffi_check_config(std::ptr::null(), err) });
    assert_eq!(result.code, SBFFI_INVALID);
    let result = call_void(|err| unsafe { sbffi_service_start(std::ptr::null_mut(), err) });
    assert_eq!(result.code, SBFFI_INVALID);

    // Mixed inbound + selector + clash mode + package rule. The
    // package rule only matches when find_connection_owner fills
    // the package name; without it traffic would hit block.
    let config = format!(
        r#"{{
          "log": {{"level": "info"}},
          "inbounds": [{{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}}],
          "outbounds": [
            {{"type":"direct","tag":"direct"}},
            {{"type":"block","tag":"block"}},
            {{"type":"selector","tag":"sel","outbounds":["direct","block"],"default":"direct"}},
            {{"type":"urltest","tag":"auto","outbounds":["direct"],
              "url":"http://127.0.0.1:{}/generate_204","interval":"10m","idle_timeout":"1h"}}
          ],
          "route": {{
            "auto_detect_interface": true,
            "rules": [
              {{"clash_mode":["Global"],"outbound":"block"}},
              {{"package_name":["com.example.app"],"outbound":"sel"}}
            ],
            "final": "block"
          }},
          "experimental": {{"clash_api": {{"external_controller":"127.0.0.1:0","default_mode":"Rule"}}}}
        }}"#,
        http.port()
    );
    let config_c = cstring(&config);
    let result = call_void(|err| unsafe { sbffi_check_config(config_c.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let mut has_tun = -1;
    let result =
        call_void(|err| unsafe { sbffi_has_tun_inbound(config_c.as_ptr(), &mut has_tun, err) });
    assert_eq!(result.code, SBFFI_OK);
    assert_eq!(has_tun, 0);

    let mut err: *mut c_char = std::ptr::null_mut();
    let service = unsafe { sbffi_service_create(config_c.as_ptr(), &callbacks, &mut err) };
    assert!(!service.is_null(), "create failed");
    let result = call_void(|err| unsafe { sbffi_service_start(service, err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    // Double start errors explicitly.
    let result = call_void(|err| unsafe { sbffi_service_start(service, err) });
    assert_eq!(result.code, SBFFI_ERROR);

    let status = call_json(|out, err| unsafe { sbffi_status(service, out, err) });
    assert_eq!(status.code, SBFFI_OK);
    let status: serde_json::Value = serde_json::from_str(&status.out.unwrap()).unwrap();
    let proxy: SocketAddr = status["listen"]["in"].as_str().unwrap().parse().unwrap();
    assert!(status["started_at"].as_i64().unwrap() > 0);

    // Real traffic: socks5 -> package rule (owner callback) ->
    // selector -> direct (protect callback) -> echo.
    let got = socks5_echo(proxy, echo, b"hello ffi").expect("socks echo through ffi service");
    assert_eq!(got, b"hello ffi");
    assert!(
        host.protect_calls.load(Ordering::SeqCst) >= 1,
        "protect_socket must be called for egress dials"
    );
    assert!(
        host.owner_calls.load(Ordering::SeqCst) >= 1,
        "find_connection_owner must be consulted"
    );

    // Groups / outbounds snapshots.
    let groups = call_json(|out, err| unsafe { sbffi_groups(service, out, err) });
    let groups: serde_json::Value = serde_json::from_str(&groups.out.unwrap()).unwrap();
    let sel = groups
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["tag"] == "sel")
        .expect("selector group listed");
    assert_eq!(sel["selected"], "direct");

    // Selector switch to block: traffic now rejected; callback fired.
    let group = cstring("sel");
    let member = cstring("block");
    let result = call_void(|err| unsafe {
        sbffi_select_outbound(service, group.as_ptr(), member.as_ptr(), err)
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    assert_eq!(
        host.selects.lock().unwrap().last().unwrap(),
        &("sel".to_string(), "block".to_string())
    );
    assert!(socks5_echo(proxy, echo, b"nope").is_err());
    let member = cstring("direct");
    let result = call_void(|err| unsafe {
        sbffi_select_outbound(service, group.as_ptr(), member.as_ptr(), err)
    });
    assert_eq!(result.code, SBFFI_OK);
    assert_eq!(socks5_echo(proxy, echo, b"back").unwrap(), b"back");

    // Clash mode: Global routes to block; callback + query agree.
    let mode = cstring("Global");
    let result = call_void(|err| unsafe { sbffi_set_clash_mode(service, mode.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    assert_eq!(host.clash_modes.lock().unwrap().last().unwrap(), "Global");
    assert!(socks5_echo(proxy, echo, b"nope").is_err());
    let mode = cstring("Bogus");
    let result = call_void(|err| unsafe { sbffi_set_clash_mode(service, mode.as_ptr(), err) });
    // Unknown enum/mode is a caller-argument failure:
    // SBFFI_INVALID under the E15 mapping.
    assert_eq!(result.code, SBFFI_INVALID);
    assert!(result.err.unwrap().contains("unknown clash mode"));
    let mode = cstring("Rule");
    let result = call_void(|err| unsafe { sbffi_set_clash_mode(service, mode.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_OK);
    let clash = call_json(|out, err| unsafe { sbffi_clash_mode(service, out, err) });
    let clash: serde_json::Value = serde_json::from_str(&clash.out.unwrap()).unwrap();
    assert_eq!(clash["mode"], "Rule");

    // Urltest blocking probe against a real HTTP 204 responder.
    let group = cstring("auto");
    let result = call_json(|out, err| unsafe { sbffi_urltest(service, group.as_ptr(), out, err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let delays: serde_json::Value = serde_json::from_str(&result.out.unwrap()).unwrap();
    assert!(delays["direct"].is_number(), "delays: {delays}");

    // Host log injection reaches the on_log callback.
    let message = cstring("host says hi");
    let result = call_void(|err| unsafe { sbffi_write_log(service, 4, message.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_OK);
    assert!(host
        .logs
        .lock()
        .unwrap()
        .iter()
        .any(|(_, text)| text.contains("host says hi")));

    // Reload with a bad config: precheck rejects it before
    // the old instance is stopped; traffic keeps flowing on
    // the same listener. Construction-level errors (netns
    // duplicate tag) are prechecked too, not just parse.
    for bad_config in [
        r#"{"outbounds":[{"type":"nope","tag":"x"}]}"#,
        r#"{"network_namespaces":[{"tag":"a","path":"/proc/self/ns/net"},{"type":"unshare","tag":"a"}],"outbounds":[{"type":"direct","tag":"direct"}]}"#,
    ] {
        let bad_c = cstring(bad_config);
        let result = call_void(|err| unsafe { sbffi_service_reload(service, bad_c.as_ptr(), err) });
        assert_eq!(result.code, SBFFI_ERROR, "{bad_config}");
        assert_eq!(
            socks5_echo(proxy, echo, b"still up").unwrap(),
            b"still up",
            "bad reload killed the old instance: {bad_config}"
        );
    }
    let result = call_void(|err| unsafe { sbffi_check_config(bad.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_ERROR);

    // Stop closes the listener; restart works from stored config.
    let result = call_void(|err| unsafe { sbffi_service_stop(service, err) });
    assert_eq!(result.code, SBFFI_OK);
    assert!(TcpStream::connect_timeout(&proxy, Duration::from_millis(300)).is_err());
    let result = call_void(|err| unsafe { sbffi_service_start(service, err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let status = call_json(|out, err| unsafe { sbffi_status(service, out, err) });
    let status: serde_json::Value = serde_json::from_str(&status.out.unwrap()).unwrap();
    let proxy2: SocketAddr = status["listen"]["in"].as_str().unwrap().parse().unwrap();
    assert_eq!(socks5_echo(proxy2, echo, b"again").unwrap(), b"again");

    unsafe { sbffi_service_destroy(service) };
    unsafe { sbffi_service_destroy(std::ptr::null_mut()) };
}

#[test]
fn ffi_tun_open_tun_fd_real_chain() {
    let _serial = SERIAL.lock().unwrap();
    let echo = echo_server();
    let host = Arc::new(MockHost::default());
    let callbacks = mock_callbacks(&host);
    // auto_route/strict_route/include_package are host-owned:
    // with an open_tun callback they must reach the host in the
    // TunOptions JSON instead of erroring in the kernel.
    let config = r#"{
      "inbounds": [{
        "type": "tun", "tag": "tun-in",
        "address": ["172.19.0.1/24"], "mtu": 1500, "stack": "go",
        "auto_route": true, "strict_route": true,
        "include_package": ["com.example.app"],
        "route_address": ["0.0.0.0/0"]
      }],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct", "auto_detect_interface": true}
    }"#;
    let config_c = cstring(config);
    let mut err: *mut c_char = std::ptr::null_mut();
    let service = unsafe { sbffi_service_create(config_c.as_ptr(), &callbacks, &mut err) };
    assert!(!service.is_null());
    let result = call_void(|err| unsafe { sbffi_service_start(service, err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);

    let options = host.tun_options.lock().unwrap().clone().unwrap();
    let options: serde_json::Value = serde_json::from_str(&options).unwrap();
    assert_eq!(options["auto_route"], true);
    assert_eq!(options["strict_route"], true);
    assert_eq!(options["include_package"][0], "com.example.app");
    assert_eq!(options["address"][0], "172.19.0.1/24");
    assert_eq!(options["effective_mtu"], 1500);
    // dns_address synthesized as tun address + 1 (libbox
    // GetDNSServerAddress), not an empty list.
    assert_eq!(options["dns_address"][0], "172.19.0.2");

    let peer = host.tun_peer.lock().unwrap().take().unwrap();
    let client = Ipv4Addr::new(172, 19, 0, 3);
    let server = Ipv4Addr::new(127, 0, 0, 1);
    let isn = 1000u32;
    peer.send(&tcp_packet(
        client,
        12345,
        server,
        echo.port(),
        isn,
        0,
        0x02,
        &[],
    ))
    .unwrap();
    let recv_tcp = |peer: &std::os::unix::net::UnixDatagram| -> TcpView {
        let mut buf = [0u8; 65535];
        loop {
            let n = peer.recv(&mut buf).expect("tun packet timeout");
            if let Some(view) = parse_tcp(&buf[..n]) {
                return view;
            }
        }
    };
    let synack = recv_tcp(&peer);
    assert_eq!(synack.flags & 0x12, 0x12, "expected SYN+ACK");
    assert_eq!(synack.ack, isn + 1);
    peer.send(&tcp_packet(
        client,
        12345,
        server,
        echo.port(),
        isn + 1,
        synack.seq + 1,
        0x18,
        b"hello tun ffi",
    ))
    .unwrap();
    let mut echoed = Vec::new();
    while echoed.len() < 13 {
        let view = recv_tcp(&peer);
        echoed.extend_from_slice(&view.payload);
    }
    assert_eq!(echoed, b"hello tun ffi");
    assert!(host.protect_calls.load(Ordering::SeqCst) >= 1);

    let result = call_void(|err| unsafe { sbffi_service_stop(service, err) });
    assert_eq!(result.code, SBFFI_OK);
    unsafe { sbffi_service_destroy(service) };

    // Without an open_tun callback the same config errors
    // explicitly naming the host-owned fields.
    let mut err: *mut c_char = std::ptr::null_mut();
    let service = unsafe { sbffi_service_create(config_c.as_ptr(), std::ptr::null(), &mut err) };
    assert!(!service.is_null());
    let result = call_void(|err| unsafe { sbffi_service_start(service, err) });
    assert_eq!(result.code, SBFFI_ERROR);
    let message = result.err.unwrap();
    assert!(message.contains("open_tun"), "{message}");
    unsafe { sbffi_service_destroy(service) };
}

#[test]
fn ffi_unimplemented_is_explicit() {
    let feature = cstring("tailscale status subscription");
    let result = call_void(|err| unsafe { sbffi_unimplemented(feature.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_ERROR);
    assert!(result.err.unwrap().contains("not implemented"));
    assert_eq!(sbffi_abi_version(), 4);
    let version = unsafe { CStr::from_ptr(sbffi_version()) }
        .to_string_lossy()
        .to_string();
    assert!(version.contains("sing-box-rust"));
}

#[test]
fn ffi_ui_node_transforms() {
    // Default config template.
    let result = call_json(|out, err| unsafe { sbffi_ui_default_config(out, err) });
    assert_eq!(result.code, SBFFI_OK);
    let default_config = result.out.unwrap();
    assert!(default_config.contains("\"certificate\""));
    assert!(default_config.contains("\"geosite-cn\""));
    // The template passes check and format as-is
    // (route.auto_detect_interface + reject method drop).
    let default_c = cstring(&default_config);
    let result = call_void(|err| unsafe { sbffi_check_config(default_c.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let result = call_json(|out, err| unsafe { sbffi_format_config(default_c.as_ptr(), out, err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let formatted = result.out.unwrap();
    assert!(formatted.contains("\"auto_detect_interface\": true"));
    assert!(formatted.contains("\"method\": \"drop\""));

    // Parse share links.
    let links = cstring(
        "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@198.51.100.1:8388#SS%20One\n\
         trojan://password@trojan.example.com:443?sni=sni.example.com#Trojan One\n",
    );
    let result = call_json(|out, err| unsafe { sbffi_ui_parse_nodes(links.as_ptr(), out, err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let parsed: serde_json::Value = serde_json::from_str(&result.out.unwrap()).unwrap();
    assert_eq!(parsed["format"], "links");
    assert_eq!(parsed["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(parsed["skipped"].as_array().unwrap().len(), 0);

    // Add to a minimal config, then set/remove/preserve.
    let config = cstring(
        r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"]}]}"#,
    );
    let nodes = cstring(&parsed["nodes"].to_string());
    let result = call_json(|out, err| unsafe {
        sbffi_ui_add_config_nodes(config.as_ptr(), nodes.as_ptr(), 0, out, err)
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let update: serde_json::Value = serde_json::from_str(&result.out.unwrap()).unwrap();
    assert_eq!(update["added"], 2);
    assert_eq!(update["skipped"], 0);
    let added_config = update["config"].as_str().unwrap().to_string();
    assert!(added_config.starts_with("// sbr-local-nodes: "));
    // The marker config passes the core check (comments accepted).
    let added_c = cstring(&added_config);
    let result = call_void(|err| unsafe { sbffi_check_config(added_c.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);

    let tag = cstring("SS One");
    let node = cstring(
        r#"{"type":"shadowsocks","tag":"Renamed","server":"198.51.100.9","server_port":8388,"method":"aes-256-gcm","password":"password"}"#,
    );
    let result = call_json(|out, err| unsafe {
        sbffi_ui_set_config_node(added_c.as_ptr(), tag.as_ptr(), node.as_ptr(), out, err)
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let renamed = result.out.unwrap();
    assert!(renamed.contains("\"Renamed\""));
    assert!(renamed.contains("// sbr-local-nodes: [\"Renamed\",\"Trojan One\"]"));

    let renamed_c = cstring(&renamed);
    let tags = cstring(r#"["Renamed"]"#);
    let result = call_json(|out, err| unsafe {
        sbffi_ui_remove_config_nodes(renamed_c.as_ptr(), tags.as_ptr(), 0, out, err)
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let removed = result.out.unwrap();
    assert!(!removed.contains("\"Renamed\""));

    // Preserve recovers the marker after a comment-stripping edit.
    let stripped: String = removed
        .lines()
        .filter(|line| !line.starts_with("// sbr-local-nodes:"))
        .collect::<Vec<_>>()
        .join("\n");
    let previous = cstring(&removed);
    let edited = cstring(&stripped);
    let result = call_json(|out, err| unsafe {
        sbffi_ui_preserve_config_nodes(previous.as_ptr(), edited.as_ptr(), out, err)
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    assert!(result.out.unwrap().starts_with("// sbr-local-nodes: "));

    // Error paths are explicit, never crashes.
    let bad = cstring("just some text");
    let result = call_json(|out, err| unsafe { sbffi_ui_parse_nodes(bad.as_ptr(), out, err) });
    assert_eq!(result.code, SBFFI_ERROR);
    assert_eq!(
        result.err.unwrap(),
        "the text is not in a known form of proxy nodes"
    );
    let result = call_json(|out, err| unsafe { sbffi_ui_parse_nodes(std::ptr::null(), out, err) });
    assert_eq!(result.code, SBFFI_INVALID);
}

#[test]
fn ffi_ui_subscription_and_provider_transforms() {
    // Subscription apply on the default template, refresh by tags,
    // then retain as local nodes.
    let result = call_json(|out, err| unsafe { sbffi_ui_default_config(out, err) });
    let default_config = cstring(&result.out.unwrap());
    let subscription = cstring(
        "ss://aes-256-gcm:password@203.0.113.1:8388#New\n\
         vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.2:443?type=kcp#Skipped\n",
    );
    let empty_tags = cstring("[]");
    let result = call_json(|out, err| unsafe {
        sbffi_ui_apply_subscription_nodes(
            default_config.as_ptr(),
            subscription.as_ptr(),
            empty_tags.as_ptr(),
            1,
            out,
            err,
        )
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let update: serde_json::Value = serde_json::from_str(&result.out.unwrap()).unwrap();
    assert_eq!(update["added"], 1);
    assert_eq!(update["skipped"], 1);
    assert_eq!(update["tags"], "[\"New\"]");
    assert!(update["warnings"]
        .as_str()
        .unwrap()
        .contains("transport of this node is not supported"));
    let config = update["config"].as_str().unwrap().to_string();
    assert!(config.contains("\"New\""));
    let config_c = cstring(&config);
    let result = call_void(|err| unsafe { sbffi_check_config(config_c.as_ptr(), err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);

    // Refresh with the persisted tags replaces only owned nodes.
    let tags = cstring(update["tags"].as_str().unwrap());
    let result = call_json(|out, err| unsafe {
        sbffi_ui_apply_subscription_nodes(
            config_c.as_ptr(),
            subscription.as_ptr(),
            tags.as_ptr(),
            1,
            out,
            err,
        )
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let refreshed: serde_json::Value = serde_json::from_str(&result.out.unwrap()).unwrap();
    assert_eq!(refreshed["config"].as_str().unwrap(), config);

    // Retain releases the source nodes to local ownership.
    let result = call_json(|out, err| unsafe {
        sbffi_ui_retain_subscription_nodes(config_c.as_ptr(), tags.as_ptr(), out, err)
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    assert!(result
        .out
        .unwrap()
        .starts_with("// sbr-local-nodes: [\"New\"]"));

    // Provider document editing: apply with a checked group, list,
    // remove. Same URL under another tag stays independent.
    let base = cstring(
        r#"{"outbounds":[{"type":"direct","tag":"direct"},
           {"type":"selector","tag":"proxy","outbounds":["direct"]},
           {"type":"urltest","tag":"auto","outbounds":["direct"]}],
           "route":{"final":"proxy"}}"#,
    );
    let entry = cstring(
        r#"{"type":"remote","tag":"airport","url":"https://example.com/sub","update_interval":"1h"}"#,
    );
    let groups = cstring(r#"["proxy"]"#);
    let result = call_json(|out, err| unsafe {
        sbffi_ui_apply_provider_subscription(
            base.as_ptr(),
            entry.as_ptr(),
            groups.as_ptr(),
            out,
            err,
        )
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let with_provider = result.out.unwrap();
    let with_provider_c = cstring(&with_provider);
    let result = call_json(|out, err| unsafe {
        sbffi_ui_list_config_providers(with_provider_c.as_ptr(), out, err)
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let listed: serde_json::Value = serde_json::from_str(&result.out.unwrap()).unwrap();
    assert_eq!(listed["providers"][0]["tag"], "airport");
    assert_eq!(listed["providers"][0]["groups"][0], "proxy");
    assert_eq!(listed["providers"][0]["updateInterval"], "1h");
    assert_eq!(listed["groups"][1]["tag"], "auto");

    let tag = cstring("airport");
    let result = call_json(|out, err| unsafe {
        sbffi_ui_remove_provider_subscription(with_provider_c.as_ptr(), tag.as_ptr(), out, err)
    });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let removed = result.out.unwrap();
    assert!(!removed.contains("\"providers\""), "{removed}");

    // Error paths are explicit.
    let result = call_json(|out, err| unsafe {
        sbffi_ui_apply_subscription_nodes(
            std::ptr::null(),
            subscription.as_ptr(),
            empty_tags.as_ptr(),
            0,
            out,
            err,
        )
    });
    assert_eq!(result.code, SBFFI_INVALID);
    let empty = cstring("");
    let result = call_json(|out, err| unsafe {
        sbffi_ui_apply_subscription_nodes(
            empty.as_ptr(),
            subscription.as_ptr(),
            empty_tags.as_ptr(),
            0,
            out,
            err,
        )
    });
    assert_eq!(result.code, SBFFI_ERROR);
    assert_eq!(result.err.unwrap(), "a current configuration is required");
}

#[test]
fn ui_batch3_document_and_task_surface() {
    unsafe {
        // LAN toggle + listeners.
        let config = cstring(r#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#);
        let mut out: *mut c_char = std::ptr::null_mut();
        let mut err: *mut c_char = std::ptr::null_mut();
        assert_eq!(
            sbffi_ui_set_lan_proxy_enabled(config.as_ptr(), 1, 2080, &mut out, &mut err),
            SBFFI_OK
        );
        let created = take_string(out);
        assert!(created.contains("\"sbr-lan\""), "{created}");
        let created_c = cstring(&created);
        let addresses = cstring(r#"[{"address":"192.168.1.2","interface":"wlan0"}]"#);
        assert_eq!(
            sbffi_ui_read_lan_proxy_listeners(
                created_c.as_ptr(),
                addresses.as_ptr(),
                &mut out,
                &mut err
            ),
            SBFFI_OK
        );
        let listeners = take_string(out);
        assert!(listeners.contains("192.168.1.2:2080"), "{listeners}");
        // Retired capture migration.
        let retired = cstring(r#"{"experimental":{"http_debug":{"enabled":true}}}"#);
        assert_eq!(
            sbffi_ui_remove_retired_capture_options(retired.as_ptr(), &mut out, &mut err),
            SBFFI_OK
        );
        assert!(!take_string(out).contains("http_debug"));
        // Profile decode: invalid message errors, valid round-trips
        // through the engine encoder shape (gzip profile file).
        assert_eq!(
            sbffi_ui_decode_profile_content([9u8, 1].as_ptr(), 2, &mut out, &mut err),
            SBFFI_ERROR
        );
        assert!(take_string(err).contains("invalid message"));
        // Capture status without a service + stop no-op.
        assert_eq!(sbffi_ui_stop_capture(), SBFFI_OK);
        assert_eq!(
            sbffi_ui_read_capture_status(std::ptr::null_mut(), &mut out, &mut err),
            SBFFI_OK
        );
        assert!(take_string(out).contains("\"mitmActive\":false"));
        // WARP task handle: invalid name errors without network,
        // reuse errors, close/destroy are safe.
        let mut warp: *mut SbWarpTask = std::ptr::null_mut();
        assert_eq!(sbffi_ui_warp_task_create(&mut warp, &mut err), SBFFI_OK);
        let empty = cstring("  ");
        assert_eq!(
            sbffi_ui_warp_task_register_wireguard(warp, empty.as_ptr(), &mut out, &mut err),
            SBFFI_ERROR
        );
        assert!(take_string(err).contains("invalid WARP node name"));
        let name = cstring("WARP");
        assert_eq!(
            sbffi_ui_warp_task_register(warp, name.as_ptr(), 2, &mut out, &mut err),
            SBFFI_ERROR
        );
        assert!(take_string(err).contains("already used"));
        sbffi_ui_warp_task_close(warp);
        sbffi_ui_warp_task_destroy(warp);
        // HTTP task against a loopback server (real chain).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let read = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]).into_owned();
                assert!(request.contains("User-Agent: SFA test"), "{request}");
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
            }
        });
        let mut http: *mut SbHttpTask = std::ptr::null_mut();
        assert_eq!(sbffi_ui_http_task_create(&mut http, &mut err), SBFFI_OK);
        let url = cstring(&format!("http://{addr}/profile.json"));
        let agent = cstring("SFA test");
        assert_eq!(
            sbffi_ui_http_task_profile_get(http, url.as_ptr(), agent.as_ptr(), &mut out, &mut err),
            SBFFI_OK
        );
        assert_eq!(take_string(out), "{}");
        sbffi_ui_http_task_close(http);
        sbffi_ui_http_task_destroy(http);
        // Describe aliases: modules were removed, explicit error.
        let module_config = cstring(r#"{"experimental":{"modules":[{"id":"m1","enabled":true}]}}"#);
        let id = cstring("m1");
        assert_ne!(
            sbffi_ui_describe_profile_module(
                module_config.as_ptr(),
                id.as_ptr(),
                &mut out,
                &mut err
            ),
            SBFFI_OK
        );
        assert!(take_string(err).contains("removed from this kernel"));
        assert_ne!(
            sbffi_ui_describe_profile_module_panels(module_config.as_ptr(), &mut out, &mut err),
            SBFFI_OK
        );
        let _ = take_string(err);
        // Script notification handler set/clear without service.
        assert_eq!(
            sbffi_ui_set_script_notification_handler(
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
                &mut err
            ),
            SBFFI_OK
        );
    }
}

#[test]
fn ffi_local_dns_transport_lookup_round_trip() {
    let _serial = SERIAL.lock().unwrap();
    let echo = echo_server();
    let host = Arc::new(MockHost::default());
    let callbacks = mock_callbacks(&host);
    let config = r#"{
      "dns": {"servers": [{"type": "local", "tag": "local"}], "final": "local"},
      "inbounds": [{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":0}],
      "outbounds": [{"type": "direct", "tag": "direct"}],
      "route": {"final": "direct", "default_domain_resolver": "local"}
    }"#;
    let config_c = cstring(config);
    let mut err: *mut c_char = std::ptr::null_mut();
    let service = unsafe { sbffi_service_create(config_c.as_ptr(), &callbacks, &mut err) };
    assert!(!service.is_null());
    let result = call_void(|err| unsafe { sbffi_service_start(service, err) });
    assert_eq!(result.code, SBFFI_OK, "{:?}", result.err);
    let status = call_json(|out, err| unsafe { sbffi_status(service, out, err) });
    let status: serde_json::Value = serde_json::from_str(&status.out.unwrap()).unwrap();
    let proxy: SocketAddr = status["listen"]["in"].as_str().unwrap().parse().unwrap();
    // SOCKS5 CONNECT by domain: direct outbound resolves
    // echo.test through the local DNS server, which must call
    // the host LocalDNSTransport lookup (not the system resolver).
    let mut stream = TcpStream::connect_timeout(&proxy, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).unwrap();
    assert_eq!(resp, [0x05, 0x00]);
    let host_name = b"echo.test";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host_name.len() as u8];
    req.extend_from_slice(host_name);
    req.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&req).unwrap();
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(head[1], 0x00, "domain dial via local dns failed: {head:?}");
    stream.write_all(b"local-dns").unwrap();
    let mut got = [0u8; 9];
    stream.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"local-dns");
    assert!(
        host.local_dns_calls.lock().unwrap().iter().any(
            |(network, domain)| network == "ip4" && domain.trim_end_matches('.') == "echo.test"
        ),
        "LocalDNSTransport lookup must be called: {:?}",
        host.local_dns_calls.lock().unwrap()
    );
    unsafe { sbffi_service_destroy(service) };
}

#[test]
fn ui_runtime_service_surface() {
    let _serial = SERIAL.lock().unwrap();
    let echo = echo_server();
    let host = Arc::new(MockHost::default());
    let callbacks = mock_callbacks(&host);
    let config = cstring(
        r#"{
          "dns": {"servers": [
            {"type": "hosts", "tag": "hosts", "predefined": {"example.com": ["192.0.2.1"]}},
            {"type": "local", "tag": "local"}
          ], "final": "hosts"},
          "outbounds": [{"type": "direct", "tag": "direct"}],
          "route": {"rules": [
            {"domain_suffix": ["example.com"], "action": "route", "outbound": "direct"}
          ], "final": "direct", "default_domain_resolver": "hosts"}
        }"#,
    );
    unsafe {
        let mut err: *mut c_char = std::ptr::null_mut();
        let mut out: *mut c_char = std::ptr::null_mut();
        let service = sbffi_service_create(config.as_ptr(), &callbacks, &mut err);
        assert!(!service.is_null(), "create failed");
        // Stopped service: explicit Go-shaped error, no crash.
        assert_eq!(
            sbffi_service_ui_list_providers(service, &mut out, &mut err),
            SBFFI_ERROR
        );
        assert_eq!(take_string(err), "local service is not running");
        assert_eq!(sbffi_service_start(service, &mut err), SBFFI_OK);
        // Providers Go shape (empty list here).
        assert_eq!(
            sbffi_service_ui_list_providers(service, &mut out, &mut err),
            SBFFI_OK
        );
        assert!(take_string(out).contains("\"providers\""));
        let tag = cstring("nope");
        assert_eq!(
            sbffi_service_ui_update_provider(service, tag.as_ptr(), &mut err),
            SBFFI_ERROR
        );
        assert_eq!(take_string(err), "provider not found: nope");
        // Rule-set task for a missing rule set errors at create.
        let mut task: *mut SbRuleSetUpdateTask = std::ptr::null_mut();
        assert_eq!(
            sbffi_service_ui_rule_set_update_task_create(
                service,
                tag.as_ptr(),
                &mut task,
                &mut err
            ),
            SBFFI_ERROR
        );
        assert!(take_string(err).contains("rule set"));
        // DNS transports / query / clear.
        assert_eq!(
            sbffi_service_ui_list_dns_transports(service, &mut out, &mut err),
            SBFFI_OK
        );
        assert!(take_string(out).contains("\"tag\":\"hosts\""));
        let request = cstring(r#"{"domain":"example.com","recordType":"A"}"#);
        assert_eq!(
            sbffi_service_ui_query_dns(service, request.as_ptr(), &mut out, &mut err),
            SBFFI_OK
        );
        assert!(take_string(out).contains("192.0.2.1"));
        assert_eq!(
            sbffi_service_ui_clear_dns_cache(service, &mut err),
            SBFFI_OK
        );
        // Route match + endpoint probe (TCP loopback).
        let request = cstring(r#"{"target":"https://www.example.com/"}"#);
        assert_eq!(
            sbffi_service_ui_test_route_match(service, request.as_ptr(), &mut out, &mut err),
            SBFFI_OK
        );
        let matched = take_string(out);
        assert!(matched.contains("\"matchedIndex\":0"), "{matched}");
        let request = cstring(&format!(
            r#"{{"target":"127.0.0.1:{}","mode":"tcp"}}"#,
            echo.port()
        ));
        assert_eq!(
            sbffi_service_ui_probe_endpoint(service, request.as_ptr(), &mut out, &mut err),
            SBFFI_OK
        );
        assert!(take_string(out).contains("\"success\":true"));
        // Routed WARP task create/close/destroy (no registration,
        // so no network).
        let mut warp: *mut SbWarpTask = std::ptr::null_mut();
        assert_eq!(
            sbffi_service_ui_warp_task_create(service, &mut warp, &mut err),
            SBFFI_OK
        );
        sbffi_ui_warp_task_close(warp);
        sbffi_ui_warp_task_destroy(warp);
        assert_eq!(sbffi_service_stop(service, &mut err), SBFFI_OK);
        sbffi_service_destroy(service);
    }
}
