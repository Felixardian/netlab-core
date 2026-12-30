//! Fixed-volume, one-direction TUN loopback. No device, routes or external endpoints.
//! cargo run --release -p sing-box-box --example tun_bulk -- up 1460 128 32768
//! Arguments: up/down, payload, upload flight (segments), number of segments.
//! Set TUN_COUNT_ALLOC at compile time for a separate allocation diagnostic.
//! Counts include the raw client, runtime and loopback peer.
use singbox::{tun::PacketChannel, Engine};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Meter;
#[global_allocator]
static ALLOC: Meter = Meter;
static CALLS: AtomicU64 = AtomicU64::new(0);
const COUNT: bool = option_env!("TUN_COUNT_ALLOC").is_some();
fn count() {
    if COUNT {
        CALLS.fetch_add(1, Relaxed);
    }
}
// SAFETY: all operations forward the original allocator arguments unchanged.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        count();
        unsafe { System.realloc(p, l, n) }
    }
}

#[cfg(unix)]
fn cpu_ms() -> f64 {
    let mut r = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage initializes the whole structure on success.
    let r = unsafe {
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, r.as_mut_ptr()), 0);
        r.assume_init()
    };
    [r.ru_utime, r.ru_stime]
        .iter()
        .map(|t| t.tv_sec as f64 * 1e3 + t.tv_usec as f64 / 1e3)
        .sum()
}
#[cfg(not(unix))]
fn cpu_ms() -> f64 {
    f64::NAN
}

#[cfg(target_os = "macos")]
fn events() -> Option<[i64; 3]> {
    let mut task = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
    let n = std::mem::size_of::<libc::proc_taskinfo>() as i32;
    // SAFETY: only this process is queried. Check bytes returned before reading.
    let t = unsafe {
        if libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            task.as_mut_ptr().cast(),
            n,
        ) != n
        {
            return None;
        }
        task.assume_init()
    };
    Some([
        t.pti_syscalls_unix.into(),
        t.pti_syscalls_mach.into(),
        t.pti_csw.into(),
    ])
}
#[cfg(not(target_os = "macos"))]
fn events() -> Option<[i64; 3]> {
    None
}

fn checksum(data: &[u8], mut sum: u32) -> u16 {
    let (pairs, rem) = data.as_chunks::<2>();
    for &word in pairs {
        sum += u16::from_be_bytes(word) as u32;
    }
    if let Some(&x) = rem.first() {
        sum += u32::from(x) << 8;
    }
    while sum > 65535 {
        sum = (sum >> 16) + (sum & 65535);
    }
    !(sum as u16)
}
fn pseudo(n: usize) -> u32 {
    0xac13 + 3 + 0x7f00 + 1 + 6 + n as u32
}

fn frame(dst: u16, seq: u32, ack: u32, flags: u8, len: usize, mss: u16) -> Vec<u8> {
    let syn = flags == 2;
    let n = 40 + usize::from(syn) * 8 + len;
    let mut v = vec![0u8; n];
    v[0] = 0x45;
    v[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    v[6] = 64;
    v[8..10].copy_from_slice(&[64, 6]);
    v[12..20].copy_from_slice(&[172, 19, 0, 3, 127, 0, 0, 1]);
    let c = checksum(&v[..20], 0);
    v[10..12].copy_from_slice(&c.to_be_bytes());
    v[20..22].copy_from_slice(&31000u16.to_be_bytes());
    v[22..24].copy_from_slice(&dst.to_be_bytes());
    v[24..28].copy_from_slice(&seq.to_be_bytes());
    v[28..32].copy_from_slice(&ack.to_be_bytes());
    v[32] = if syn { 0x70 } else { 0x50 };
    v[33] = flags;
    v[34..36].copy_from_slice(&65535u16.to_be_bytes());
    if syn {
        v[40..48].copy_from_slice(&[2, 4, (mss >> 8) as u8, mss as u8, 3, 3, 7, 1]);
    } else {
        v[40..].fill(0x5a);
    }
    let c = checksum(&v[20..], pseudo(n - 20));
    v[36..38].copy_from_slice(&c.to_be_bytes());
    v
}
fn word(p: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(p[at..at + 4].try_into().unwrap())
}
fn check(p: &[u8]) -> &[u8] {
    assert_eq!(p[0], 0x45);
    assert_eq!(p[9], 6);
    assert_eq!(u16::from_be_bytes([p[2], p[3]]) as usize, p.len());
    assert_eq!(checksum(&p[..20], 0), 0);
    assert_eq!(checksum(&p[20..], pseudo(p.len() - 20)), 0);
    assert_eq!(p[33] & 0x15, 0x10);
    &p[20 + usize::from(p[32] >> 4) * 4..]
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    tokio::time::timeout(Duration::from_secs(60), run())
        .await
        .expect("loopback stalled");
}
async fn run() {
    let args: Vec<_> = std::env::args().collect();
    let up = match args[1].as_str() {
        "up" => true,
        "down" => false,
        _ => panic!("up/down"),
    };
    let len: usize = args[2].parse().unwrap();
    let flight: usize = args[3].parse().unwrap();
    let segments: usize = args[4].parse().unwrap();
    assert!((256..=65495).contains(&len) && (1..=512).contains(&flight));
    let bytes = len.checked_mul(segments).unwrap();
    assert!((1..=1 << 30).contains(&bytes));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = serde_json::json!({"inbounds":[{"type":"tun","tag":"t","address":["172.19.0.1/24"],"mtu":(len+40).max(1500)}],
      "outbounds":[{"type":"direct","tag":"d"}],"route":{"final":"d"}});
    let engine = Engine::new(option::parse(&config.to_string()).unwrap());
    let (mut host, kernel) = PacketChannel::pair();
    let tun = engine.start_tun("t", kernel).await.unwrap();
    let packet = |s, a, f, n| frame(port, s, a, f, n, len as u16);
    host.tx.send(packet(1000, 0, 2, 0)).await.unwrap();
    let syn = host.rx.recv().await.unwrap();
    assert!(check(&syn).is_empty());
    assert_eq!(syn[33] & 0x12, 0x12);
    assert!(syn[40..].windows(3).any(|w| w == [3, 3, 7]));
    let mut next = word(&syn, 24).wrapping_add(1);
    let mut edge = u16::from_be_bytes([syn[34], syn[35]]) as usize;
    host.tx.send(packet(1001, next, 0x10, 0)).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut buf = vec![0x5a; 65536];
    let mut sent = 0;
    let mut done = 0;
    let (mut rx, mut pure, mut dup, mut tx) = (0, 0, 0, 0);
    let initial = tun.stats();
    let before = events();
    let a = CALLS.load(Relaxed);
    let cpu = cpu_ms();
    let start = Instant::now();
    let server = tokio::spawn(async move {
        let mut left = bytes;
        while left > 0 {
            let n = left.min(buf.len());
            if up {
                let n = peer.read(&mut buf[..n]).await.unwrap();
                assert!(n > 0 && buf[..n].iter().all(|&v| v == 0x5a));
                left -= n;
            } else {
                peer.write_all(&buf[..n]).await.unwrap();
                left -= n;
            }
        }
        peer // keep open until the measurement ends
    });
    while done < bytes {
        while up && sent + len <= bytes.min(edge).min(done + flight * len) {
            host.tx
                .send(packet(1001 + sent as u32, next, 0x10, len))
                .await
                .unwrap();
            sent += len;
            tx += 1;
        }
        let v = host.rx.recv().await.unwrap();
        let data = check(&v);
        rx += 1;
        assert_eq!(word(&v, 24), next);
        if data.is_empty() && v[33] == 0x10 {
            pure += 1;
        }
        if up {
            assert!(data.is_empty());
            let ack = word(&v, 28).wrapping_sub(1001) as usize;
            assert!((done..=sent).contains(&ack));
            if ack == done {
                dup += 1;
            }
            done = ack;
            edge = ack + (usize::from(u16::from_be_bytes([v[34], v[35]])) << 7);
        } else {
            assert!(data.iter().all(|&x| x == 0x5a));
            if !data.is_empty() {
                next = next.wrapping_add(data.len() as u32);
                done += data.len();
                host.tx.send(packet(1001, next, 0x10, 0)).await.unwrap();
                tx += 1;
            }
        }
    }
    assert_eq!(done, bytes);
    let _peer = server.await.unwrap();
    let elapsed = start.elapsed().as_secs_f64();
    let cpu = cpu_ms() - cpu;
    let alloc = CALLS.load(Relaxed) - a;
    let ev = events()
        .zip(before)
        .map(|(x, y)| [x[0] - y[0], x[1] - y[1], x[2] - y[2]]);
    let stats = tun.stats();
    assert_eq!(
        stats.egress_dropped + stats.tcp_output_rejected + stats.malformed_dropped,
        0
    );
    if up {
        assert_eq!(stats.tcp_upload_bytes, bytes as u64);
    }
    let mib = bytes as f64 / 1048576.;
    println!(
        "{}",
        serde_json::json!({
            "dir":args[1],"payload":len,"flight":flight,"segments":segments,"bytes":bytes,
            "mbps":bytes as f64*8e-6/elapsed,"cpu_ms_mib":cpu/mib,"seconds":elapsed,
            "rx":rx,"tx":tx,"reverse":if up{rx}else{tx},"pure_rx":pure,"same_ack":dup,
            "events":ev,"alloc":COUNT.then_some(alloc),"batches":stats.ingress_batches-initial.ingress_batches,
            "hist":stats.ingress_batch_sizes,"uploads":stats.tcp_upload_batches,
            "zero":stats.tcp_zero_window_acks,"credit":stats.tcp_window_update_acks,"full":stats.tcp_upload_full
        })
    );
    tun.shutdown().await;
}
