//! Offline DNS microbenchmark. Run one case per release process, e.g.
//! cargo run --release -p sing-box-dns --example dns_cache_bench -- cache-hit
//! Arguments: cache-hit, cache-hot, cache-miss, exchange-hit, exchange-miss.
use dns::{CacheKey, DnsState, Message, Record, TYPE_A};
use engine::Engine;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const CAPACITY: usize = 1024;
const WARMUP: usize = 8192;
const TTL: u32 = 600;
const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const CONFIG: &str = r#"{"dns":{"servers":[{"type":"hosts","tag":"bench","predefined":{"abcdefghijk.example.test":["192.0.2.1"]}}],"final":"bench","cache_capacity":1024}}"#;

fn report(case: &str, elapsed: Duration, mut nanos: Vec<u64>) {
    nanos.sort_unstable();
    let n = nanos.len();
    let percentile = |p: usize| nanos[(n * p).div_ceil(100) - 1];
    println!(
        "{case},{n},{},{},{},{}",
        elapsed.as_nanos(),
        percentile(50),
        percentile(95),
        percentile(99)
    );
}

fn measure_cache(case: &str) {
    let state = DnsState::new();
    let keys: Vec<_> = (0..2 * CAPACITY)
        .map(|i| CacheKey {
            transport: "bench".into(),
            name: format!("host-{i:04}.example.test"),
            qtype: TYPE_A,
            qclass: 1,
            client_subnet: None,
            environment: 0,
        })
        .collect();
    let now = Instant::now();
    for k in &keys[..CAPACITY] {
        let mut msg = Message::query(1, &k.name, TYPE_A).response_to(0);
        msg.answers.push(Record::a(&k.name, TTL, IP));
        state.cache_store(k, msg, TTL, CAPACITY, now);
    }
    let active = match case {
        "cache-hot" => &keys[..1],
        "cache-hit" => &keys[..CAPACITY],
        "cache-miss" => &keys[CAPACITY..],
        _ => unreachable!(),
    };
    let load = |i| {
        let key = &active[i % active.len()];
        state.cache_load(black_box(key), Instant::now(), false, None, true, false)
    };
    let hit = case != "cache-miss";
    for i in 0..WARMUP {
        assert_eq!(load(i).is_some(), hit);
    }
    let mut nanos = vec![0; 524_288];
    let start = Instant::now();
    for (i, sample) in nanos.iter_mut().enumerate() {
        let t = Instant::now();
        let result = black_box(load(i));
        *sample = t.elapsed().as_nanos() as u64;
        assert_eq!(result.is_some(), hit);
    }
    let elapsed = start.elapsed();
    assert_eq!(state.cache.lock().unwrap().map.len(), CAPACITY);
    report(case, elapsed, nanos);
}

// The hosts transport canonicalizes names, the cache keeps case. Reuse one
// predefined address so a miss never scans a large hosts list or binds a port.
async fn measure_exchange(case: &str) {
    let engine = Engine::new(option::parse(CONFIG).unwrap());
    engine.validate_dns_startup().unwrap();
    let hit = case == "exchange-hit";
    let count = if hit { CAPACITY } else { 2 * CAPACITY };
    let mut queries: Vec<_> = (0..count)
        .map(|i| {
            let mut name = *b"abcdefghijk.example.test";
            for (bit, letter) in name[..11].iter_mut().enumerate() {
                if i & (1 << bit) != 0 {
                    letter.make_ascii_uppercase();
                }
            }
            Message::query(0, std::str::from_utf8(&name).unwrap(), TYPE_A)
        })
        .collect();
    let mut nanos = vec![0; 131_072];
    let mut start = Instant::now();
    for i in 0..WARMUP + nanos.len() {
        if i == WARMUP {
            start = Instant::now();
        }
        let q = &mut queries[i % count];
        q.id = i as u16;
        let t = Instant::now();
        let response = engine.dns_exchange(q, "bench").await.unwrap();
        if i >= WARMUP {
            nanos[i - WARMUP] = t.elapsed().as_nanos() as u64;
        }
        assert_eq!(response.id, q.id);
        assert_eq!(response.rcode(), 0);
        assert_eq!(response.answers.len(), 1);
        let answer = &response.answers[0];
        assert_eq!(answer.name, q.questions[0].name);
        assert_eq!(answer.rdata, IP.octets());
        // Stored lifetime is rounded down on hits. Cycling more than the
        // capacity forces actual evictions and fresh hosts answers on misses.
        if hit && i >= CAPACITY {
            assert!((1..TTL).contains(&answer.ttl));
        } else {
            assert_eq!(answer.ttl, TTL);
        }
    }
    let elapsed = start.elapsed();
    let state = &engine.dns_router().dns_state;
    assert_eq!(state.cache.lock().unwrap().map.len(), CAPACITY);
    report(case, elapsed, nanos);
}

fn main() {
    let case = std::env::args().nth(1).expect("expected benchmark case");
    match case.as_str() {
        "cache-hot" | "cache-hit" | "cache-miss" => measure_cache(&case),
        "exchange-hit" | "exchange-miss" => tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(measure_exchange(&case)),
        _ => panic!("unknown benchmark case: {case}"),
    }
}
