use engine::Engine;
use option::Conditions;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::{Duration, Instant};

fn target(host: &str) -> common::Target {
    common::Target {
        host: host.to_owned(),
        port: 443,
        network: "tcp".into(),
        inbound: "mixed_in".into(),
        meta: Default::default(),
    }
}

fn run_case(
    engine: &Engine,
    c: &Conditions,
    target: &common::Target,
    rounds: u32,
) -> (Duration, u64) {
    let start = Instant::now();
    let mut hits = 0u64;
    for _ in 0..rounds {
        hits += black_box(engine.conditions_match(c, target, false)) as u64;
    }
    (start.elapsed(), hits)
}

fn main() {
    let engine = Engine::new(
        option::parse(r#"{"dns":{"servers":[{"type":"local","tag":"local"}]}}"#).expect("config"),
    );
    let mut c = Conditions {
        domain_suffix: vec!["example.com".into(), "example.net".into()],
        domain_keyword: vec!["service".into()],
        port: vec![443, 8443],
        port_range: vec!["40000:50000".into()],
        ..Default::default()
    };
    c.precompile();
    let mut dns_c = Conditions {
        dns_server_address: BTreeMap::from([("local".into(), vec!["192.168.0.0/16".into()])]),
        dns_search_domain: BTreeMap::from([("local".into(), vec!["corp.example".into()])]),
        ..Default::default()
    };
    dns_c.precompile();
    let mut dns_target = target("www.example.com");
    dns_target.meta.dns_servers = vec!["192.168.1.1".parse().unwrap()];
    dns_target.meta.dns_search_domains = vec!["Corp.Example".into()];
    let targets = [target("www.example.com"), target("api.service.test")];
    let rounds = 2_000_000u32;
    let mut samples = Vec::new();
    for _ in 0..7 {
        let mut elapsed = Duration::ZERO;
        let mut hits = 0u64;
        for target in &targets {
            let (d, h) = run_case(&engine, &c, target, rounds);
            elapsed += d;
            hits += h;
        }
        let (d, h) = run_case(&engine, &dns_c, &dns_target, rounds);
        elapsed += d;
        hits += h;
        samples.push(elapsed);
        println!("sample_ms={} hits={}", elapsed.as_secs_f64() * 1000.0, hits);
    }
    samples.sort_unstable();
    println!(
        "median_ms={} rounds_per_target={}",
        samples[samples.len() / 2].as_secs_f64() * 1000.0,
        rounds
    );
}
