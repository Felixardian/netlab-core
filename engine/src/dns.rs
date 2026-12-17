//! DNS layer: rule pipeline, transports, cache, fakeip.
//!
//! Reference (official sing-box, SagerNet/sing-box):
//! - Router/rule pipeline, final fallback, reject => REFUSED:
//!   `dns/router.go`.
//! - Transports and default ports (udp/tcp 53, tls 853, https 443,
//!   path `/dns-query`, method POST): `dns/transport/udp.go`, `tcp.go`,
//!   `tls.go`, `https.go`; hosts/fakeip/local: `dns/transport/hosts/`,
//!   `dns/transport/fakeip/`, `dns/transport/local/`.
//! - Default TTL 600: `constant/dns.go` (`DefaultDNSTTL`).
//! - Group server is an SBR/reF1nd extension (sequential fallback here;
//!   upstream SBR semantics not yet verified — stated deviation).
//!
//! Also: quic (DoQ, ALPN doq) and h3 (DoH3) transports
//! (`dns/transport/quic/`), evaluate/respond/route-options
//! actions, reverse_mapping, optimistic/disable_expire cache,
//! client_subnet EDNS ECS, EDNS OPT echo + TC-bit TCP retry.
//! dhcp/mdns/endpoint-bound servers error explicitly naming the
//! platform/endpoint dependency.
//!
//! Deviations (explicit): local transport only synthesizes A/AAAA via the
//! system resolver (prefer_go is therefore a no-op: the system
//! resolver is always used); detour for UDP/QUIC servers only
//! supports direct leaves; DNS server given as domain requires a
//! domain_resolver or detour; EDNS subset is OPT + ECS only.

use crate::Engine;
use common::{msg, CoreError, Target};
use option::{DnsAction, DnsRule, DnsServerKind, RemoteDns};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_CNAME: u16 = 5;

#[derive(Debug, Clone)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl Record {
    pub fn ip(&self) -> Option<IpAddr> {
        match self.rtype {
            TYPE_A if self.rdata.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(
                self.rdata[0],
                self.rdata[1],
                self.rdata[2],
                self.rdata[3],
            ))),
            TYPE_AAAA if self.rdata.len() == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&self.rdata);
                Some(IpAddr::V6(Ipv6Addr::from(b)))
            }
            _ => None,
        }
    }
    pub fn a(name: &str, ttl: u32, ip: Ipv4Addr) -> Self {
        Self {
            name: name.into(),
            rtype: TYPE_A,
            class: 1,
            ttl,
            rdata: ip.octets().to_vec(),
        }
    }
    pub fn aaaa(name: &str, ttl: u32, ip: Ipv6Addr) -> Self {
        Self {
            name: name.into(),
            rtype: TYPE_AAAA,
            class: 1,
            ttl,
            rdata: ip.octets().to_vec(),
        }
    }
}

/// EDNS OPT subset (RFC 6891): udp size, version, flags
/// (DO bit etc.), options (ECS = 8).
#[derive(Debug, Clone, Default)]
pub struct Edns {
    pub udp_size: u16,
    pub version: u8,
    pub flags: u16,
    pub options: Vec<(u16, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
    pub edns: Option<Edns>,
}

impl Message {
    pub fn query(id: u16, name: &str, qtype: u16) -> Self {
        Self {
            id,
            flags: 0x0100, // RD
            questions: vec![Question {
                name: name.trim_end_matches('.').into(),
                qtype,
                qclass: 1,
            }],
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: None,
        }
    }
    pub fn response_to(&self, rcode: u16) -> Self {
        Self {
            id: self.id,
            flags: 0x8180 | (rcode & 0x000f),
            questions: self.questions.clone(),
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            edns: self.edns.as_ref().map(|e| Edns {
                udp_size: e.udp_size.max(512),
                version: 0,
                flags: e.flags & 0x8000,
                options: Vec::new(),
            }),
        }
    }
    pub fn rcode(&self) -> u16 {
        self.flags & 0x000f
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        for n in [
            self.questions.len(),
            self.answers.len(),
            self.authority.len(),
            self.additional.len() + usize::from(self.edns.is_some()),
        ] {
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        for q in &self.questions {
            encode_name(&mut out, &q.name);
            out.extend_from_slice(&q.qtype.to_be_bytes());
            out.extend_from_slice(&q.qclass.to_be_bytes());
        }
        for rr in self
            .answers
            .iter()
            .chain(&self.authority)
            .chain(&self.additional)
        {
            encode_name(&mut out, &rr.name);
            out.extend_from_slice(&rr.rtype.to_be_bytes());
            out.extend_from_slice(&rr.class.to_be_bytes());
            out.extend_from_slice(&rr.ttl.to_be_bytes());
            out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rr.rdata);
        }
        if let Some(edns) = &self.edns {
            out.push(0); // root name
            out.extend_from_slice(&41u16.to_be_bytes()); // OPT
            out.extend_from_slice(&edns.udp_size.max(512).to_be_bytes());
            let ttl = ((edns.version as u32) << 16) | edns.flags as u32;
            out.extend_from_slice(&ttl.to_be_bytes());
            let options_len: usize = edns.options.iter().map(|(_, v)| 4 + v.len()).sum();
            out.extend_from_slice(&(options_len as u16).to_be_bytes());
            for (code, value) in &edns.options {
                out.extend_from_slice(&code.to_be_bytes());
                out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                out.extend_from_slice(value);
            }
        }
        out
    }
    pub fn decode(buf: &[u8]) -> Result<Self, CoreError> {
        if buf.len() < 12 {
            return Err(msg("dns: message too short"));
        }
        let u16at = |i: usize| u16::from_be_bytes([buf[i], buf[i + 1]]);
        let (qd, an, ns, ar) = (
            u16at(4) as usize,
            u16at(6) as usize,
            u16at(8) as usize,
            u16at(10) as usize,
        );
        let mut pos = 12;
        let mut questions = Vec::new();
        for _ in 0..qd {
            let (name, next) = decode_name(buf, pos)?;
            pos = next;
            if pos + 4 > buf.len() {
                return Err(msg("dns: truncated question"));
            }
            questions.push(Question {
                name,
                qtype: u16at(pos),
                qclass: u16at(pos + 2),
            });
            pos += 4;
        }
        let mut sections = Vec::new();
        for count in [an, ns, ar] {
            let mut records = Vec::new();
            for _ in 0..count {
                let (name, next) = decode_name(buf, pos)?;
                pos = next;
                if pos + 10 > buf.len() {
                    return Err(msg("dns: truncated record"));
                }
                let (rtype, class) = (u16at(pos), u16at(pos + 2));
                let ttl =
                    u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
                let rdlen = u16at(pos + 8) as usize;
                pos += 10;
                if pos + rdlen > buf.len() {
                    return Err(msg("dns: truncated rdata"));
                }
                let mut rdata = buf[pos..pos + rdlen].to_vec();
                if rtype == TYPE_CNAME {
                    // Normalize compressed CNAME target to plain labels.
                    if let Ok((target, _)) = decode_name(buf, pos) {
                        let mut enc = Vec::new();
                        encode_name(&mut enc, &target);
                        rdata = enc;
                    }
                }
                records.push(Record {
                    name,
                    rtype,
                    class,
                    ttl,
                    rdata,
                });
                pos += rdlen;
            }
            sections.push(records);
        }
        let mut it = sections.into_iter();
        let answers = it.next().unwrap();
        let authority = it.next().unwrap();
        let mut additional = it.next().unwrap();
        let mut edns = None;
        additional.retain(|rr| {
            if rr.rtype == 41 {
                let mut options = Vec::new();
                let mut pos = 0;
                while pos + 4 <= rr.rdata.len() {
                    let code = u16::from_be_bytes([rr.rdata[pos], rr.rdata[pos + 1]]);
                    let len = u16::from_be_bytes([rr.rdata[pos + 2], rr.rdata[pos + 3]]) as usize;
                    pos += 4;
                    if pos + len > rr.rdata.len() {
                        break;
                    }
                    options.push((code, rr.rdata[pos..pos + len].to_vec()));
                    pos += len;
                }
                edns = Some(Edns {
                    udp_size: rr.class,
                    version: (rr.ttl >> 16) as u8,
                    flags: (rr.ttl & 0xffff) as u16,
                    options,
                });
                false
            } else {
                true
            }
        });
        Ok(Self {
            id: u16at(0),
            flags: u16at(2),
            questions,
            answers,
            authority,
            additional,
            edns,
        })
    }
}

fn encode_name(out: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn decode_name(buf: &[u8], mut pos: usize) -> Result<(String, usize), CoreError> {
    let mut labels = Vec::new();
    let mut next = None;
    let mut jumps = 0;
    loop {
        if pos >= buf.len() {
            return Err(msg("dns: name out of bounds"));
        }
        let len = buf[pos] as usize;
        if len == 0 {
            if next.is_none() {
                next = Some(pos + 1);
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= buf.len() {
                return Err(msg("dns: truncated pointer"));
            }
            let ptr = ((len & 0x3f) << 8) | buf[pos + 1] as usize;
            if next.is_none() {
                next = Some(pos + 2);
            }
            pos = ptr;
            jumps += 1;
            if jumps > 16 {
                return Err(msg("dns: compression loop"));
            }
            continue;
        }
        if pos + 1 + len > buf.len() {
            return Err(msg("dns: label out of bounds"));
        }
        labels.push(String::from_utf8_lossy(&buf[pos + 1..pos + 1 + len]).into_owned());
        pos += 1 + len;
    }
    Ok((labels.join("."), next.unwrap()))
}

type CacheKey = (String, String, u16);
#[derive(Default)]
pub struct DnsState {
    cache: Mutex<HashMap<CacheKey, (Instant, Message)>>,
    fakeip: Mutex<FakeIpState>,
    hosts: Mutex<Option<HashMap<String, Vec<IpAddr>>>>,
    reverse: Mutex<HashMap<IpAddr, String>>,
}

#[derive(Default)]
struct FakeIpState {
    by_domain: HashMap<String, IpAddr>,
    by_ip: HashMap<IpAddr, String>,
    next4: u32,
    next6: u128,
}

impl DnsState {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            fakeip: Mutex::new(FakeIpState::default()),
            hosts: Mutex::new(None),
            reverse: Mutex::new(HashMap::new()),
        }
    }
    pub fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        self.reverse.lock().unwrap().get(&ip).cloned()
    }
    pub fn record_reverse(&self, domain: &str, ips: &[IpAddr]) {
        let mut map = self.reverse.lock().unwrap();
        for ip in ips {
            map.insert(*ip, domain.to_string());
        }
    }
    pub fn fakeip_reverse(&self, ip: IpAddr) -> Option<String> {
        self.fakeip.lock().unwrap().by_ip.get(&ip).cloned()
    }

    /// clashmode SetMode clears the DNS cache
    /// (experimental/clashmode/manager.go).
    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }

    /// Restore persisted fakeip mappings (cache_file store_fakeip,
    /// experimental/cachefile/fakeip.go).
    pub fn restore_fakeip(&self, map: HashMap<String, String>, next4: u32, next6: u128) {
        let mut state = self.fakeip.lock().unwrap();
        for (domain, ip) in map {
            if let Ok(ip) = ip.parse::<IpAddr>() {
                state.by_domain.insert(domain.clone(), ip);
                state.by_ip.insert(ip, domain);
            }
        }
        state.next4 = state.next4.max(next4);
        state.next6 = state.next6.max(next6);
    }

    pub fn fakeip_snapshot(&self) -> (HashMap<String, String>, u32, u128) {
        let state = self.fakeip.lock().unwrap();
        (
            state
                .by_domain
                .iter()
                .map(|(d, ip)| (d.clone(), ip.to_string()))
                .collect(),
            state.next4,
            state.next6,
        )
    }

    /// Restore one persisted DNS cache entry (cache_file
    /// store_dns, experimental/cachefile/dns_cache.go).
    pub fn restore_dns_cache(&self, key: CacheKey, ttl: Duration, message: Message) {
        self.cache
            .lock()
            .unwrap()
            .insert(key, (Instant::now() + ttl, message));
    }
}

pub struct QueryCtx<'a> {
    pub inbound: &'a str,
    /// Force a specific server tag (domain_resolver / route action).
    pub server: Option<&'a str>,
    pub disable_cache: bool,
    pub rewrite_ttl: Option<u32>,
    /// Skip fakeip servers (real resolution for direct dial).
    pub skip_fakeip: bool,
    pub client_subnet: Option<String>,
    pub remove_client_subnet: bool,
    pub disable_optimistic_cache: bool,
    pub timeout: Option<Duration>,
}

impl<'a> QueryCtx<'a> {
    fn basic(inbound: &'a str) -> Self {
        Self {
            inbound,
            server: None,
            disable_cache: false,
            rewrite_ttl: None,
            skip_fakeip: false,
            client_subnet: None,
            remove_client_subnet: false,
            disable_optimistic_cache: false,
            timeout: None,
        }
    }
    fn with_options(&self, options: &option::DnsActionOptions) -> Self {
        Self {
            inbound: self.inbound,
            server: self.server,
            disable_cache: self.disable_cache || options.disable_cache,
            rewrite_ttl: options.rewrite_ttl.or(self.rewrite_ttl),
            skip_fakeip: self.skip_fakeip,
            client_subnet: options
                .client_subnet
                .clone()
                .or_else(|| self.client_subnet.clone()),
            remove_client_subnet: self.remove_client_subnet || options.remove_client_subnet,
            disable_optimistic_cache: self.disable_optimistic_cache
                || options.disable_optimistic_cache,
            timeout: options
                .timeout
                .as_deref()
                .and_then(parse_duration)
                .or(self.timeout),
        }
    }
}

impl Engine {
    pub(crate) fn dns_timeout(&self) -> Duration {
        self.options
            .dns
            .timeout
            .as_deref()
            .and_then(parse_duration)
            .unwrap_or(Duration::from_secs(10))
    }

    /// Exchange a raw DNS message through the rule pipeline
    /// (`dns/router.go` Exchange).
    pub async fn dns_exchange(
        self: &Arc<Self>,
        query: &Message,
        inbound: &str,
    ) -> Result<Message, CoreError> {
        self.dns_exchange_ctx(query, &QueryCtx::basic(inbound))
            .await
    }

    pub async fn dns_exchange_ctx(
        self: &Arc<Self>,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let question = query
            .questions
            .first()
            .ok_or_else(|| msg("dns: no question"))?;
        // SBR dns/router.go: resolver discovery (_dns. SVCB)
        // rejected with empty success unless allowed.
        if !self.options.dns.allow_resolver_discovery
            && question.qtype == 64
            && question.name.len() > 5
            && question.name[..5].eq_ignore_ascii_case("_dns.")
        {
            return Ok(query.response_to(0));
        }
        if let Some(tag) = ctx.server {
            return self.exchange_via(query, tag, ctx).await;
        }
        // dns/router.go pipeline: evaluate stores a response and
        // continues, route-options accumulates query options,
        // respond returns the evaluated response, route/reject/
        // predefined are terminal.
        let mut evaluated: Option<Message> = None;
        let mut pending = QueryCtx {
            inbound: ctx.inbound,
            server: None,
            disable_cache: ctx.disable_cache,
            rewrite_ttl: ctx.rewrite_ttl,
            skip_fakeip: ctx.skip_fakeip,
            client_subnet: ctx.client_subnet.clone(),
            remove_client_subnet: ctx.remove_client_subnet,
            disable_optimistic_cache: ctx.disable_optimistic_cache,
            timeout: ctx.timeout,
        };
        for (rule_index, rule) in self.options.dns.rules.iter().enumerate() {
            let response_ips: Vec<IpAddr> = evaluated
                .as_ref()
                .map(|resp| resp.answers.iter().filter_map(|rr| rr.ip()).collect())
                .unwrap_or_default();
            if !self.dns_rule_matches(rule, question, ctx.inbound, &response_ips) {
                continue;
            }
            let action = match rule {
                DnsRule::Default { action, .. } | DnsRule::Logical { action, .. } => action,
            };
            match action {
                DnsAction::Route {
                    server,
                    speculative: _,
                    options,
                } => {
                    let sub = pending.with_options(options);
                    let tag = server
                        .clone()
                        .or_else(|| self.default_dns_server(ctx.skip_fakeip));
                    return match tag {
                        Some(tag) => self.exchange_via(query, &tag, &sub).await,
                        None => self.exchange_local(query, &[]).await,
                    };
                }
                DnsAction::Evaluate {
                    server,
                    tag: _,
                    speculative: _,
                    options,
                } => {
                    let sub = pending.with_options(options);
                    let tag = server
                        .clone()
                        .or_else(|| self.default_dns_server(ctx.skip_fakeip));
                    evaluated = Some(match tag {
                        Some(tag) => self.exchange_via(query, &tag, &sub).await?,
                        None => self.exchange_local(query, &[]).await?,
                    });
                }
                DnsAction::Respond => {
                    return evaluated.ok_or_else(|| {
                        msg("dns: respond action without a preceding evaluate action")
                    });
                }
                DnsAction::RouteOptions { options } => {
                    pending = pending.with_options(options);
                }
                DnsAction::Reject {
                    method,
                    no_drop,
                    rcode,
                } => {
                    let method = self.reject_effective_method("dns", rule_index, *method, *no_drop);
                    if method == option::RejectMethod::Drop {
                        return Err(msg("dns: query dropped by reject rule"));
                    }
                    // dns/router.go: default reject replies REFUSED
                    // (or the configured rcode).
                    return Ok(query.response_to(
                        rcode.or(self.options.dns.default_reject_rcode).unwrap_or(5),
                    ));
                }
                DnsAction::Predefined {
                    rcode,
                    answer,
                    ns,
                    extra,
                } => {
                    let mut resp = query.response_to(rcode.unwrap_or(0));
                    for line in answer {
                        resp.answers.push(parse_record_line(line, &question.name)?);
                    }
                    for line in ns {
                        resp.authority
                            .push(parse_record_line(line, &question.name)?);
                    }
                    for line in extra {
                        resp.additional
                            .push(parse_record_line(line, &question.name)?);
                    }
                    return Ok(resp);
                }
            }
        }
        if let Some(resp) = evaluated {
            return Ok(resp);
        }
        match self.default_dns_server(ctx.skip_fakeip) {
            Some(tag) => self.exchange_via(query, &tag, &pending).await,
            None => self.exchange_local(query, &[]).await,
        }
    }

    fn default_dns_server(&self, skip_fakeip: bool) -> Option<String> {
        let is_fake = |tag: &str| {
            matches!(
                self.options
                    .dns
                    .servers
                    .iter()
                    .find(|s| s.tag == tag)
                    .map(|s| &s.kind),
                Some(DnsServerKind::FakeIp { .. })
            )
        };
        if let Some(final_tag) = &self.options.dns.final_server {
            if !(skip_fakeip && is_fake(final_tag)) {
                return Some(final_tag.clone());
            }
        }
        self.options
            .dns
            .servers
            .iter()
            .find(|s| !(skip_fakeip && matches!(s.kind, DnsServerKind::FakeIp { .. })))
            .map(|s| s.tag.clone())
    }

    async fn exchange_via(
        self: &Arc<Self>,
        query: &Message,
        tag: &str,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let server = self
            .options
            .dns
            .servers
            .iter()
            .find(|s| s.tag == tag)
            .ok_or_else(|| msg(format!("unknown dns server: {tag}")))?;
        if ctx.skip_fakeip && matches!(server.kind, DnsServerKind::FakeIp { .. }) {
            return match self.default_dns_server(true) {
                Some(other) if other != tag => {
                    Box::pin(self.exchange_via(query, &other, ctx)).await
                }
                _ => Err(msg("dns: only fakeip server available for real resolution")),
            };
        }
        let question = &query.questions[0];
        let cacheable = !self.options.dns.disable_cache && !ctx.disable_cache;
        let key: CacheKey = (
            if self.options.dns.independent_cache {
                tag.to_string()
            } else {
                String::new()
            },
            question.name.to_ascii_lowercase(),
            question.qtype,
        );
        if cacheable {
            let cached = self
                .dns_state
                .cache
                .lock()
                .unwrap()
                .get(&key)
                .map(|(expiry, cached)| (*expiry, cached.clone()));
            if let Some((expiry, cached)) = cached {
                if self.options.dns.disable_expire || expiry > Instant::now() {
                    let mut resp = cached;
                    resp.id = query.id;
                    if self.options.dns.round_robin_cache && resp.answers.len() > 1 {
                        resp.answers.rotate_left(1);
                        if let Some(entry) = self.dns_state.cache.lock().unwrap().get_mut(&key) {
                            entry.1.answers = resp.answers.clone();
                        }
                    }
                    return Ok(resp);
                }
                // Optimistic cache (dns/client.go): serve the
                // stale entry and refresh in the background,
                // bounded by the optimistic timeout window.
                let optimistic = self.options.dns.optimistic && !ctx.disable_optimistic_cache;
                if optimistic {
                    let window = self
                        .options
                        .dns
                        .optimistic_timeout
                        .as_deref()
                        .and_then(parse_duration)
                        .unwrap_or(Duration::from_secs(3 * 24 * 3600));
                    if Instant::now() < expiry + window {
                        let engine = self.clone();
                        let refresh_query = query.clone();
                        let tag = tag.to_string();
                        let inbound = ctx.inbound.to_string();
                        // Background refresh on its own thread:
                        // the exchange future is not Send (h3
                        // client), so it cannot tokio::spawn.
                        std::thread::spawn(move || {
                            let inbound: &'static str = Box::leak(inbound.into_boxed_str());
                            let refresh_ctx = QueryCtx {
                                disable_cache: true,
                                ..QueryCtx::basic(inbound)
                            };
                            if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                            {
                                let _ = runtime.block_on(engine.exchange_via(
                                    &refresh_query,
                                    &tag,
                                    &refresh_ctx,
                                ));
                            }
                        });
                        let mut resp = cached;
                        resp.id = query.id;
                        return Ok(resp);
                    }
                }
            }
        }
        // client_subnet EDNS ECS injection (option/dns.go
        // DNSClientOptions.client_subnet; action-level wins,
        // remove_client_subnet strips).
        let mut wire_query;
        let query = if ctx.remove_client_subnet {
            wire_query = query.clone();
            if let Some(edns) = &mut wire_query.edns {
                edns.options.retain(|(code, _)| *code != 8);
            }
            &wire_query
        } else if let Some(subnet) =
            ctx.client_subnet
                .as_deref()
                .or(self.options.dns.client_subnet.as_deref())
        {
            wire_query = query.clone();
            let edns = wire_query.edns.get_or_insert_with(|| Edns {
                udp_size: 1232,
                ..Default::default()
            });
            edns.options.retain(|(code, _)| *code != 8);
            if let Some(ecs) = ecs_option(subnet) {
                edns.options.push((8, ecs));
            }
            &wire_query
        } else {
            query
        };
        let mut resp = self.transport_exchange(query, &server.kind, ctx).await?;
        if self.options.dns.reverse_mapping {
            let ips: Vec<IpAddr> = resp.answers.iter().filter_map(|rr| rr.ip()).collect();
            if !ips.is_empty() {
                self.dns_state.record_reverse(&question.name, &ips);
            }
        }
        resp.id = query.id;
        if let Some(ttl) = ctx.rewrite_ttl {
            for rr in resp.answers.iter_mut() {
                rr.ttl = ttl;
            }
        }
        if cacheable && resp.rcode() == 0 && !resp.answers.is_empty() {
            let mut ttl = resp.answers.iter().map(|r| r.ttl).min().unwrap_or(600);
            if self.options.dns.min_cache_ttl > 0 {
                ttl = ttl.max(self.options.dns.min_cache_ttl);
            }
            if self.options.dns.max_cache_ttl > 0 {
                ttl = ttl.min(self.options.dns.max_cache_ttl);
            }
            if ttl > 0 || self.options.dns.disable_expire {
                let mut cache = self.dns_state.cache.lock().unwrap();
                if let Some(cap) = self.options.dns.cache_capacity {
                    while cache.len() >= cap as usize && !cache.is_empty() {
                        let oldest = cache
                            .iter()
                            .min_by_key(|(_, (exp, _))| *exp)
                            .map(|(k, _)| k.clone());
                        match oldest {
                            Some(k) => {
                                cache.remove(&k);
                            }
                            None => break,
                        }
                    }
                }
                cache.insert(
                    key.clone(),
                    (
                        Instant::now() + Duration::from_secs(ttl as u64),
                        resp.clone(),
                    ),
                );
                drop(cache);
                // cache_file store_dns persistence
                // (experimental/cachefile/dns_cache.go).
                if let Some(cache_file) = self.cache_file() {
                    if cache_file.store_dns {
                        cache_file.store_dns_entry(
                            &format!("{}\n{}\n{}", key.0, key.1, key.2),
                            crate::services::unix_now() + ttl as u64,
                            &crate::services::hex_encode(&resp.encode()),
                        );
                    }
                }
            }
        }
        Ok(resp)
    }
}

impl Engine {
    async fn transport_exchange(
        self: &Arc<Self>,
        query: &Message,
        kind: &DnsServerKind,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = ctx.timeout.unwrap_or_else(|| self.dns_timeout());
        match kind {
            DnsServerKind::Udp(remote) => {
                let addr = self.remote_addr(remote, 53, ctx).await?;
                let resp = common::with_dialer_options(
                    remote.dialer.clone(),
                    udp_exchange(addr, query, timeout),
                )
                .await?;
                if resp.flags & 0x0200 != 0 {
                    // TC bit: retry over TCP (dns/transport/udp.go
                    // truncation handling).
                    let mut stream = self.dial_remote(remote, 53, ctx).await?;
                    return tcp_exchange(&mut stream, query, timeout).await;
                }
                Ok(resp)
            }
            DnsServerKind::Tcp(remote) => {
                let mut stream = self.dial_remote(remote, 53, ctx).await?;
                tcp_exchange(&mut stream, query, timeout).await
            }
            DnsServerKind::Tls(remote) => {
                let stream = self.dial_remote(remote, 853, ctx).await?;
                let mut tls = tls_connect(stream, remote).await?;
                tcp_exchange(&mut tls, query, timeout).await
            }
            DnsServerKind::Https {
                remote,
                path,
                method,
                headers,
            } => {
                self.https_exchange(
                    query,
                    remote,
                    path.as_deref(),
                    method.as_deref(),
                    headers,
                    ctx,
                )
                .await
            }
            DnsServerKind::Quic(remote) => self.quic_exchange(query, remote, ctx).await,
            DnsServerKind::H3 {
                remote,
                path,
                method,
                headers,
            } => {
                self.h3_exchange(
                    query,
                    remote,
                    path.as_deref(),
                    method.as_deref(),
                    headers,
                    ctx,
                )
                .await
            }
            DnsServerKind::Local {
                detour,
                prefer_go: _,
                neighbor_domain,
            } => {
                if let Some(detour) = detour {
                    // Local server with detour: resolve through
                    // the detour outbound as a UDP DNS query to
                    // the system resolver address is not known;
                    // official dials the local server via detour.
                    // We error explicitly instead of guessing.
                    return Err(msg(format!(
                        "dns local server detour {detour}: unimplemented (system resolver address unknown)"
                    )));
                }
                self.exchange_local(query, neighbor_domain).await
            }
            DnsServerKind::Dhcp { interface, .. } => Err(msg(format!(
                "dns dhcp server{}: unimplemented (needs platform DHCP lease access)",
                interface
                    .as_ref()
                    .map(|i| format!(" interface {i}"))
                    .unwrap_or_default()
            ))),
            DnsServerKind::Mdns { interface, .. } => Err(msg(format!(
                "dns mdns server{}: unimplemented (needs multicast platform access)",
                if interface.is_empty() {
                    String::new()
                } else {
                    format!(" interface {}", interface.join(","))
                }
            ))),
            DnsServerKind::Endpoint {
                type_name,
                endpoint,
                accept_default_resolvers,
                ..
            } => {
                if *accept_default_resolvers {
                    // accept_default_resolvers: fall back to the
                    // host default resolvers (local transport).
                    self.exchange_local(query, &[]).await
                } else {
                    Err(msg(format!(
                        "dns {type_name} server: unimplemented (depends on endpoint {}; set accept_default_resolvers for host resolvers)",
                        endpoint.as_deref().unwrap_or("<unset>")
                    )))
                }
            }
            DnsServerKind::Resolved {
                service,
                accept_default_resolvers,
            } => {
                // ResolvedDNSServerOptions: query the resolved
                // service stub listener over UDP.
                let listen = self
                    .options
                    .services
                    .iter()
                    .find(|s| &s.tag == service && s.service_type == "resolved")
                    .and_then(|s| s.listen.as_ref());
                match listen {
                    Some(listen) => {
                        let ip = listen
                            .listen
                            .as_deref()
                            .and_then(|text| text.parse::<IpAddr>().ok())
                            .unwrap_or(IpAddr::from([127, 0, 0, 53]));
                        let addr = SocketAddr::new(
                            ip,
                            if listen.listen_port == 0 {
                                53
                            } else {
                                listen.listen_port
                            },
                        );
                        udp_exchange(addr, query, std::time::Duration::from_secs(10)).await
                    }
                    None if *accept_default_resolvers => self.exchange_local(query, &[]).await,
                    None => Err(msg(format!(
                        "dns resolved server: service {service} not found"
                    ))),
                }
            }
            DnsServerKind::Hosts { path, predefined } => {
                Ok(self.exchange_hosts(query, path, predefined))
            }
            DnsServerKind::FakeIp {
                inet4_range,
                inet6_range,
            } => Ok(self.exchange_fakeip(query, inet4_range.as_deref(), inet6_range.as_deref())),
            DnsServerKind::Group { servers } => {
                let mut last_err = msg("group dns server has no servers");
                for member in servers {
                    match Box::pin(self.exchange_via(query, member, ctx)).await {
                        Ok(resp) => return Ok(resp),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
        }
    }

    /// Resolve a remote DNS server address. Domain servers need a
    /// domain_resolver (official: DialerOptions.domain_resolver) or detour.
    async fn remote_addr(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        ctx: &QueryCtx<'_>,
    ) -> Result<SocketAddr, CoreError> {
        let port = remote.server_port.unwrap_or(default_port);
        if let Ok(ip) = remote.server.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let resolver = remote
            .domain_resolver
            .as_ref()
            .and_then(|r| r.server_tag())
            .or(ctx.server);
        let strategy = remote
            .domain_resolver
            .as_ref()
            .and_then(|r| r.strategy.as_deref());
        let ips = self
            .resolve_domain(&remote.server, resolver, strategy, ctx.inbound, true)
            .await?;
        ips.first()
            .map(|ip| SocketAddr::new(*ip, port))
            .ok_or_else(|| {
                msg(format!(
                    "dns server domain {} did not resolve",
                    remote.server
                ))
            })
    }

    async fn dial_remote(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        ctx: &QueryCtx<'_>,
    ) -> Result<crate::BoxStream, CoreError> {
        let port = remote.server_port.unwrap_or(default_port);
        let target = Target {
            host: remote.server.clone(),
            port,
            network: "tcp".into(),
            inbound: ctx.inbound.to_string(),
            meta: Default::default(),
        };
        if let Some(detour) = &remote.detour {
            let leaf = self.resolve_group(detour, 0)?;
            return Box::pin(self.dial_leaf(&leaf, &target, 0)).await;
        }
        let addr = self.remote_addr(remote, default_port, ctx).await?;
        let stream = tokio::time::timeout(
            self.dns_timeout(),
            common::with_dialer_options(remote.dialer.clone(), common::connect_tcp(addr)),
        )
        .await
        .map_err(|_| msg("dns: connect timeout"))??;
        Ok(Box::pin(stream))
    }

    async fn https_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        path: Option<&str>,
        method: Option<&str>,
        headers: &[(String, String)],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        // dns/transport/https.go: default path /dns-query, method POST.
        let path = path.unwrap_or("/dns-query");
        let method = method.unwrap_or("POST");
        let stream = self.dial_remote(remote, 443, ctx).await?;
        let mut tls = tls_connect(stream, remote).await?;
        let host = remote
            .tls_server_name
            .clone()
            .unwrap_or_else(|| remote.server.clone());
        let body = query.encode();
        let mut req = String::new();
        if method == "GET" {
            req.push_str(&format!(
                "GET {path}?dns={} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\n",
                base64url(&body)
            ));
        } else {
            req.push_str(&format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).await?;
        if method != "GET" {
            tls.write_all(&body).await?;
        }
        // Read the HTTP response by framing, not to EOF: DoH
        // servers (e.g. Tencent 1.12.12.12) close without TLS
        // close_notify, and rustls read_to_end then errors with
        // UnexpectedEof discarding a complete response (Go
        // http.Transport tolerates this). Stop once headers +
        // Content-Length / terminal chunk are in; an EOF error
        // with a parseable response is success.
        let mut raw = Vec::new();
        let read_deadline = tokio::time::Instant::now() + self.dns_timeout();
        loop {
            if http_response_complete(&raw) {
                break;
            }
            let mut chunk = [0u8; 8192];
            match tokio::time::timeout_at(read_deadline, tls.read(&mut chunk)).await {
                Err(_) => return Err(msg("dns: https timeout")),
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => {
                    if raw.is_empty() {
                        return Err(e.into());
                    }
                    break;
                }
            }
            if raw.len() > 1024 * 1024 {
                return Err(msg("dns: https response too large"));
            }
        }
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| msg("dns: bad https response"))?;
        let head = String::from_utf8_lossy(&raw[..split]).into_owned();
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return Err(msg(format!(
                "dns: https status: {}",
                head.lines().next().unwrap_or("")
            )));
        }
        let mut body = &raw[split + 4..];
        if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            let decoded = decode_chunked(body);
            return Message::decode(&decoded);
        }
        if let Some(len) = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|v| v.trim().parse::<usize>().ok())
            })
            .flatten()
        {
            body = &body[..len.min(body.len())];
        }
        Message::decode(body)
    }

    /// DNS over QUIC (dns/transport/quic/quic.go): ALPN "doq",
    /// port 853, length-prefixed message on a bi stream.
    async fn quic_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = ctx.timeout.unwrap_or_else(|| self.dns_timeout());
        let conn = self.quic_connect(remote, 853, "doq", ctx).await?;
        let exchange = async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| msg(format!("dns quic open stream: {e}")))?;
            let payload = query.encode();
            let mut framed = (payload.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&payload);
            send.write_all(&framed)
                .await
                .map_err(|e| msg(format!("dns quic write: {e}")))?;
            let _ = send.finish();
            let mut len = [0u8; 2];
            recv.read_exact(&mut len)
                .await
                .map_err(|e| msg(format!("dns quic read: {e}")))?;
            let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
            recv.read_exact(&mut buf)
                .await
                .map_err(|e| msg(format!("dns quic read: {e}")))?;
            Message::decode(&buf)
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| msg("dns: quic timeout"))?
    }

    /// DNS over HTTP/3 (dns/transport/quic/http3.go): ALPN
    /// "h3", port 443, same path/method/headers as https.
    async fn h3_exchange(
        self: &Arc<Self>,
        query: &Message,
        remote: &RemoteDns,
        path: Option<&str>,
        method: Option<&str>,
        headers: &[(String, String)],
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = ctx.timeout.unwrap_or_else(|| self.dns_timeout());
        let conn = self.quic_connect(remote, 443, "h3", ctx).await?;
        let path = path.unwrap_or("/dns-query");
        let method = method.unwrap_or("POST");
        let host = remote
            .tls_server_name
            .clone()
            .unwrap_or_else(|| remote.server.clone());
        let body = query.encode();
        let exchange = async {
            let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let uri = if method == "GET" {
                format!("https://{host}{path}?dns={}", base64url(&body))
            } else {
                format!("https://{host}{path}")
            };
            let mut builder = http::Request::builder()
                .method(method)
                .uri(uri)
                .header("accept", "application/dns-message");
            if method != "GET" {
                builder = builder.header("content-type", "application/dns-message");
            }
            for (k, v) in headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            let request = builder
                .body(())
                .map_err(|e| msg(format!("dns h3 request: {e}")))?;
            let mut stream = send_request
                .send_request(request)
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            if method != "GET" {
                stream
                    .send_data(bytes::Bytes::from(body))
                    .await
                    .map_err(|e| msg(format!("dns h3: {e}")))?;
            }
            stream
                .finish()
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            let response = stream
                .recv_response()
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?;
            if response.status() != http::StatusCode::OK {
                return Err(msg(format!("dns: h3 status: {}", response.status())));
            }
            let mut raw = Vec::new();
            while let Some(chunk) = stream
                .recv_data()
                .await
                .map_err(|e| msg(format!("dns h3: {e}")))?
            {
                use bytes::Buf;
                raw.extend_from_slice(chunk.chunk());
            }
            Message::decode(&raw)
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| msg("dns: h3 timeout"))?
    }

    async fn quic_connect(
        self: &Arc<Self>,
        remote: &RemoteDns,
        default_port: u16,
        alpn: &str,
        ctx: &QueryCtx<'_>,
    ) -> Result<quinn::Connection, CoreError> {
        if let Some(detour) = &remote.detour {
            // QUIC cannot ride a TCP detour stream; only direct
            // leaves work (same deviation as UDP detour).
            let leaf = self.resolve_group(detour, 0)?;
            let kind = self.kind_clone(&leaf);
            if !matches!(kind, Some(option::OutboundKind::Direct { .. })) {
                return Err(msg(format!(
                    "dns quic/h3 detour {detour}: only direct detour supported"
                )));
            }
        }
        let addr = self.remote_addr(remote, default_port, ctx).await?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = if remote.tls_insecure {
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| msg(format!("dns: tls config: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
                .with_no_client_auth()
        } else {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| msg(format!("dns: tls config: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        config.enable_early_data = true;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config))
            .map_err(|e| msg(format!("dns quic tls: {e}")))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(65_536));
        client_config.transport_config(Arc::new(transport));
        let bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let mut endpoint =
            quinn::Endpoint::client(bind).map_err(|e| msg(format!("dns quic endpoint: {e}")))?;
        endpoint.set_default_client_config(client_config);
        let server_name = remote
            .tls_server_name
            .clone()
            .unwrap_or_else(|| remote.server.clone());
        let connecting = endpoint
            .connect(addr, &server_name)
            .map_err(|e| msg(format!("dns quic connect: {e}")))?;
        let conn = tokio::time::timeout(self.dns_timeout(), connecting)
            .await
            .map_err(|_| msg("dns: quic connect timeout"))?
            .map_err(|e| msg(format!("dns quic: {e}")))?;
        // Keep the endpoint alive for the connection lifetime by
        // leaking it into a background task tied to conn close.
        let conn_clone = conn.clone();
        tokio::spawn(async move {
            let _ = endpoint;
            conn_clone.closed().await;
        });
        Ok(conn)
    }

    async fn exchange_local_platform(
        &self,
        query: &Message,
        transport: &common::LocalDnsTransport,
    ) -> Result<Message, CoreError> {
        let timeout = self.dns_timeout();
        if transport.raw {
            let exchange = transport.exchange.clone().ok_or_else(|| {
                msg("dns local server: LocalDNSTransport raw=true but no exchange callback")
            })?;
            let wire = query.encode();
            let result = tokio::time::timeout(
                timeout,
                tokio::task::spawn_blocking(move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exchange(&wire)))
                        .unwrap_or_else(|_| Err("LocalDNSTransport exchange panicked".to_string()))
                }),
            )
            .await;
            let bytes = match result {
                Ok(Ok(Ok(bytes))) => bytes,
                Ok(Ok(Err(e))) => {
                    self.log(
                        common::LogLevel::Warn,
                        format!("dns local transport exchange failed: {e}"),
                    );
                    return Err(msg(format!("local dns: {e}")));
                }
                Ok(Err(e)) => return Err(msg(format!("local dns: exchange task failed: {e}"))),
                Err(_) => {
                    self.log(
                        common::LogLevel::Warn,
                        "dns local transport exchange timeout",
                    );
                    return Err(msg("local dns: exchange timeout"));
                }
            };
            return Message::decode(&bytes)
                .map_err(|e| msg(format!("local dns: parse response: {e}")));
        }
        let question = &query.questions[0];
        let network = match question.qtype {
            TYPE_A => "ip4",
            TYPE_AAAA => "ip6",
            // libbox dns.go platformTransport non-raw branch.
            _ => {
                return Err(msg(
                    "only IP queries are supported by current version of Android",
                ))
            }
        };
        let lookup = transport.lookup.clone().ok_or_else(|| {
            msg("dns local server: LocalDNSTransport raw=false but no lookup callback")
        })?;
        let domain = question.name.clone();
        let result = tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking(move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lookup(network, &domain)))
                    .unwrap_or_else(|_| Err("LocalDNSTransport lookup panicked".to_string()))
            }),
        )
        .await;
        let addrs = match result {
            Ok(Ok(Ok(addrs))) => addrs,
            Ok(Ok(Err(e))) => {
                self.log(
                    common::LogLevel::Warn,
                    format!("dns local transport lookup failed: {e}"),
                );
                return Err(msg(format!("local dns: {e}")));
            }
            Ok(Err(e)) => return Err(msg(format!("local dns: lookup task failed: {e}"))),
            Err(_) => {
                self.log(common::LogLevel::Warn, "dns local transport lookup timeout");
                return Err(msg("local dns: lookup timeout"));
            }
        };
        let mut resp = query.response_to(0);
        for ip in addrs {
            match (question.qtype, ip) {
                (TYPE_A, IpAddr::V4(v4)) => resp.answers.push(Record::a(&question.name, 600, v4)),
                (TYPE_AAAA, IpAddr::V6(v6)) => {
                    resp.answers.push(Record::aaaa(&question.name, 600, v6))
                }
                _ => {}
            }
        }
        Ok(resp)
    }

    async fn exchange_local(
        &self,
        query: &Message,
        neighbor_domain: &[String],
    ) -> Result<Message, CoreError> {
        // libbox platformTransport.Exchange: host
        // LocalDNSTransport wins over the system resolver; on
        // Android the system resolver would loop into the TUN.
        let transport = self.local_dns_transport.lock().unwrap().clone();
        if let Some(transport) = transport {
            return self.exchange_local_platform(query, &transport).await;
        }
        if self
            .require_local_dns_transport
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let error = "dns local server: host did not register a LocalDNSTransport callback (libbox PlatformInterface.LocalDNSTransport); refusing system resolver to avoid TUN self-loop";
            self.log(common::LogLevel::Error, error);
            return Err(msg(error));
        }
        let question = &query.questions[0];
        let mut resp = query.response_to(0);
        if question.qtype != TYPE_A && question.qtype != TYPE_AAAA {
            return Ok(resp);
        }
        // neighbor_domain: try search-domain suffixes for
        // single-label names (local transport neighbor domain).
        let mut candidates = vec![question.name.clone()];
        if !question.name.contains('.') {
            for suffix in neighbor_domain {
                candidates.push(format!("{}.{}", question.name, suffix.trim_matches('.')));
            }
        }
        let mut addrs = Vec::new();
        let mut last_err = None;
        for candidate in &candidates {
            match tokio::net::lookup_host((candidate.as_str(), 0)).await {
                Ok(found) => {
                    addrs = found.collect();
                    if !addrs.is_empty() {
                        break;
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        if addrs.is_empty() {
            if let Some(e) = last_err {
                return Err(msg(format!("local dns: {e}")));
            }
        }
        let addrs = addrs.into_iter();
        for addr in addrs {
            match (question.qtype, addr.ip()) {
                (TYPE_A, IpAddr::V4(ip)) => resp.answers.push(Record::a(&question.name, 600, ip)),
                (TYPE_AAAA, IpAddr::V6(ip)) => {
                    resp.answers.push(Record::aaaa(&question.name, 600, ip))
                }
                _ => {}
            }
        }
        Ok(resp)
    }

    fn exchange_hosts(
        &self,
        query: &Message,
        path: &[String],
        predefined: &[(String, Vec<String>)],
    ) -> Message {
        let question = &query.questions[0];
        let mut resp = query.response_to(0);
        let mut addrs: Vec<IpAddr> = Vec::new();
        for (name, list) in predefined {
            if name
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&question.name)
            {
                addrs.extend(list.iter().filter_map(|s| s.parse::<IpAddr>().ok()));
            }
        }
        if addrs.is_empty() && !path.is_empty() {
            let mut guard = self.dns_state.hosts.lock().unwrap();
            if guard.is_none() {
                let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
                for file in path {
                    if let Ok(content) = std::fs::read_to_string(file) {
                        for line in content.lines() {
                            let line = line.split('#').next().unwrap_or("").trim();
                            let mut parts = line.split_whitespace();
                            if let Some(ip) = parts.next().and_then(|s| s.parse::<IpAddr>().ok()) {
                                for name in parts {
                                    map.entry(name.to_ascii_lowercase()).or_default().push(ip);
                                }
                            }
                        }
                    }
                }
                *guard = Some(map);
            }
            if let Some(list) = guard
                .as_ref()
                .and_then(|m| m.get(&question.name.to_ascii_lowercase()))
            {
                addrs = list.clone();
            }
        }
        for ip in addrs {
            match (question.qtype, ip) {
                (TYPE_A, IpAddr::V4(v4)) => resp.answers.push(Record::a(&question.name, 600, v4)),
                (TYPE_AAAA, IpAddr::V6(v6)) => {
                    resp.answers.push(Record::aaaa(&question.name, 600, v6))
                }
                _ => {}
            }
        }
        resp
    }

    fn exchange_fakeip(
        &self,
        query: &Message,
        inet4_range: Option<&str>,
        inet6_range: Option<&str>,
    ) -> Message {
        let question = &query.questions[0];
        let mut resp = query.response_to(0);
        let mut state = self.dns_state.fakeip.lock().unwrap();
        let key = question.name.to_ascii_lowercase();
        match question.qtype {
            TYPE_A => {
                if let Some((base, _, _)) = inet4_range.and_then(option::parse_cidr) {
                    let ip = match state.by_domain.get(&key) {
                        Some(IpAddr::V4(ip)) => *ip,
                        _ => {
                            state.next4 += 1;
                            let ip = Ipv4Addr::from(base as u32 + state.next4);
                            state.by_domain.insert(key.clone(), IpAddr::V4(ip));
                            state.by_ip.insert(IpAddr::V4(ip), question.name.clone());
                            ip
                        }
                    };
                    resp.answers.push(Record::a(&question.name, 600, ip));
                }
            }
            TYPE_AAAA => {
                if let Some((base, _, _)) = inet6_range.and_then(option::parse_cidr) {
                    let ip = match state.by_domain.get(&key) {
                        Some(IpAddr::V6(ip)) => *ip,
                        _ => {
                            state.next6 += 1;
                            let ip = Ipv6Addr::from(base + state.next6);
                            state.by_domain.insert(key.clone(), IpAddr::V6(ip));
                            state.by_ip.insert(IpAddr::V6(ip), question.name.clone());
                            ip
                        }
                    };
                    resp.answers.push(Record::aaaa(&question.name, 600, ip));
                }
            }
            _ => {}
        }
        drop(state);
        // cache_file store_fakeip persistence
        // (experimental/cachefile/fakeip.go).
        if let Some(cache_file) = self.cache_file() {
            if cache_file.store_fakeip {
                let (map, next4, next6) = self.dns_state.fakeip_snapshot();
                cache_file.store_fakeip(&map, next4, next6);
            }
        }
        resp
    }

    /// Resolve a domain to IPs through the DNS layer, honoring strategy
    /// (`dns/client.go` Lookup; constant/dns.go DomainStrategy).
    pub async fn resolve_domain(
        self: &Arc<Self>,
        domain: &str,
        server: Option<&str>,
        strategy: Option<&str>,
        inbound: &str,
        skip_fakeip: bool,
    ) -> Result<Vec<IpAddr>, CoreError> {
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let strategy = strategy
            .or(self.options.dns.strategy.as_deref())
            .unwrap_or("");
        let (want4, want6) = match strategy {
            "ipv4_only" => (true, false),
            "ipv6_only" => (false, true),
            _ => (true, true),
        };
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut last_err: Option<CoreError> = None;
        for (qtype, want) in [(TYPE_A, want4), (TYPE_AAAA, want6)] {
            if !want {
                continue;
            }
            let query = Message::query(rand_id(), domain, qtype);
            let ctx = QueryCtx {
                server,
                skip_fakeip,
                ..QueryCtx::basic(inbound)
            };
            match Box::pin(self.dns_exchange_ctx(&query, &ctx)).await {
                Ok(resp) => {
                    for rr in &resp.answers {
                        if let Some(ip) = rr.ip() {
                            match ip {
                                IpAddr::V4(_) => v4.push(ip),
                                IpAddr::V6(_) => v6.push(ip),
                            }
                        }
                    }
                }
                Err(e) => {
                    // dns/client.go Lookup: a failed family does not
                    // mask the other, but when nothing resolves the
                    // underlying exchange error is the diagnosis
                    // (previously ipv4_only swallowed it into a bare
                    // "no addresses", hiding bootstrap failures).
                    self.log(
                        common::LogLevel::Warn,
                        format!(
                            "dns: lookup {domain} type {} via {} failed: {e}",
                            if qtype == TYPE_A { "A" } else { "AAAA" },
                            server.unwrap_or("<routing>")
                        ),
                    );
                    last_err = Some(e);
                }
            }
        }
        let ordered = match strategy {
            "prefer_ipv6" => [v6, v4].concat(),
            _ => [v4, v6].concat(),
        };
        if ordered.is_empty() {
            return Err(match last_err {
                Some(e) => msg(format!("dns: no addresses for {domain}: {e}")),
                None => msg(format!("dns: no addresses for {domain}")),
            });
        }
        Ok(ordered)
    }
}

/// EDNS Client Subnet option value (RFC 7871): family,
/// source prefix, scope 0, truncated address.
fn ecs_option(subnet: &str) -> Option<Vec<u8>> {
    let (addr, prefix) = match subnet.split_once('/') {
        Some((addr, prefix)) => (addr, prefix.parse::<u8>().ok()?),
        None => (subnet, if subnet.contains(':') { 56 } else { 24 }),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let (family, bytes): (u16, Vec<u8>) = match ip {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, v6.octets().to_vec()),
    };
    let prefix = prefix.min((bytes.len() * 8) as u8);
    let keep = (prefix as usize).div_ceil(8);
    let mut out = family.to_be_bytes().to_vec();
    out.push(prefix);
    out.push(0);
    out.extend_from_slice(&bytes[..keep]);
    Some(out)
}

fn rand_id() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    (nanos ^ (nanos >> 16)) as u16
}

pub fn parse_duration(s: &str) -> Option<Duration> {
    // Go duration subset: "300ms", "5s", "3m", "1h", plain seconds.
    let s = s.trim();
    for (suffix, mult) in [("ms", 0.001f64), ("s", 1.0), ("m", 60.0), ("h", 3600.0)] {
        if let Some(num) = s.strip_suffix(suffix) {
            if let Ok(v) = num.parse::<f64>() {
                return Some(Duration::from_secs_f64(v * mult));
            }
        }
    }
    s.parse::<f64>().ok().map(Duration::from_secs_f64)
}

/// UDP exchange; destination is the configured server address
/// (`dns/transport/udp.go`).
pub async fn udp_exchange(
    addr: SocketAddr,
    query: &Message,
    timeout: Duration,
) -> Result<Message, CoreError> {
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let socket = common::bind_udp(bind).await?;
    socket.connect(addr).await?;
    socket.send(&query.encode()).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, socket.recv(&mut buf))
        .await
        .map_err(|_| msg("dns: udp timeout"))??;
    Message::decode(&buf[..n])
}

async fn tcp_exchange<S>(
    stream: &mut S,
    query: &Message,
    timeout: Duration,
) -> Result<Message, CoreError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let payload = query.encode();
    let mut framed = Vec::with_capacity(payload.len() + 2);
    framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    framed.extend_from_slice(&payload);
    tokio::time::timeout(timeout, async {
        stream.write_all(&framed).await?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut buf).await?;
        Message::decode(&buf)
    })
    .await
    .map_err(|_| msg("dns: tcp timeout"))?
}

#[allow(deprecated)]
async fn tls_connect(
    stream: crate::BoxStream,
    remote: &RemoteDns,
) -> Result<tokio_rustls::client::TlsStream<crate::BoxStream>, CoreError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = if remote.tls_insecure {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| msg(format!("dns: tls config: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| msg(format!("dns: tls config: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = remote
        .tls_server_name
        .clone()
        .unwrap_or_else(|| remote.server.clone());
    let name = rustls::pki_types::ServerName::try_from(server_name.as_str())
        .map_err(|_| msg(format!("dns: invalid tls server_name {server_name}")))?
        .to_owned();
    connector
        .connect(name, stream)
        .await
        .map_err(|e| msg(format!("dns: tls handshake: {e}")))
}

#[derive(Debug)]
struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

impl Engine {
    fn dns_rule_matches(
        &self,
        rule: &DnsRule,
        question: &Question,
        inbound: &str,
        response_ips: &[IpAddr],
    ) -> bool {
        match rule {
            DnsRule::Default { conditions, .. } => {
                // route/rule/rule_dns.go: DNS rules match on the
                // query name/type plus connection metadata.
                let mut target = Target {
                    host: question.name.trim_end_matches('.').to_string(),
                    port: 53,
                    network: "udp".into(),
                    inbound: inbound.to_string(),
                    meta: Default::default(),
                };
                target.meta.query_type = Some(question.qtype);
                target.meta.response_ips = response_ips.to_vec();
                let target = self.with_host_environment(&target);
                self.conditions_match(conditions, &target, false)
            }
            DnsRule::Logical {
                mode,
                rules,
                invert,
                ..
            } => {
                let matched = if mode == "and" {
                    rules
                        .iter()
                        .all(|r| self.dns_rule_matches(r, question, inbound, response_ips))
                } else {
                    rules
                        .iter()
                        .any(|r| self.dns_rule_matches(r, question, inbound, response_ips))
                };
                matched ^ invert
            }
        }
    }
}

/// Parse a predefined record line, e.g. `example.com. 300 IN A 1.2.3.4`
/// (option/dns_record.go DNSRecordOptions string form; subset: A/AAAA).
fn parse_record_line(line: &str, default_name: &str) -> Result<Record, CoreError> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mut ttl = 600u32;
    let mut nums = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        if part.eq_ignore_ascii_case("A") || part.eq_ignore_ascii_case("AAAA") {
            let ip_str = parts
                .get(i + 1)
                .ok_or_else(|| msg(format!("bad predefined record: {line}")))?;
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| msg(format!("bad predefined record: {line}")))?;
            let name = if i > 0
                && parts[0].parse::<u32>().is_err()
                && !parts[0].eq_ignore_ascii_case("IN")
            {
                parts[0].trim_end_matches('.').to_string()
            } else {
                default_name.to_string()
            };
            if let Some(n) = nums.first() {
                ttl = *n;
            }
            return Ok(match ip {
                IpAddr::V4(v4) => Record::a(&name, ttl, v4),
                IpAddr::V6(v6) => Record::aaaa(&name, ttl, v6),
            });
        }
        if let Ok(n) = part.parse::<u32>() {
            nums.push(n);
        }
    }
    Err(msg(format!(
        "unimplemented predefined record (only A/AAAA): {line}"
    )))
}

fn base64url(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[n as usize & 63] as char);
        }
    }
    out
}

/// True once `raw` holds a full HTTP response head plus a body
/// satisfying Content-Length, or a terminal chunk. No framing
/// header means read-to-EOF semantics (not complete).
fn http_response_complete(raw: &[u8]) -> bool {
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let body = &raw[split + 4..];
    if head.contains("transfer-encoding: chunked") {
        // Terminal 0-chunk (trailers ignored).
        let mut pos = 0;
        loop {
            let Some(nl) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
                return false;
            };
            let size_str = String::from_utf8_lossy(&body[pos..pos + nl]).into_owned();
            let Ok(size) = usize::from_str_radix(size_str.trim(), 16) else {
                return false;
            };
            pos += nl + 2;
            if size == 0 {
                return true;
            }
            if pos + size + 2 > body.len() {
                return false;
            }
            pos += size + 2;
        }
    }
    match head.lines().find_map(|l| {
        l.strip_prefix("content-length:")
            .and_then(|v| v.trim().parse::<usize>().ok())
    }) {
        Some(len) => body.len() >= len,
        None => false,
    }
}

fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < body.len() {
        let Some(nl) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&body[pos..pos + nl]).into_owned();
        let Ok(size) = usize::from_str_radix(size_str.trim(), 16) else {
            break;
        };
        pos += nl + 2;
        if size == 0 || pos + size > body.len() {
            break;
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size + 2;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_roundtrip_and_compression() {
        let mut resp = Message::query(0x1234, "example.com", TYPE_A);
        resp.flags = 0x8180;
        resp.answers
            .push(Record::a("example.com", 300, Ipv4Addr::new(1, 2, 3, 4)));
        let decoded = Message::decode(&resp.encode()).unwrap();
        assert_eq!(decoded.id, 0x1234);
        assert_eq!(
            decoded.answers[0].ip(),
            Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
        );
        // Compressed answer name pointer to question.
        let mut raw = resp.encode();
        let qlen = 12 + 13 + 4;
        raw.truncate(qlen);
        raw[6..8].copy_from_slice(&1u16.to_be_bytes());
        raw.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 5, 6, 7, 8]);
        let decoded = Message::decode(&raw).unwrap();
        assert_eq!(decoded.answers[0].name, "example.com");
        assert_eq!(decoded.answers[0].ttl, 300);
    }

    #[test]
    fn predefined_record_parse() {
        let rr = parse_record_line("example.com. 300 IN A 1.2.3.4", "x.test").unwrap();
        assert_eq!(rr.ttl, 300);
        assert_eq!(rr.ip(), Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
    }
}
