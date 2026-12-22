// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
use crate::service_runtime::{
    dbus_decode_message, dbus_encode_message_with_flags, DbusMessage, DbusValue,
};
use std::sync::atomic::{AtomicU32, Ordering};

// ---- systemd-resolved client for the local transport ----
//
// dns/transport/local/local_resolved_linux.go
// (DBusResolvedResolver): when resolv.conf points at
// systemd-resolved and prefer_go is off, the local
// transport does not query the stub listener; it reads
// the resolve1 Manager/Link properties over the system
// bus and exchanges directly with the per-link DNS
// servers, scoped by routing/search domains.
//
// Deviations (explicit): official creates the resolver at
// Start and follows PropertiesChanged/NameOwnerChanged
// signals with a 1s debounce; here the scope set loads
// lazily on first use and refreshes on exchange failure
// (official also refreshes then) or after a 5s recheck
// when the bus was unreachable at first use (official
// would keep the raw stub path for the process lifetime
// in that case). The default interface comes from
// /proc/net/route / the host-pushed default interface
// instead of the interface monitor, and TUN interface
// names from the config stand in for MyInterfaces.

pub(crate) const RESOLVED_SCOPE_NO_MATCH: i32 = -3;
pub(crate) const RESOLVED_SCOPE_LAST_RESORT: i32 = -2;
pub(crate) const RESOLVED_SCOPE_MAYBE: i32 = -1;
/// TRANSACTION_UDP_TIMEOUT_USEC in systemd-resolved.
pub(crate) const RESOLVED_SERVER_TIMEOUT: Duration = Duration::from_secs(5);
/// SD_RESOLVED_DNS bit of Link.ScopesMask.
pub(crate) const RESOLVED_SCOPES_MASK_DNS: u64 = 1;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ResolvedServerSpec {
    pub(crate) address: IpAddr,
    /// IPv6 zone (interface name) for link-local servers;
    /// empty otherwise (netip.Addr.WithZone).
    pub(crate) zone: String,
    pub(crate) port: u16,
    pub(crate) server_name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ResolvedScopeSpec {
    pub(crate) interface_name: String,
    pub(crate) dns_over_tls_mode: String,
    pub(crate) domains: Vec<String>,
    pub(crate) search: Vec<String>,
    pub(crate) default_route: bool,
    pub(crate) fallback: bool,
    pub(crate) servers: Vec<ResolvedServerSpec>,
}

pub(crate) struct ResolvedScope {
    pub(crate) spec: ResolvedScopeSpec,
    pub(crate) current_server: AtomicU32,
}

pub(crate) struct ResolvedServerSet {
    pub(crate) scopes: Vec<Arc<ResolvedScope>>,
    pub(crate) server_addresses: Vec<IpAddr>,
    pub(crate) search_domains: Vec<String>,
    pub(crate) signature: Vec<String>,
}

impl ResolvedServerSet {
    pub(crate) fn from_specs(specs: Vec<ResolvedScopeSpec>) -> Self {
        let mut server_addresses = Vec::new();
        let mut search_domains: Vec<String> = Vec::new();
        let mut signature = Vec::new();
        let mut scopes = Vec::new();
        for spec in specs {
            for domain in &spec.search {
                if !search_domains.contains(domain) {
                    search_domains.push(domain.clone());
                }
            }
            for server in &spec.servers {
                server_addresses.push(server.address);
                signature.push(format!(
                    "{}/{}",
                    spec.interface_name,
                    SocketAddr::new(server.address, server.port)
                ));
            }
            scopes.push(Arc::new(ResolvedScope {
                spec,
                current_server: AtomicU32::new(0),
            }));
        }
        signature.extend(search_domains.iter().cloned());
        Self {
            scopes,
            server_addresses,
            search_domains,
            signature,
        }
    }

    pub(crate) fn specifications(&self) -> Vec<ResolvedScopeSpec> {
        self.scopes.iter().map(|scope| scope.spec.clone()).collect()
    }

    /// resolvedServerSet.selectScopes: only scopes at the
    /// best match level are queried, in scope order.
    pub(crate) fn select_scopes(&self, name: &str) -> Vec<Arc<ResolvedScope>> {
        let mut best = RESOLVED_SCOPE_NO_MATCH;
        let mut selected: Vec<Arc<ResolvedScope>> = Vec::new();
        for scope in &self.scopes {
            let level = resolved_scope_match(&scope.spec, name);
            if level == RESOLVED_SCOPE_NO_MATCH || level < best {
                continue;
            }
            if level > best {
                best = level;
                selected.clear();
            }
            selected.push(scope.clone());
        }
        selected
    }
}

/// resolvedScope.match (dns_scope_good_domain levels): a
/// routing/search domain match yields its label count;
/// otherwise default-route scopes are maybe (or last
/// resort for the fallback scope), the rest no-match.
pub(crate) fn resolved_scope_match(spec: &ResolvedScopeSpec, name: &str) -> i32 {
    let canonical = canonical_name(name);
    let mut best_labels: i32 = -1;
    for domain in &spec.domains {
        let domain = canonical_name(domain);
        if domain.is_empty() {
            // IsSubDomain(".", name) is always true and
            // CountLabel(".") is 0.
            best_labels = best_labels.max(0);
        } else if canonical == domain
            || canonical
                .strip_suffix(&domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
        {
            best_labels = best_labels.max(domain.matches('.').count() as i32 + 1);
        }
    }
    if best_labels >= 0 {
        return best_labels;
    }
    if !spec.default_route {
        return RESOLVED_SCOPE_NO_MATCH;
    }
    if spec.fallback {
        return RESOLVED_SCOPE_LAST_RESORT;
    }
    RESOLVED_SCOPE_MAYBE
}

/// acceptResolvedServerResponse: SERVFAIL moves the scope
/// to its next server.
pub(crate) fn accept_resolved_server_response(result: &Result<Message, CoreError>) -> bool {
    matches!(result, Ok(response) if response.rcode() != 2)
}

/// acceptResolvedScopeResponse: only NOERROR completes
/// the parallel scope exchange early.
pub(crate) fn accept_resolved_scope_response(result: &Result<Message, CoreError>) -> bool {
    matches!(result, Ok(response) if response.rcode() == 0)
}

pub(crate) fn resolved_server_port(port: u16, use_tls: bool) -> u16 {
    if port > 0 {
        port
    } else if use_tls {
        853
    } else {
        53
    }
}

/// Link properties the scope builder needs
/// (loadResolvedLinkScope).
#[derive(Debug, Clone)]
pub(crate) struct ResolvedLinkInfo {
    pub(crate) interface_name: String,
    pub(crate) scopes_mask: u64,
    pub(crate) dns_over_tls_mode: String,
    pub(crate) default_route: bool,
}

fn dbus_dict(value: &DbusValue) -> Vec<(String, DbusValue)> {
    let DbusValue::Array(entries) = value else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| {
            let DbusValue::DictEntry(key, value) = entry else {
                return None;
            };
            let DbusValue::Str(key) = &**key else {
                return None;
            };
            let DbusValue::Variant(_, value) = &**value else {
                return None;
            };
            Some((key.clone(), (**value).clone()))
        })
        .collect()
}

fn dbus_property<'a>(properties: &'a [(String, DbusValue)], name: &str) -> Option<&'a DbusValue> {
    properties
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn dbus_string(value: Option<&DbusValue>) -> String {
    match value {
        Some(DbusValue::Str(text)) => text.clone(),
        _ => String::new(),
    }
}

struct ManagerServer {
    interface_index: i32,
    address: Vec<u8>,
    port: u16,
    server_name: String,
}

/// loadResolvedManagerServers: the Ex property wins when
/// present, even when empty.
fn load_manager_servers(
    properties: &[(String, DbusValue)],
    name: &str,
) -> Result<Vec<ManagerServer>, CoreError> {
    if let Some(value) = dbus_property(properties, &format!("{name}Ex")) {
        let DbusValue::Array(items) = value else {
            return Err(msg(format!("parse resolved property {name}Ex")));
        };
        let mut servers = Vec::new();
        for item in items {
            let DbusValue::Struct(fields) = item else {
                return Err(msg(format!("parse resolved property {name}Ex")));
            };
            // DNSEx is a(iayqs): interface, address, port,
            // name (family is implicit in the address).
            let (
                Some(DbusValue::Int32(index)),
                Some(address),
                Some(DbusValue::Uint16(port)),
                Some(DbusValue::Str(server_name)),
            ) = (fields.first(), fields.get(1), fields.get(2), fields.get(3))
            else {
                return Err(msg(format!("parse resolved property {name}Ex")));
            };
            servers.push(ManagerServer {
                interface_index: *index,
                address: dbus_byte_array(address),
                port: *port,
                server_name: server_name.clone(),
            });
        }
        return Ok(servers);
    }
    let Some(value) = dbus_property(properties, name) else {
        return Ok(Vec::new());
    };
    let DbusValue::Array(items) = value else {
        return Err(msg(format!("parse resolved property {name}")));
    };
    let mut servers = Vec::new();
    for item in items {
        let DbusValue::Struct(fields) = item else {
            return Err(msg(format!("parse resolved property {name}")));
        };
        let (Some(DbusValue::Int32(index)), Some(DbusValue::Int32(_family)), Some(address)) =
            (fields.first(), fields.get(1), fields.get(2))
        else {
            return Err(msg(format!("parse resolved property {name}")));
        };
        servers.push(ManagerServer {
            interface_index: *index,
            address: dbus_byte_array(address),
            port: 0,
            server_name: String::new(),
        });
    }
    Ok(servers)
}

fn dbus_byte_array(value: &DbusValue) -> Vec<u8> {
    match value {
        DbusValue::Array(items) => items
            .iter()
            .filter_map(|item| match item {
                DbusValue::Byte(byte) => Some(*byte),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// buildResolvedServerSpecification: unparseable addresses
/// are dropped; link-local IPv6 gains the interface zone.
fn build_server_spec(interface_name: &str, server: &ManagerServer) -> Option<ResolvedServerSpec> {
    let address: IpAddr = match server.address.len() {
        4 => IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(server.address.as_slice()).ok()?,
        )),
        16 => IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(server.address.as_slice()).ok()?,
        )),
        _ => return None,
    };
    let zone = match address {
        IpAddr::V6(ip) if ip.is_unicast_link_local() => interface_name.to_string(),
        _ => String::new(),
    };
    Some(ResolvedServerSpec {
        address,
        zone,
        port: server.port,
        server_name: server.server_name.clone(),
    })
}

/// checkResolved scope assembly from Manager properties.
/// `link_info` resolves a link index to its properties;
/// None drops the link scope (unknown interface, own TUN
/// interface, or no unicast DNS scope), like
/// loadResolvedLinkScope returning not-loaded.
pub(crate) fn resolved_scope_specs(
    properties: &[(String, DbusValue)],
    default_interface: &str,
    link_info: &dyn Fn(i32) -> Option<ResolvedLinkInfo>,
) -> Result<Vec<ResolvedScopeSpec>, CoreError> {
    let servers = load_manager_servers(properties, "DNS")?;
    let mut domains: Vec<(i32, String, bool)> = Vec::new();
    if let Some(value) = dbus_property(properties, "Domains") {
        let DbusValue::Array(items) = value else {
            return Err(msg("parse resolved property Domains"));
        };
        for item in items {
            let DbusValue::Struct(fields) = item else {
                return Err(msg("parse resolved property Domains"));
            };
            let (
                Some(DbusValue::Int32(index)),
                Some(DbusValue::Str(domain)),
                Some(DbusValue::Bool(routing_only)),
            ) = (fields.first(), fields.get(1), fields.get(2))
            else {
                return Err(msg("parse resolved property Domains"));
            };
            domains.push((*index, domain.clone(), *routing_only));
        }
    }
    let mut global = ResolvedScopeSpec {
        interface_name: default_interface.to_string(),
        dns_over_tls_mode: dbus_string(dbus_property(properties, "DNSOverTLS")),
        domains: Vec::new(),
        search: Vec::new(),
        default_route: true,
        fallback: false,
        servers: Vec::new(),
    };
    let mut links: Vec<ResolvedScopeSpec> = Vec::new();
    let mut link_indexes: HashMap<i32, Option<usize>> = HashMap::new();
    for server in &servers {
        if server.interface_index == 0 {
            if let Some(spec) = build_server_spec(&global.interface_name, server) {
                global.servers.push(spec);
            }
            continue;
        }
        let scope_index = match link_indexes.get(&server.interface_index) {
            Some(index) => *index,
            None => {
                let index = link_info(server.interface_index)
                    .filter(|info| info.scopes_mask & RESOLVED_SCOPES_MASK_DNS != 0)
                    .map(|info| {
                        links.push(ResolvedScopeSpec {
                            interface_name: info.interface_name,
                            dns_over_tls_mode: info.dns_over_tls_mode,
                            domains: Vec::new(),
                            search: Vec::new(),
                            default_route: info.default_route,
                            fallback: false,
                            servers: Vec::new(),
                        });
                        links.len() - 1
                    });
                link_indexes.insert(server.interface_index, index);
                index
            }
        };
        let Some(scope_index) = scope_index else {
            continue;
        };
        let interface_name = links[scope_index].interface_name.clone();
        if let Some(spec) = build_server_spec(&interface_name, server) {
            links[scope_index].servers.push(spec);
        }
    }
    for (index, domain, routing_only) in domains {
        let domain_name = fqdn(&domain);
        let scope = if index == 0 {
            &mut global
        } else {
            let Some(Some(scope_index)) = link_indexes.get(&index) else {
                continue;
            };
            &mut links[*scope_index]
        };
        scope.domains.push(domain_name.clone());
        if !routing_only && domain_name != "." {
            scope.search.push(domain_name);
        }
    }
    if global.servers.is_empty()
        && !links
            .iter()
            .any(|link| link.default_route && !link.servers.is_empty())
    {
        for server in load_manager_servers(properties, "FallbackDNS")? {
            if let Some(spec) = build_server_spec(&global.interface_name, &server) {
                global.servers.push(spec);
            }
        }
        global.fallback = true;
    }
    let specs: Vec<ResolvedScopeSpec> = std::iter::once(global)
        .chain(links)
        .filter(|spec| !spec.servers.is_empty())
        .collect();
    if specs.is_empty() {
        return Err(msg("no DNS servers configured"));
    }
    Ok(specs)
}

/// Cached resolved-client state in DnsState.
#[derive(Default)]
pub(crate) struct ResolvedClientState {
    /// None until the first load attempt decides whether
    /// the system bus is reachable at all (official
    /// NewResolvedResolver failure leaves resolved nil and
    /// the local transport on the raw stub path).
    pub(crate) bus_available: Option<bool>,
    pub(crate) checked: Option<Instant>,
    pub(crate) server_set: Option<Arc<ResolvedServerSet>>,
    /// Test seam: a prebuilt scope set, bypassing D-Bus.
    #[cfg(test)]
    pub(crate) seeded: bool,
}

// ---- system bus client (godbus ConnectSystemBus) ----

#[cfg(unix)]
pub(crate) struct DbusClient {
    stream: tokio::net::UnixStream,
    buffer: Vec<u8>,
    serial: u32,
}

#[cfg(not(unix))]
pub(crate) struct DbusClient;

#[cfg(not(unix))]
impl DbusClient {
    pub(crate) async fn connect_system_bus() -> Result<Self, CoreError> {
        Err(msg("system bus is only supported on unix"))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call(
        &mut self,
        _path: &str,
        _interface: &str,
        _member: &str,
        _destination: &str,
        _signature: &str,
        _body: &[DbusValue],
        _no_auto_start: bool,
    ) -> Result<DbusMessage, CoreError> {
        Err(msg("system bus is only supported on unix"))
    }
}

#[cfg(unix)]
impl DbusClient {
    pub(crate) async fn connect_system_bus() -> Result<Self, CoreError> {
        let address = std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
            .unwrap_or_else(|_| "unix:path=/var/run/dbus/system_bus_socket".into());
        let mut last_error = msg(format!("unsupported system bus address: {address}"));
        for part in address.split(';') {
            let stream = if let Some(path) = part.strip_prefix("unix:path=") {
                tokio::net::UnixStream::connect(path).await
            } else if let Some(name) = part.strip_prefix("unix:abstract=") {
                connect_abstract(name).await
            } else {
                continue;
            };
            match stream {
                Ok(stream) => {
                    let mut client = Self {
                        stream,
                        buffer: Vec::new(),
                        serial: 0,
                    };
                    client.authenticate().await?;
                    client.hello().await?;
                    return Ok(client);
                }
                Err(error) => last_error = msg(format!("connect system bus: {error}")),
            }
        }
        Err(last_error)
    }

    async fn authenticate(&mut self) -> Result<(), CoreError> {
        // AUTH EXTERNAL with the effective uid, hex-encoded.
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let uid_hex: String = uid
            .to_string()
            .bytes()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.stream
            .write_all(format!("\0AUTH EXTERNAL {uid_hex}\r\n").as_bytes())
            .await
            .map_err(|error| msg(format!("dbus auth: {error}")))?;
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let count = tokio::time::timeout(Duration::from_secs(10), self.stream.read(&mut byte))
                .await
                .map_err(|_| msg("dbus auth: timeout"))?
                .map_err(|error| msg(format!("dbus auth: {error}")))?;
            if count == 0 {
                return Err(msg("dbus auth: connection closed"));
            }
            line.push(byte[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
            if line.len() > 4096 {
                return Err(msg("dbus auth: response too long"));
            }
        }
        let line_text = String::from_utf8_lossy(&line).into_owned();
        if !line_text.starts_with("OK ") {
            return Err(msg(format!("dbus auth rejected: {}", line_text.trim())));
        }
        self.stream
            .write_all(b"BEGIN\r\n")
            .await
            .map_err(|error| msg(format!("dbus begin: {error}")))
    }

    async fn hello(&mut self) -> Result<(), CoreError> {
        self.call(
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            "org.freedesktop.DBus",
            "",
            &[],
            false,
        )
        .await
        .map(|_| ())
    }

    /// One method call, waiting for its reply and skipping
    /// signals/other messages (godbus CallWithContext).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call(
        &mut self,
        path: &str,
        interface: &str,
        member: &str,
        destination: &str,
        signature: &str,
        body: &[DbusValue],
        no_auto_start: bool,
    ) -> Result<DbusMessage, CoreError> {
        self.serial += 1;
        let serial = self.serial;
        let flags = if no_auto_start { 0x2 } else { 0 };
        let encoded = dbus_encode_message_with_flags(
            1,
            flags,
            serial,
            &[
                (1, "o", DbusValue::ObjectPath(path.to_string())),
                (2, "s", DbusValue::Str(interface.to_string())),
                (3, "s", DbusValue::Str(member.to_string())),
                (6, "s", DbusValue::Str(destination.to_string())),
            ],
            signature,
            body,
        );
        self.stream
            .write_all(&encoded)
            .await
            .map_err(|error| msg(format!("dbus call {member}: {error}")))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(result) = dbus_decode_message(&self.buffer) {
                let (message, consumed) = result.map_err(msg)?;
                self.buffer.drain(..consumed);
                if message.reply_serial != serial {
                    continue;
                }
                if message.message_type == 3 {
                    let detail = match message.body.first() {
                        Some(DbusValue::Str(text)) => text.clone(),
                        _ => String::new(),
                    };
                    return Err(msg(if detail.is_empty() {
                        message.error_name.clone()
                    } else {
                        format!("{}: {detail}", message.error_name)
                    }));
                }
                return Ok(message);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(msg(format!("dbus call {member}: timeout")));
            }
            let mut chunk = [0u8; 8192];
            let count = tokio::time::timeout(remaining, self.stream.read(&mut chunk))
                .await
                .map_err(|_| msg(format!("dbus call {member}: timeout")))?
                .map_err(|error| msg(format!("dbus call {member}: {error}")))?;
            if count == 0 {
                return Err(msg(format!("dbus call {member}: connection closed")));
            }
            self.buffer.extend_from_slice(&chunk[..count]);
        }
    }
}

#[cfg(target_os = "linux")]
async fn connect_abstract(name: &str) -> std::io::Result<tokio::net::UnixStream> {
    use std::os::unix::net::UnixStream as StdUnixStream;
    let address =
        <std::os::unix::net::SocketAddr as std::os::linux::net::SocketAddrExt>::from_abstract_name(
            name.as_bytes(),
        )?;
    let stream = StdUnixStream::connect_addr(&address)?;
    stream.set_nonblocking(true)?;
    tokio::net::UnixStream::from_std(stream)
}

#[cfg(not(target_os = "linux"))]
async fn connect_abstract(_name: &str) -> std::io::Result<tokio::net::UnixStream> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "abstract unix sockets are linux-only",
    ))
}

impl Engine {
    /// Load (or refresh) the resolved scope set over the
    /// system bus (checkResolved + createResolvedServerSet).
    /// Ok(None) means the bus itself is unreachable, which
    /// official treats as "no resolved resolver" and falls
    /// back to the raw resolv.conf exchange; a reachable
    /// bus without resolve1 (or without servers) errors,
    /// like ExchangeAsync on a nil server set.
    pub(crate) async fn load_resolved_server_set(
        self: &Arc<Self>,
        force: bool,
    ) -> Result<Option<Arc<ResolvedServerSet>>, CoreError> {
        {
            let state = self.dns.dns_state.resolved_client.lock().unwrap();
            if !force {
                if let Some(set) = &state.server_set {
                    return Ok(Some(set.clone()));
                }
                if state.bus_available == Some(false)
                    && state
                        .checked
                        .is_some_and(|checked| checked.elapsed() < Duration::from_secs(5))
                {
                    return Ok(None);
                }
            }
            #[cfg(test)]
            if state.seeded {
                return Ok(state.server_set.clone());
            }
        }
        let default_interface = platform::default_interface().name;
        let default_interface = if default_interface.is_empty() {
            default_route_interface().unwrap_or_default()
        } else {
            default_interface
        };
        if default_interface.is_empty() {
            // NewResolvedResolver: no interface monitor /
            // checkResolved: missing default interface. The
            // bus probe below still decides availability
            // like official Start; without a default
            // interface the load itself errors.
            let mut state = self.dns.dns_state.resolved_client.lock().unwrap();
            state.checked = Some(Instant::now());
            if state.bus_available.is_none() {
                state.bus_available = Some(false);
                return Ok(None);
            }
            return Err(msg("missing default interface"));
        }
        let mut client = match DbusClient::connect_system_bus().await {
            Ok(client) => client,
            Err(error) => {
                let mut state = self.dns.dns_state.resolved_client.lock().unwrap();
                state.checked = Some(Instant::now());
                if state.bus_available == Some(true) {
                    // The bus was there before: official
                    // keeps the resolver and errors.
                    return Err(error);
                }
                state.bus_available = Some(false);
                return Ok(None);
            }
        };
        {
            let mut state = self.dns.dns_state.resolved_client.lock().unwrap();
            state.bus_available = Some(true);
            state.checked = Some(Instant::now());
        }
        // Peer.Ping with NoAutoStart: a missing resolve1
        // owner errors instead of activating the service.
        client
            .call(
                "/org/freedesktop/resolve1",
                "org.freedesktop.DBus.Peer",
                "Ping",
                "org.freedesktop.resolve1",
                "",
                &[],
                true,
            )
            .await?;
        let manager = client
            .call(
                "/org/freedesktop/resolve1",
                "org.freedesktop.DBus.Properties",
                "GetAll",
                "org.freedesktop.resolve1",
                "s",
                &[DbusValue::Str("org.freedesktop.resolve1.Manager".into())],
                true,
            )
            .await
            .map_err(|error| {
                msg(format!(
                    "load org.freedesktop.resolve1.Manager properties: {error}"
                ))
            })?;
        let properties = manager.body.first().map(dbus_dict).unwrap_or_default();
        // Link properties are fetched on demand per index;
        // collect them first because the scope builder is
        // synchronous.
        let mut link_infos: HashMap<i32, Option<ResolvedLinkInfo>> = HashMap::new();
        for server in load_manager_servers(&properties, "DNS")? {
            let index = server.interface_index;
            if index == 0 || link_infos.contains_key(&index) {
                continue;
            }
            let info = self.load_resolved_link_info(&mut client, index).await?;
            link_infos.insert(index, info);
        }
        let specs = resolved_scope_specs(&properties, &default_interface, &|index| {
            link_infos.get(&index).cloned().flatten()
        })?;
        let mut state = self.dns.dns_state.resolved_client.lock().unwrap();
        if let Some(current) = &state.server_set {
            if current.specifications() == specs {
                return Ok(Some(current.clone()));
            }
        }
        let set = Arc::new(ResolvedServerSet::from_specs(specs));
        state.server_set = Some(set.clone());
        Ok(Some(set))
    }

    async fn load_resolved_link_info(
        self: &Arc<Self>,
        client: &mut DbusClient,
        index: i32,
    ) -> Result<Option<ResolvedLinkInfo>, CoreError> {
        // loadResolvedLinkScope: unknown interface or one
        // of our own TUN interfaces drops the link.
        let Some(interface_name) = interface_name_by_index(index) else {
            return Ok(None);
        };
        if self.my_interface_names().contains(&interface_name) {
            return Ok(None);
        }
        let link = client
            .call(
                "/org/freedesktop/resolve1",
                "org.freedesktop.resolve1.Manager",
                "GetLink",
                "org.freedesktop.resolve1",
                "i",
                &[DbusValue::Int32(index)],
                true,
            )
            .await?;
        let Some(DbusValue::ObjectPath(link_path)) = link.body.first() else {
            return Err(msg("parse resolved link path"));
        };
        let link_path = link_path.clone();
        let properties = client
            .call(
                &link_path,
                "org.freedesktop.DBus.Properties",
                "GetAll",
                "org.freedesktop.resolve1",
                "s",
                &[DbusValue::Str("org.freedesktop.resolve1.Link".into())],
                true,
            )
            .await
            .map_err(|error| {
                msg(format!(
                    "load org.freedesktop.resolve1.Link properties: {error}"
                ))
            })?;
        let properties = properties.body.first().map(dbus_dict).unwrap_or_default();
        let scopes_mask = match dbus_property(&properties, "ScopesMask") {
            Some(DbusValue::Uint64(mask)) => *mask,
            _ => 0,
        };
        if scopes_mask & RESOLVED_SCOPES_MASK_DNS == 0 {
            return Ok(None);
        }
        Ok(Some(ResolvedLinkInfo {
            interface_name,
            scopes_mask,
            dns_over_tls_mode: dbus_string(dbus_property(&properties, "DNSOverTLS")),
            default_route: matches!(
                dbus_property(&properties, "DefaultRoute"),
                Some(DbusValue::Bool(true))
            ),
        }))
    }

    /// TUN interface names from the config
    /// (interfaceMonitor.MyInterfaces stand-in).
    pub(crate) fn my_interface_names(&self) -> Vec<String> {
        self.options
            .inbounds
            .iter()
            .filter_map(|inbound| match &inbound.kind {
                option::InboundKind::Tun(tun) => tun.interface_name.clone(),
                _ => None,
            })
            .collect()
    }

    /// DBusResolvedResolver.ExchangeAsync: parallel scopes
    /// at the best match level, first NOERROR wins; on
    /// failure the scope set refreshes once and a changed
    /// set retries the exchange.
    pub(crate) async fn exchange_local_resolved(
        self: &Arc<Self>,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Option<Message>, CoreError> {
        let Some(set) = self.load_resolved_server_set(false).await? else {
            return Ok(None);
        };
        match self.exchange_resolved_scopes(&set, query, ctx).await {
            Ok(response) => Ok(Some(response)),
            Err(error) => {
                let refreshed = self.load_resolved_server_set(true).await?;
                match refreshed {
                    Some(new_set) if !Arc::ptr_eq(&new_set, &set) => self
                        .exchange_resolved_scopes(&new_set, query, ctx)
                        .await
                        .map(Some),
                    _ => Err(error),
                }
            }
        }
    }

    async fn exchange_resolved_scopes(
        self: &Arc<Self>,
        set: &Arc<ResolvedServerSet>,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let scopes = set.select_scopes(&query.questions[0].name);
        if scopes.is_empty() {
            return Err(msg(
                "no appropriate name servers or networks for name found",
            ));
        }
        if scopes.len() == 1 {
            return self.exchange_resolved_scope(&scopes[0], query, ctx).await;
        }
        // ExchangeParallel: first accepted (NOERROR)
        // response wins and cancels the rest; otherwise the
        // first non-error response in scope order, else
        // the combined errors.
        let deadline = tokio::time::Instant::now() + self.ctx_remaining(ctx);
        let mut tasks = Vec::new();
        for (index, scope) in scopes.iter().enumerate() {
            let engine = self.clone();
            let scope = scope.clone();
            let query = query.clone();
            let mut owned = OwnedQueryCtx::from_ctx(ctx);
            owned.deadline = Some(deadline);
            tasks.push((
                index,
                runtime::spawn_scoped(async move {
                    let scope_ctx = owned.query_ctx();
                    engine
                        .exchange_resolved_scope(&scope, &query, &scope_ctx)
                        .await
                }),
            ));
        }
        let mut results: Vec<Option<Result<Message, CoreError>>> =
            (0..tasks.len()).map(|_| None).collect();
        let mut pending = tasks.len();
        while pending > 0 {
            let mut progressed = false;
            for (index, task) in tasks.iter_mut() {
                if results[*index].is_some() || !task.is_finished() {
                    continue;
                }
                progressed = true;
                pending -= 1;
                let result = match task.await {
                    Ok(result) => result,
                    Err(error) => Err(msg(format!("resolved scope task failed: {error}"))),
                };
                if accept_resolved_scope_response(&result) {
                    for (_, other) in tasks.iter() {
                        other.abort();
                    }
                    return result;
                }
                results[*index] = Some(result);
            }
            if pending > 0 && !progressed {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        let mut errors = Vec::new();
        for result in results.into_iter().flatten() {
            match result {
                Ok(response) => return Ok(response),
                Err(error) => errors.push(error.to_string()),
            }
        }
        Err(msg(errors.join("; ")))
    }

    /// resolvedScope.exchange: servers sequentially from
    /// the scope's current server, SERVFAIL/timeout
    /// advances the current server for later queries.
    async fn exchange_resolved_scope(
        self: &Arc<Self>,
        scope: &Arc<ResolvedScope>,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let count = scope.spec.servers.len();
        let current = scope.current_server.load(Ordering::Relaxed) as usize;
        let mut last: Option<Result<Message, CoreError>> = None;
        for offset in 0..count {
            let index = (current + offset) % count;
            let server = &scope.spec.servers[index];
            let result = self
                .exchange_resolved_server(scope, server, query, ctx)
                .await;
            if accept_resolved_server_response(&result) {
                return result;
            }
            if !self.ctx_remaining(ctx).is_zero() {
                let _ = scope.current_server.compare_exchange(
                    index as u32,
                    ((index + 1) % count) as u32,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
            last = Some(result);
        }
        last.unwrap_or_else(|| {
            Err(msg(
                "no appropriate name servers or networks for name found",
            ))
        })
    }

    /// resolvedServer.exchange: DNSOverTLS yes is DoT
    /// only, opportunistic is DoT with plain fallback on
    /// error, anything else is plain UDP. Each transport
    /// gets the 5s resolved server timeout.
    async fn exchange_resolved_server(
        self: &Arc<Self>,
        scope: &Arc<ResolvedScope>,
        server: &ResolvedServerSpec,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        match scope.spec.dns_over_tls_mode.as_str() {
            "yes" => {
                self.exchange_resolved_transport(scope, server, true, query, ctx)
                    .await
            }
            "opportunistic" => {
                match self
                    .exchange_resolved_transport(scope, server, true, query, ctx)
                    .await
                {
                    Ok(response) => Ok(response),
                    Err(_) => {
                        self.exchange_resolved_transport(scope, server, false, query, ctx)
                            .await
                    }
                }
            }
            _ => {
                self.exchange_resolved_transport(scope, server, false, query, ctx)
                    .await
            }
        }
    }

    async fn exchange_resolved_transport(
        self: &Arc<Self>,
        scope: &Arc<ResolvedScope>,
        server: &ResolvedServerSpec,
        use_tls: bool,
        query: &Message,
        ctx: &QueryCtx<'_>,
    ) -> Result<Message, CoreError> {
        let timeout = RESOLVED_SERVER_TIMEOUT.min(self.ctx_remaining(ctx));
        if timeout.is_zero() {
            return Err(msg("dns: exchange timeout"));
        }
        let dialer = common::DialerOptions {
            bind_interface: Some(scope.spec.interface_name.clone()),
            udp_fragment_default: true,
            ..Default::default()
        };
        let port = resolved_server_port(server.port, use_tls);
        if use_tls {
            let server_name = if server.server_name.is_empty() {
                server.address.to_string()
            } else {
                server.server_name.clone()
            };
            let remote = RemoteDns {
                server: server.address.to_string(),
                server_port: Some(port),
                detour: None,
                domain_resolver: None,
                tls: Some(option::TlsOptions {
                    enabled: true,
                    server_name: Some(server_name),
                    ..Default::default()
                }),
                dialer,
            };
            let stream = tokio::time::timeout(timeout, self.dial_remote(&remote, 853, ctx))
                .await
                .map_err(|_| msg("dns: tls dial timeout"))??;
            let (mut tls, _alpn) =
                tokio::time::timeout(timeout, self.dns_tls_connect(stream, &remote, &[]))
                    .await
                    .map_err(|_| msg("dns: tls handshake timeout"))??;
            return tcp_exchange(&mut tls, query, timeout).await;
        }
        let addr = SocketAddr::new(server.address, port);
        // Link-local IPv6 servers dial with the interface
        // zone; the bind_interface dialer option carries
        // the same scope for the socket.
        let result = net::with_dialer_options(dialer, udp_exchange(addr, query, timeout)).await;
        match result {
            // UDPRaw truncation retry over TCP
            // (dns/transport/udp.go).
            Ok(response) if response.flags & 0x0200 != 0 => {
                let remote = RemoteDns {
                    server: server.address.to_string(),
                    server_port: Some(port),
                    detour: None,
                    domain_resolver: None,
                    tls: None,
                    dialer: common::DialerOptions {
                        bind_interface: Some(scope.spec.interface_name.clone()),
                        udp_fragment_default: true,
                        ..Default::default()
                    },
                };
                let mut stream = tokio::time::timeout(timeout, self.dial_remote(&remote, 53, ctx))
                    .await
                    .map_err(|_| msg("dns: tcp dial timeout"))??;
                tcp_exchange(&mut stream, query, timeout).await
            }
            other => other,
        }
    }
}

impl Engine {
    /// local.go ServerAddresses: resolved scope servers
    /// when systemd-resolved serves the transport, else
    /// the resolv.conf servers.
    #[allow(dead_code)] // configuration surface; rule meta wiring pending
    pub(crate) fn local_server_addresses(&self, prefer_go: bool) -> Vec<IpAddr> {
        let config = self.dns.dns_state.resolv_config();
        if !prefer_go && config.systemd_resolved {
            if let Some(set) = &self
                .dns
                .dns_state
                .resolved_client
                .lock()
                .unwrap()
                .server_set
            {
                return set.server_addresses.clone();
            }
        }
        config.servers.iter().map(|server| server.ip()).collect()
    }

    /// local.go SearchDomains: resolved scope search
    /// domains when systemd-resolved serves the transport,
    /// else the resolv.conf search list.
    #[allow(dead_code)] // configuration surface; rule meta wiring pending
    pub(crate) fn local_search_domains(&self, prefer_go: bool) -> Vec<String> {
        let config = self.dns.dns_state.resolv_config();
        if !prefer_go && config.systemd_resolved {
            if let Some(set) = &self
                .dns
                .dns_state
                .resolved_client
                .lock()
                .unwrap()
                .server_set
            {
                return set.search_domains.clone();
            }
        }
        config.search.clone()
    }
}
