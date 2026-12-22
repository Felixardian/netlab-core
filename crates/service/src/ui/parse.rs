//! Readers of the forms in which proxy nodes are passed around:
//! lists of share links, plain or in base64, Clash and ClashMeta
//! documents, SIP008, wg-quick files and the outbounds of sing-box.
//! Only nodes are read; whatever else a document holds is left
//! behind. Reference: SBR `experimental/libbox/ui_nodes_parse.go`.

use super::clash::{clash_proxies, clash_yaml};
use super::link::*;
use super::scheme::*;
use super::{
    construct_refusals, decode, decode_object, detour_cycle, dial_detours, encode, err, node_kind,
    node_problem, node_registered, Object, UiError, UiResult, Value,
};
use std::collections::{HashMap, HashSet};

/// What a text was read as.
#[derive(Default)]
pub(crate) struct Parsed {
    pub format: String,
    pub nodes: Vec<Object>,
    pub skipped: Vec<Value>,
    pub hint: String,
}

// The hints a result can carry.
/// The document is a whole configuration, of which only the nodes
/// were read.
const HINT_CONFIG: &str = "config";
/// The nodes of the document are kept by providers, not fetched.
pub(crate) const HINT_PROVIDERS: &str = "providers";

impl Parsed {
    /// Records a node that is left out. The reason never quotes the node.
    pub(crate) fn skip(&mut self, name: &str, reason: UiError) {
        let mut entry = Object::of(vec![
            ("name", Value::Str(name.to_string())),
            ("reason", Value::Str(reason.message)),
        ]);
        if reason.unsupported {
            entry.set("unsupported", Value::Bool(true));
        }
        self.skipped.push(Value::Object(entry));
    }
}

/// Reads share links, one to a line. A line may be a message that
/// quotes a link, and a line without one is passed over. Nothing is
/// returned for a text without any link.
fn parse_links(content: &str) -> Option<Parsed> {
    let mut parsed: Option<Parsed> = None;
    for line in content.split('\n') {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some(start) = link_start(line) else {
            continue;
        };
        let mut text = &line[start..];
        // A name may hold spaces; a link without a name ends at the
        // first one.
        if !text.contains('#') {
            text = text.split(' ').next().unwrap_or(text);
            text = text.split('\t').next().unwrap_or(text);
        }
        let parsed = parsed.get_or_insert_with(|| Parsed {
            format: "links".to_string(),
            ..Parsed::default()
        });
        match link_parse(text) {
            Ok(node) => parsed.nodes.push(node),
            Err(error) => {
                let mut name = String::new();
                if let Some(link) = split_link(text) {
                    name = link.name.clone();
                    // v2rayN VMess names come from the inner JSON,
                    // even if an outer fragment exists. A blank ps
                    // remains an unnamed refusal.
                    if link.scheme == "vmess" {
                        if let Some(decoded) = base64_text(&link.body) {
                            if decoded.trim_start().starts_with('{') {
                                name = decode_object(&decoded)
                                    .map(|fields| fields.scalar("ps"))
                                    .unwrap_or_default();
                            }
                        }
                    }
                }
                parsed.skip(&name, error);
            }
        }
    }
    parsed
}

/// Reads a Shadowsocks server as SIP008 and the configuration file
/// of the Shadowsocks clients write it.
fn server_node(server: &Object) -> UiResult<Object> {
    let mut name = server.scalar("remarks");
    if name.is_empty() {
        name = server.scalar("name");
    }
    let link = Link {
        name,
        host: server.scalar("server"),
        port: server.scalar("server_port"),
        ..Link::default()
    };
    let mut node = link_node(&link, "shadowsocks", 0)?;
    node.set("method", Value::Str(server.scalar("method").to_lowercase()));
    node.set("password", Value::Str(server.scalar("password")));
    shadowsocks_plugin(
        &mut node,
        &server.scalar("plugin"),
        &server.scalar("plugin_opts"),
    )?;
    Ok(node)
}

const FORMAT_BOX: &str = "sing-box";
pub(crate) const FORMAT_SIP008: &str = "sip008";

impl Parsed {
    /// Reads an object that stands for one node, an outbound or
    /// endpoint of sing-box or a Shadowsocks server, and returns
    /// which of the two it was, or nothing for neither.
    pub(crate) fn entry(&mut self, item: &Value) -> &'static str {
        let Value::Object(entry) = item else {
            return "";
        };
        let node_type = match entry.get("type") {
            Some(Value::Str(text)) => text.clone(),
            _ => {
                if entry.get("server").is_none() || entry.get("method").is_none() {
                    return "";
                }
                match server_node(entry) {
                    Ok(node) => self.nodes.push(node),
                    Err(error) => self.skip(&entry.scalar("remarks"), error),
                }
                return FORMAT_SIP008;
            }
        };
        if !node_kind(&node_type).0 {
            // A group or a way out that is not a server is not a
            // node, and is passed over without a word.
            if !node_registered(&node_type) {
                self.skip(
                    entry.text("tag"),
                    UiError::new("this protocol is not supported by this core"),
                );
            }
            return FORMAT_BOX;
        }
        let mut node = entry.retagged(entry.text("tag"));
        if node.text("tag").is_empty() {
            let mut name = node.text("type").to_string();
            let server = node.scalar("server");
            if !server.is_empty() {
                name = server.clone();
                let port = node.scalar("server_port");
                if !port.is_empty() {
                    // net.JoinHostPort with a textual port.
                    name = if server.contains(':') {
                        format!("[{server}]:{port}")
                    } else {
                        format!("{server}:{port}")
                    };
                }
            }
            node.set("tag", Value::Str(name));
        }
        // The resolver is a DNS server of the document the node came
        // from. The configuration that uses the node names its own.
        node.remove("domain_resolver");
        if let Some(Value::Object(transport)) = node.get_mut("transport") {
            if transport.text("type") == "xhttp" {
                if let Some(Value::Object(download)) = transport.get_mut("download_settings") {
                    download.remove("domain_resolver");
                }
            }
        }
        self.nodes.push(node);
        FORMAT_BOX
    }
}

/// The settings by which AmneziaWG alters what WireGuard sends.
const AMNEZIA_KEYS: &[&str] = &[
    "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4",
    "i5",
];

/// Reads a wg-quick file, an interface with its peers. Nothing is
/// returned for a text that is not one.
pub(crate) fn parse_wireguard(content: &str) -> Option<Parsed> {
    let mut device: Option<HashMap<String, String>> = None;
    let mut peers: Vec<HashMap<String, String>> = Vec::new();
    enum Section {
        None,
        Device,
        Peer(usize),
        Other,
    }
    let mut section = Section::None;
    for line in content.split('\n') {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') && line.len() >= 2 {
            section = match line[1..line.len() - 1].trim().to_lowercase().as_str() {
                "interface" => {
                    if device.is_some() {
                        return None;
                    }
                    device = Some(HashMap::new());
                    Section::Device
                }
                "peer" => {
                    peers.push(HashMap::new());
                    Section::Peer(peers.len() - 1)
                }
                _ => Section::Other,
            };
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let target = match &section {
            Section::Device => device.as_mut(),
            Section::Peer(index) => peers.get_mut(*index),
            _ => None,
        };
        let Some(target) = target else {
            continue;
        };
        // A setting that takes a list may be written more than once.
        let key = key.trim().to_lowercase();
        let mut value = value.trim().to_string();
        if let Some(earlier) = target.get(&key) {
            if !earlier.is_empty() {
                value = format!("{earlier},{value}");
            }
        }
        target.insert(key, value);
    }
    let device = device?;
    if device.get("privatekey").is_none_or(|key| key.is_empty()) || peers.is_empty() {
        return None;
    }
    let mut parsed = Parsed {
        format: "wireguard".to_string(),
        ..Parsed::default()
    };
    match wireguard_file(&device, &peers) {
        Ok(node) => parsed.nodes.push(node),
        Err(error) => parsed.skip("", error),
    }
    Some(parsed)
}

fn wireguard_file(
    device: &HashMap<String, String>,
    peers: &[HashMap<String, String>],
) -> UiResult<Object> {
    let get = |map: &HashMap<String, String>, key: &str| map.get(key).cloned().unwrap_or_default();
    for key in AMNEZIA_KEYS {
        if !get(device, key).is_empty() {
            return Err(UiError::unsupported(
                "AmneziaWG is not supported by this core",
            ));
        }
    }
    let mut node = Object::of(vec![("type", Value::from("wireguard"))]);
    let mut list = Vec::new();
    for values in peers {
        // A peer without an address is one that connects to this device.
        if get(values, "endpoint").is_empty() {
            return err("a peer of this WireGuard file has no endpoint");
        }
        let mut address = Link::default();
        address.set_address(&get(values, "endpoint"));
        let server = link_node(&address, "wireguard", 51820)?;
        if list.is_empty() {
            node.set("tag", server.get("tag").cloned().unwrap_or(Value::Null));
        }
        let mut peer = Object::of(vec![
            (
                "address",
                server.get("server").cloned().unwrap_or(Value::Null),
            ),
            (
                "port",
                server.get("server_port").cloned().unwrap_or(Value::Null),
            ),
        ]);
        wireguard_peer(
            &mut peer,
            &get(values, "publickey"),
            &get(values, "presharedkey"),
            &get(values, "allowedips"),
            &get(values, "persistentkeepalive"),
            &get(values, "reserved"),
        )?;
        list.push(Value::Object(peer));
    }
    put_digits(&mut node, "mtu", &get(device, "mtu"));
    let addresses = prefixes(&get(device, "address"));
    if !addresses.is_empty() {
        node.set("address", Value::List(addresses));
    }
    node.set(
        "private_key",
        Value::Str(wireguard_key(&get(device, "privatekey"))),
    );
    node.set("peers", Value::List(list));
    Ok(node)
}

/// Reads a JSON document. Nothing is returned for one that holds no
/// nodes in a known form.
pub(crate) fn parse_json(value: &Value) -> Option<Parsed> {
    let mut parsed = Parsed::default();
    fn each(parsed: &mut Parsed, list: &[Value], unknown: &str) {
        for item in list {
            let form = parsed.entry(item);
            if parsed.format.is_empty() {
                parsed.format = form.to_string();
            }
            if form.is_empty() && !unknown.is_empty() {
                let tag = match item {
                    Value::Object(entry) => entry.scalar("tag"),
                    _ => String::new(),
                };
                parsed.skip(&tag, UiError::new(unknown));
            }
        }
    }
    match value {
        Value::Object(root) => {
            let proxies = match root.get("proxies") {
                Some(Value::List(list)) => Some(list.clone()),
                _ => None,
            };
            if proxies.is_some() || root.object("proxy-providers").is_some() {
                parsed.format = "clash".to_string();
                clash_proxies(&proxies.unwrap_or_default(), &mut parsed);
                if let Some(providers) = root.object("proxy-providers") {
                    if !providers.entries.is_empty() {
                        parsed.hint = HINT_PROVIDERS.to_string();
                    }
                }
            } else if matches!(root.get("servers"), Some(Value::List(_)))
                && root.get("outbounds").is_none()
            {
                // SIP008. The servers of another kind of document
                // are not nodes.
                let servers = root.list("servers").to_vec();
                each(&mut parsed, &servers, "");
                if parsed.format != FORMAT_SIP008 {
                    return None;
                }
            } else if root.get("outbounds").is_some() || root.get("endpoints").is_some() {
                parsed.format = FORMAT_BOX.to_string();
                each(
                    &mut parsed,
                    root.list("outbounds"),
                    "an entry of the document is not an outbound of sing-box",
                );
                each(
                    &mut parsed,
                    root.list("endpoints"),
                    "an entry of the document is not an endpoint of sing-box",
                );
                for key in ["inbounds", "route", "dns"] {
                    if root.get(key).is_some() {
                        parsed.hint = HINT_CONFIG.to_string();
                    }
                }
            } else {
                each(&mut parsed, std::slice::from_ref(value), "");
            }
        }
        Value::List(list) => each(&mut parsed, list, ""),
        _ => each(&mut parsed, &[], ""),
    }
    if parsed.format.is_empty() {
        None
    } else {
        Some(parsed)
    }
}

/// Tells the form of a text and reads it. Nothing is returned for a
/// text in none of the forms.
pub(crate) fn parse_text(content: &str, decoded: bool) -> Option<Parsed> {
    let content = content
        .trim()
        .strip_prefix('\u{FEFF}')
        .unwrap_or(content.trim());
    let content = content.trim();
    if content.is_empty() {
        return None;
    }
    // A wg-quick file begins with a bracket too, and YAML may be
    // written in braces, so a text that is not JSON is tried as the
    // other forms.
    if matches!(content.chars().next(), Some('{' | '[' | '/')) {
        if let Ok(value) = decode(content) {
            return parse_json(&value);
        }
    }
    if content.contains("proxies") || content.contains("proxy-providers") {
        if let Some((proxies, providers)) = clash_yaml(content) {
            let mut parsed = Parsed {
                format: "clash".to_string(),
                ..Parsed::default()
            };
            clash_proxies(&proxies, &mut parsed);
            if providers {
                parsed.hint = HINT_PROVIDERS.to_string();
            }
            return Some(parsed);
        }
    }
    if let Some(parsed) = parse_links(content) {
        return Some(parsed);
    }
    if let Some(parsed) = parse_wireguard(content) {
        return Some(parsed);
    }
    // A subscription is often the base64 of what it would otherwise be.
    if !decoded {
        if let Some(text) = base64_text(content) {
            return parse_text(&text, true);
        }
    }
    None
}

impl Parsed {
    /// Leaves out what the core would not take: a node with options
    /// it does not read, a node it cannot construct, and a node that
    /// connects through one that is not among the others.
    fn check(&mut self) {
        let mut kept = Vec::new();
        for node in std::mem::take(&mut self.nodes) {
            match node_problem(&node) {
                Ok(_) => kept.push(node),
                Err(error) => self.skip(node.text("tag"), error),
            }
        }
        self.nodes = kept;
        let refused: HashMap<usize, String> = construct_refusals(&self.nodes).into_iter().collect();
        let mut kept = Vec::new();
        for (index, node) in std::mem::take(&mut self.nodes).into_iter().enumerate() {
            if let Some(reason) = refused.get(&index) {
                self.skip(node.text("tag"), UiError::new(reason.clone()));
            } else {
                kept.push(node);
            }
        }
        self.nodes = kept;
        let graph = Object::of(vec![(
            "outbounds",
            Value::List(self.nodes.iter().cloned().map(Value::Object).collect()),
        )]);
        let mut kept = Vec::new();
        for node in std::mem::take(&mut self.nodes) {
            if detour_cycle(&graph, node.text("tag")) {
                self.skip(
                    node.text("tag"),
                    UiError::new("this node has a cyclic detour"),
                );
            } else {
                kept.push(node);
            }
        }
        self.nodes = kept;
        // Leaving one node out may leave another without its detour.
        loop {
            let names: HashSet<String> = self
                .nodes
                .iter()
                .map(|node| node.text("tag").to_string())
                .collect();
            let mut changed = false;
            let mut kept = Vec::new();
            for node in std::mem::take(&mut self.nodes) {
                let missing = dial_detours(&node)
                    .iter()
                    .any(|detour| !names.contains(detour) || detour == node.text("tag"));
                if missing {
                    self.skip(
                        node.text("tag"),
                        UiError::new(
                            "this node connects through another that is not among the nodes read",
                        ),
                    );
                    changed = true;
                } else {
                    kept.push(node);
                }
            }
            self.nodes = kept;
            if !changed {
                break;
            }
        }
    }

    fn result(&self) -> String {
        let nodes: Vec<Value> = self.nodes.iter().cloned().map(Value::Object).collect();
        encode(
            &Value::Object(Object::of(vec![
                ("format", Value::Str(self.format.clone())),
                ("nodes", Value::List(nodes)),
                ("skipped", Value::List(self.skipped.clone())),
                ("hint", Value::Str(self.hint.clone())),
            ])),
            false,
        )
    }
}

/// Reads proxy nodes from a text in any of the forms they are passed
/// around in: share links, a subscription in base64, a Clash
/// document, SIP008, a wg-quick file or outbounds of sing-box. The
/// result holds the nodes, each node that was left out with the
/// reason, and a hint for a document that holds more than nodes.
/// Only a text in none of the forms is an error, so a text without
/// a usable node is still a result. (ParseUINodes)
pub fn parse_nodes(content: &str) -> Result<String, String> {
    let Some(mut parsed) = parse_text(content, false) else {
        return Err("the text is not in a known form of proxy nodes".to_string());
    };
    parsed.check();
    Ok(parsed.result())
}
