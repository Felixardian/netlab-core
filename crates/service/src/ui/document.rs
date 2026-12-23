//! Split from `mod.rs` (layout batch6b, pure move).

#[allow(unused_imports)]
use super::*;

// ---------------------------------------------------------------------
// Outbound references (uiNodeReferences)

#[derive(Debug, Clone)]
pub(crate) enum Seg {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone)]
pub(crate) struct Reference {
    pub path: String,
    pub tag: String,
    /// Location of the holder object, from the scan root.
    pub holder: Vec<Seg>,
    pub holder_type: String,
    pub key: String,
    /// Position in a member list, -1 for a single name.
    pub index: i64,
}

pub(crate) const REFERENCE_KEYS: &[&str] = &[
    "detour",
    "outbound",
    "outbounds",
    "default",
    "final",
    "download_detour",
    "external_ui_download_detour",
];
pub(crate) const DETOUR_KEYS: &[&str] = &["detour"];

/// Every place that names an outbound. The scan is by key rather
/// than by schema so options added by a later core are still seen.
/// An inbound's own detour names another inbound, while the dial
/// options nested in it name outbounds, and under dns only a detour
/// is an outbound.
pub(crate) fn references(root: &Object) -> Vec<Reference> {
    let mut found = Vec::new();
    for (key, value) in &root.entries {
        match key.as_str() {
            "inbounds" => {
                if let Value::List(inbounds) = value {
                    for (index, item) in inbounds.iter().enumerate() {
                        let Value::Object(inbound) = item else {
                            continue;
                        };
                        for (name, nested) in &inbound.entries {
                            if name != "detour" {
                                collect_references(
                                    nested,
                                    &format!("inbounds[{index}].{name}"),
                                    vec![
                                        Seg::Key("inbounds".into()),
                                        Seg::Index(index),
                                        Seg::Key(name.clone()),
                                    ],
                                    DETOUR_KEYS,
                                    &mut found,
                                );
                            }
                        }
                    }
                }
            }
            "dns" => collect_references(
                value,
                "dns",
                vec![Seg::Key("dns".into())],
                DETOUR_KEYS,
                &mut found,
            ),
            _ => collect_references(
                value,
                key,
                vec![Seg::Key(key.clone())],
                REFERENCE_KEYS,
                &mut found,
            ),
        }
    }
    found
}

pub(crate) fn collect_references(
    value: &Value,
    path: &str,
    location: Vec<Seg>,
    keys: &[&str],
    found: &mut Vec<Reference>,
) {
    match value {
        Value::Object(object) => {
            for (key, item) in &object.entries {
                // HTTP header names and Tor option names are caller
                // data, not sing-box option keys.
                if key == "headers" || key == "torrc" {
                    continue;
                }
                let item_path = format!("{path}.{key}");
                if keys.contains(&key.as_str()) {
                    match item {
                        Value::Str(tag) => found.push(Reference {
                            path: item_path.clone(),
                            tag: tag.clone(),
                            holder: location.clone(),
                            holder_type: object.text("type").to_string(),
                            key: key.clone(),
                            index: -1,
                        }),
                        Value::List(members) => {
                            for (index, member) in members.iter().enumerate() {
                                if let Value::Str(tag) = member {
                                    found.push(Reference {
                                        path: format!("{item_path}[{index}]"),
                                        tag: tag.clone(),
                                        holder: location.clone(),
                                        holder_type: object.text("type").to_string(),
                                        key: key.clone(),
                                        index: index as i64,
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
                let mut nested = location.clone();
                nested.push(Seg::Key(key.clone()));
                collect_references(item, &item_path, nested, keys, found);
            }
        }
        Value::List(list) => {
            for (index, item) in list.iter().enumerate() {
                let mut nested = location.clone();
                nested.push(Seg::Index(index));
                collect_references(item, &format!("{path}[{index}]"), nested, keys, found);
            }
        }
        _ => {}
    }
}

/// Sets the reference at its recorded location to a new name.
pub(crate) fn set_reference(root: &mut Object, reference: &Reference, name: &str) {
    let mut current = Value::Object(std::mem::take(root));
    {
        let mut cursor = &mut current;
        for seg in &reference.holder {
            cursor = match (cursor, seg) {
                (Value::Object(object), Seg::Key(key)) => match object.get_mut(key) {
                    Some(value) => value,
                    None => return,
                },
                (Value::List(list), Seg::Index(index)) => match list.get_mut(*index) {
                    Some(value) => value,
                    None => return,
                },
                _ => return,
            };
        }
        let Value::Object(holder) = cursor else {
            return;
        };
        if reference.index < 0 {
            holder.set(&reference.key, Value::Str(name.to_string()));
        } else if let Some(Value::List(members)) = holder.get_mut(&reference.key) {
            if let Some(slot) = members.get_mut(reference.index as usize) {
                *slot = Value::Str(name.to_string());
            }
        }
    }
    if let Value::Object(object) = current {
        *root = object;
    }
}

pub(crate) fn is_group(object: &Object) -> bool {
    matches!(object.text("type"), "selector" | "urltest")
}

/// The outbound dialers a node actually uses. An XHTTP download may
/// have its own detour; a disabled download does not participate.
pub(crate) fn dial_detours(node: &Object) -> Vec<String> {
    let mut detours = Vec::new();
    if !node.text("detour").is_empty() {
        detours.push(node.text("detour").to_string());
    }
    if let Some(transport) = node.object("transport") {
        if transport.text("type") == "xhttp" {
            if let Some(download) = transport.object("download_settings") {
                if download.get("enabled") != Some(&Value::Bool(false)) {
                    let detour = download.text("detour");
                    if !detour.is_empty() && !detours.iter().any(|item| item == detour) {
                        detours.push(detour.to_string());
                    }
                }
            }
        }
    }
    detours
}

/// The names a configuration defines itself.
pub(crate) fn defined_tags(root: &Object) -> HashSet<String> {
    let mut defined = HashSet::new();
    for key in ["outbounds", "endpoints"] {
        for item in root.list(key) {
            if let Value::Object(node) = item {
                if !node.text("tag").is_empty() {
                    defined.insert(node.text("tag").to_string());
                }
            }
        }
    }
    defined
}

/// Locates a node the configuration defines: (section, index).
pub(crate) fn find_node<'a>(
    root: &'a Object,
    tag: &str,
) -> Option<(&'static str, usize, &'a Object)> {
    for key in ["outbounds", "endpoints"] {
        for (index, item) in root.list(key).iter().enumerate() {
            if let Value::Object(node) = item {
                if !tag.is_empty() && node.text("tag") == tag {
                    return Some((key, index, node));
                }
            }
        }
    }
    None
}

/// Whether following dial detours from tag loops back
/// (uiSubscriptionDetourCycle).
pub(crate) fn detour_cycle(root: &Object, tag: &str) -> bool {
    fn visit(root: &Object, tag: &str, state: &mut HashMap<String, u8>) -> bool {
        match state.get(tag) {
            Some(1) => return true,
            Some(_) => return false,
            None => {}
        }
        let Some((_, _, node)) = find_node(root, tag) else {
            return false;
        };
        state.insert(tag.to_string(), 1);
        for detour in dial_detours(node) {
            if visit(root, &detour, state) {
                return true;
            }
        }
        state.insert(tag.to_string(), 2);
        false
    }
    !tag.is_empty() && visit(root, tag, &mut HashMap::new())
}

/// A member is unsafe only if its detours and the groups it can
/// select lead back to this particular group
/// (uiSubscriptionGroupMemberCycle).
pub(crate) fn group_member_cycle(root: &Object, member: &str, group: &str) -> bool {
    let mut seen: HashSet<String> = HashSet::new();
    let mut pending = vec![member.to_string()];
    while let Some(tag) = pending.pop() {
        if tag == group {
            return true;
        }
        if !seen.insert(tag.clone()) {
            continue;
        }
        let Some((_, _, node)) = find_node(root, &tag) else {
            continue;
        };
        pending.extend(dial_detours(node));
        if is_group(node) {
            for item in node.list("outbounds") {
                if let Value::Str(member) = item {
                    pending.push(member.clone());
                }
            }
        }
    }
    false
}

// ---------------------------------------------------------------------
// Local-node marker and profile editing (ui_nodes_profile.go,
// ui_nodes.go Set/Remove/GetUIDefaultConfig)

// The marker is a JSON comment, accepted and ignored by the core's
// decoder. It travels with the configuration, including shares and
// backups, without introducing a core option.
pub(crate) const LOCAL_PREFIX: &str = "// sbr-local-nodes: ";
// Configurations written before the SBR rename carry this marker.
pub(crate) const LEGACY_LOCAL_PREFIX: &str = "// b-box-local-nodes: ";

pub(crate) fn local_prefix_of(header: &str) -> Option<&'static str> {
    [LOCAL_PREFIX, LEGACY_LOCAL_PREFIX]
        .into_iter()
        .find(|prefix| header.starts_with(prefix))
}

pub(crate) fn local_tags(config: &str) -> UiResult<(Vec<String>, bool)> {
    let header = config.trim_start_matches([' ', '\t', '\r', '\n']);
    let Some(prefix) = local_prefix_of(header) else {
        return Ok((Vec::new(), false));
    };
    let line = header.split('\n').next().unwrap_or("");
    let tags = text_list(line[prefix.len()..].trim()).map_err(|error| UiError {
        message: format!("decode local node names: {}", error.message),
        unsupported: error.unsupported,
    })?;
    Ok((tags, true))
}

pub(crate) fn existing_local(root: &Object, tags: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for tag in tags {
        let Some((_, _, node)) = find_node(root, tag) else {
            continue;
        };
        if kept.contains(tag) {
            continue;
        }
        if node_kind(node.text("type")).0 {
            kept.push(tag.clone());
        }
    }
    kept
}

pub(crate) fn mark_config(
    config: &str,
    root: &Object,
    tags: &[String],
    mark_empty: bool,
) -> String {
    let kept = existing_local(root, tags);
    if kept.is_empty() && !mark_empty {
        return config.to_string();
    }
    let list: Vec<Value> = kept.into_iter().map(Value::Str).collect();
    let header = encode(&Value::List(list), false);
    let trimmed = config.trim_start_matches([' ', '\t', '\r', '\n']);
    let body = if local_prefix_of(trimmed).is_some() {
        match trimmed.split_once('\n') {
            Some((_, rest)) => rest,
            None => "",
        }
    } else {
        config
    };
    format!("{LOCAL_PREFIX}{header}\n{body}")
}

pub(crate) fn encode_config(root: &Object, tags: &[String], mark_empty: bool) -> String {
    let config = encode(&Value::Object(root.clone()), true);
    mark_config(&config, root, tags, mark_empty)
}

/// Retains local node names after a platform JSON edit or core
/// formatting. An explicit marker in edited is authoritative, even
/// when empty; a merged download therefore never inherits old
/// upstream names. (PreserveUIConfigNodes)
pub fn preserve_config_nodes(previous: &str, edited: &str) -> Result<String, String> {
    preserve_inner(previous, edited).map_err(|error| error.message)
}

pub(crate) fn preserve_inner(previous: &str, edited: &str) -> UiResult<String> {
    let (mut tags, mut marked) = local_tags(edited)?;
    if !marked {
        (tags, marked) = local_tags(previous)?;
    }
    if !marked {
        return Ok(edited.to_string());
    }
    let root = decode_object(edited)?;
    Ok(mark_config(edited, &root, &tags, true))
}

/// Reserves names against both outbounds and endpoints and rewrites
/// detours inside the incoming batch to their final names. Repeated
/// imports reuse identical nodes. Returns (added tags, skipped).
pub(crate) fn place_config(
    root: &mut Object,
    incoming: &mut [Object],
    deduplicate: bool,
) -> (Vec<String>, usize) {
    // References of each incoming node, located from a wrapper root
    // so paths match the Go scan; locations are then rebased onto
    // the node itself (drop the outbounds[0] prefix).
    let node_references: Vec<Vec<Reference>> = incoming
        .iter()
        .map(|node| {
            let wrapper = Object::of(vec![(
                "outbounds",
                Value::List(vec![Value::Object(node.clone())]),
            )]);
            references(&wrapper)
                .into_iter()
                .map(|mut reference| {
                    reference.holder = reference.holder.split_off(2.min(reference.holder.len()));
                    reference
                })
                .collect()
        })
        .collect();
    let mut existing: HashMap<String, Object> = HashMap::new();
    for key in ["outbounds", "endpoints"] {
        for item in root.list(key) {
            if let Value::Object(node) = item {
                if !node.text("tag").is_empty() {
                    existing.insert(node.text("tag").to_string(), node.clone());
                }
            }
        }
    }
    let mut first: HashMap<String, usize> = HashMap::new();
    for (index, node) in incoming.iter().enumerate() {
        first.entry(node.text("tag").to_string()).or_insert(index);
    }
    #[derive(Clone, Copy, PartialEq)]
    enum State {
        New,
        Visiting,
        Done,
    }
    struct Placer<'a> {
        incoming: &'a mut [Object],
        node_references: &'a [Vec<Reference>],
        existing: &'a HashMap<String, Object>,
        first: &'a HashMap<String, usize>,
        deduplicate: bool,
        state: Vec<State>,
        final_names: Vec<String>,
        keep: Vec<bool>,
        placed: HashMap<String, Object>,
    }
    impl Placer<'_> {
        fn resolve(&mut self, index: usize) {
            if self.state[index] != State::New {
                return;
            }
            self.state[index] = State::Visiting;
            // Resolve every outbound reference before comparing node
            // content; nested dialers affect identity just as the
            // outer detour does.
            let refs = self.node_references[index].clone();
            for reference in &refs {
                if let Some(&target) = self.first.get(&reference.tag) {
                    if target != index {
                        self.resolve(target);
                        if self.state[target] == State::Done {
                            let name = self.final_names[target].clone();
                            set_reference(&mut self.incoming[index], reference, &name);
                        }
                    }
                }
            }
            let base = self.incoming[index].text("tag").to_string();
            let mut candidate = base.clone();
            let mut number = 2;
            loop {
                let other = self
                    .placed
                    .get(&candidate)
                    .or_else(|| self.existing.get(&candidate));
                match other {
                    Some(other) if self.deduplicate && node_same(other, &self.incoming[index]) => {
                        break;
                    }
                    Some(_) => {
                        candidate = format!("{base} {number}");
                        number += 1;
                    }
                    None => {
                        self.incoming[index].set("tag", Value::Str(candidate.clone()));
                        self.placed
                            .insert(candidate.clone(), self.incoming[index].clone());
                        self.keep[index] = true;
                        break;
                    }
                }
            }
            self.final_names[index] = candidate;
            self.state[index] = State::Done;
        }
    }
    let count = incoming.len();
    let mut placer = Placer {
        incoming,
        node_references: &node_references,
        existing: &existing,
        first: &first,
        deduplicate,
        state: vec![State::New; count],
        final_names: vec![String::new(); count],
        keep: vec![false; count],
        placed: HashMap::new(),
    };
    for index in 0..count {
        placer.resolve(index);
    }
    let Placer {
        incoming,
        final_names,
        keep,
        ..
    } = placer;
    // Final pass over the original reference names (a reference
    // already rewritten during resolve is set to the same name).
    for (index, refs) in node_references.iter().enumerate() {
        for reference in refs {
            if let Some(&target) = first.get(&reference.tag) {
                let name = final_names[target].clone();
                set_reference(&mut incoming[index], reference, &name);
            }
        }
    }
    let mut added = Vec::new();
    for (index, node) in incoming.iter().enumerate() {
        if !keep[index] {
            continue;
        }
        let key = if node_kind(node.text("type")).1 {
            "endpoints"
        } else {
            "outbounds"
        };
        let mut list = root.list(key).to_vec();
        list.push(Value::Object(node.clone()));
        root.set(key, Value::List(list));
        added.push(final_names[index].clone());
    }
    let skipped = count - added.len();
    (added, skipped)
}

/// Excludes unresolved or cyclic detours and detours through any
/// group: putting such a node into a group could create a loop.
pub(crate) fn group_member(root: &Object, tag: &str) -> bool {
    fn visit(root: &Object, tag: &str, state: &mut HashMap<String, u8>) -> bool {
        match state.get(tag) {
            Some(2) => return true,
            Some(_) => return false,
            None => {}
        }
        let Some((_, _, node)) = find_node(root, tag) else {
            return false;
        };
        if is_group(node) {
            return false;
        }
        state.insert(tag.to_string(), 1);
        for detour in dial_detours(node) {
            if !visit(root, &detour, state) {
                return false;
            }
        }
        state.insert(tag.to_string(), 2);
        true
    }
    tag.is_empty() || visit(root, tag, &mut HashMap::new())
}

pub(crate) fn append_groups(root: &mut Object, tags: &[String], default_profile: bool) {
    let eligible: Vec<Value> = tags
        .iter()
        .filter(|tag| group_member(root, tag))
        .map(|tag| Value::Str(tag.clone()))
        .collect();
    if eligible.is_empty() && !default_profile {
        return;
    }
    let mut outbounds = root.list("outbounds").to_vec();
    for item in &mut outbounds {
        let Value::Object(group) = item else {
            continue;
        };
        if !is_group(group) {
            continue;
        }
        let previous = group.list("outbounds").to_vec();
        let mut members = previous.clone();
        for tag in &eligible {
            if !members.contains(tag) {
                members.push(tag.clone());
            }
        }
        // Direct is only the empty default automatic group's
        // fallback; repair mixed members from earlier imports once
        // a usable proxy exists.
        if default_profile && group.text("tag") == "auto" && group.text("type") == "urltest" {
            let mut direct: HashSet<String> = HashSet::new();
            let mut has_proxy = false;
            for member in &members {
                let Value::Str(tag) = member else {
                    continue;
                };
                let Some((_, _, node)) = find_node(root, tag) else {
                    continue;
                };
                if node.text("type") == "direct" {
                    direct.insert(tag.clone());
                } else if node_kind(node.text("type")).0
                    && !group_member_cycle(root, tag, group.text("tag"))
                {
                    has_proxy = true;
                }
            }
            if has_proxy {
                members.retain(|member| !matches!(member, Value::Str(tag) if direct.contains(tag)));
            }
        }
        if !value_equal(&Value::List(members.clone()), &Value::List(previous)) {
            group.set("outbounds", Value::List(members));
        }
    }
    root.set("outbounds", Value::List(outbounds));
}

/// The selected configuration after a node import
/// (UIConfigNodeUpdate).
#[derive(Debug, Clone, PartialEq)]
pub struct NodeUpdate {
    pub config: String,
    pub added: i32,
    pub skipped: i32,
}

/// Appends parsed nodes directly to the selected sing-box document.
/// Local ownership is recorded in an ignored JSON comment.
/// (AddUIConfigNodes)
pub fn add_config_nodes(
    config: &str,
    nodes: &str,
    default_profile: bool,
) -> Result<NodeUpdate, String> {
    add_inner(config, nodes, default_profile).map_err(|error| error.message)
}

pub(crate) fn add_inner(config: &str, nodes: &str, default_profile: bool) -> UiResult<NodeUpdate> {
    let (local, _) = local_tags(config)?;
    let mut root = decode_object(config)?;
    for key in ["outbounds", "endpoints"] {
        if root.optional_list(key).is_none() {
            return err(format!("{key} must be a JSON array"));
        }
    }
    let mut incoming = node_list(nodes)?;
    for node in &incoming {
        node_check(node)?;
    }
    if let Some((index, reason)) = construct_refusals(&incoming).into_iter().next() {
        return err(format!("{}: {reason}", incoming[index].text("tag")));
    }
    let (added, skipped) = place_config(&mut root, &mut incoming, true);
    for tag in &added {
        if detour_cycle(&root, tag) {
            return err(format!("node {tag} has a cyclic detour"));
        }
    }
    append_groups(&mut root, &added, default_profile);
    let mut tags = local;
    tags.extend(added.iter().cloned());
    let content = encode_config(&root, &tags, true);
    Ok(NodeUpdate {
        config: content,
        added: added.len() as i32,
        skipped: skipped as i32,
    })
}

/// Replaces an outbound or endpoint a configuration defines and
/// carries a new name to every place that used the old one.
/// (SetUIConfigNode)
pub fn set_config_node(config: &str, tag: &str, node: &str) -> Result<String, String> {
    set_inner(config, tag, node).map_err(|error| error.message)
}

pub(crate) fn set_inner(config: &str, tag: &str, node: &str) -> UiResult<String> {
    let (mut local, _) = local_tags(config)?;
    let mut root = decode_object(config)?;
    let Some((key, index, _)) = find_node(&root, tag) else {
        return err(format!("node not found: {tag}"));
    };
    let edited = decode_object(node)?;
    let name = edited.text("tag").to_string();
    if name.is_empty() {
        return err("a node needs a name");
    }
    if name != tag && defined_tags(&root).contains(&name) {
        return err(format!("a node named {name} already exists"));
    }
    check_options(&edited, key == "endpoints").map_err(|error| UiError {
        message: format!("{name}: {}", error.message),
        unsupported: error.unsupported,
    })?;
    let mut list = root.list(key).to_vec();
    list[index] = Value::Object(edited);
    root.set(key, Value::List(list));
    if name != tag {
        for local_tag in &mut local {
            if local_tag == tag {
                *local_tag = name.clone();
            }
        }
        for reference in references(&root) {
            if reference.tag == tag {
                set_reference(&mut root, &reference, &name);
            }
        }
    }
    Ok(encode_config(&root, &local, true))
}

/// Removes outbounds or endpoints a configuration defines. They
/// leave the groups listing them; an automatic group can fall back
/// to an existing direct outbound. Other references or groups
/// without a member refuse the removal. (RemoveUIConfigNodes)
pub fn remove_config_nodes(
    config: &str,
    tags: &str,
    default_profile: bool,
) -> Result<String, String> {
    remove_inner(config, tags, default_profile).map_err(|error| error.message)
}

pub(crate) fn remove_inner(config: &str, tags: &str, default_profile: bool) -> UiResult<String> {
    let (local, _) = local_tags(config)?;
    let mut root = decode_object(config)?;
    let names = text_list(tags)?;
    let mut removed: HashSet<String> = HashSet::new();
    for name in &names {
        if find_node(&root, name).is_none() {
            return err(format!("node not found: {name}"));
        }
        removed.insert(name.clone());
    }
    for key in ["outbounds", "endpoints"] {
        let list = root.list(key);
        if !list.is_empty() {
            let kept: Vec<Value> = list
                .iter()
                .filter(|item| {
                    !matches!(item, Value::Object(node) if removed.contains(node.text("tag")))
                })
                .cloned()
                .collect();
            root.set(key, Value::List(kept));
        }
    }
    for reference in references(&root) {
        if !removed.contains(&reference.tag) {
            continue;
        }
        let holder_is_group = matches!(reference.holder_type.as_str(), "selector" | "urltest");
        let member = holder_is_group && reference.key == "outbounds" && reference.index >= 0;
        if !member && !(holder_is_group && reference.key == "default") {
            return err(format!(
                "{} is still used at {}",
                reference.tag, reference.path
            ));
        }
    }
    let mut fallback = String::new();
    for item in root.list("outbounds") {
        if let Value::Object(node) = item {
            if node.text("type") == "direct" && !node.text("tag").is_empty() {
                fallback = node.text("tag").to_string();
                break;
            }
        }
    }
    let mut outbounds = root.list("outbounds").to_vec();
    for item in &mut outbounds {
        let Value::Object(group) = item else {
            continue;
        };
        if !is_group(group) {
            continue;
        }
        let list = group.list("outbounds").to_vec();
        let mut members: Vec<Value> = list
            .iter()
            .filter(|member| !matches!(member, Value::Str(name) if removed.contains(name)))
            .cloned()
            .collect();
        if members.is_empty() && !list.is_empty() {
            if default_profile
                && group.text("tag") == "auto"
                && group.text("type") == "urltest"
                && !fallback.is_empty()
            {
                members = vec![Value::Str(fallback.clone())];
            } else {
                return err(format!(
                    "group {} would be left without a member",
                    group.text("tag")
                ));
            }
        }
        if members != list {
            group.set("outbounds", Value::List(members));
        }
        if removed.contains(group.text("default")) {
            group.remove("default");
        }
    }
    root.set("outbounds", Value::List(outbounds));
    Ok(encode_config(&root, &local, true))
}

/// The account-free default configuration. The direct member keeps
/// the automatic group valid until nodes are appended.
/// (GetUIDefaultConfig / uiNodeDefaultConfig)
pub fn default_config() -> &'static str {
    DEFAULT_CONFIG
}

pub(crate) const DEFAULT_CONFIG: &str = r#"{
  "log": {
    "level": "panic",
    "timestamp": true
  },
  "certificate": {
    "store": "mozilla"
  },
  "dns": {
    "servers": [
      {
        "type": "https",
        "tag": "dnspod",
        "server": "120.53.53.53",
        "server_port": 443,
        "tls": {
          "enabled": true,
          "server_name": "doh.pub"
        },
        "path": "/dns-query"
      },
      {
        "type": "https",
        "tag": "cloudflare",
        "detour": "proxy",
        "server": "1.1.1.1",
        "server_port": 443,
        "tls": {
          "enabled": true,
          "server_name": "cloudflare-dns.com"
        },
        "path": "/dns-query"
      }
    ],
    "rules": [
      {
        "rule_set": "geosite-category-ads-all",
        "action": "reject",
        "method": "drop"
      },
      {
        "rule_set": "geosite-cn",
        "server": "dnspod"
      },
      {
        "rule_set": "geosite-geolocation-!cn",
        "server": "cloudflare"
      },
      {
        "clash_mode": "Direct",
        "server": "dnspod"
      },
      {
        "clash_mode": "Global",
        "server": "cloudflare"
      }
    ],
    "final": "cloudflare",
    "reverse_mapping": true,
    "strategy": "prefer_ipv4"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "mtu": 9000,
      "address": [
        "172.19.0.1/30",
        "fdfe:dcba:9876::1/126"
      ],
      "auto_route": true,
      "strict_route": true,
      "exclude_package": [
        "com.google.android.captiveportallogin"
      ],
      "platform": {
        "http_proxy": {
          "enabled": true,
          "server": "127.0.0.1",
          "server_port": 6080
        }
      }
    },
    {
      "type": "mixed",
      "tag": "mixed-in",
      "listen": "127.0.0.1",
      "listen_port": 6080
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    },
    {
      "type": "selector",
      "tag": "proxy",
      "outbounds": [
        "auto"
      ],
      "interrupt_exist_connections": true
    },
    {
      "type": "urltest",
      "tag": "auto",
      "outbounds": [
        "direct"
      ],
      "interrupt_exist_connections": true
    }
  ],
  "route": {
    "rules": [
      {
        "inbound": [
          "mixed-in",
          "tun-in"
        ],
        "action": "sniff"
      },
      {
        "type": "logical",
        "mode": "or",
        "rules": [
          {
            "port": 53
          },
          {
            "protocol": "dns"
          }
        ],
        "action": "hijack-dns"
      },
      {
        "type": "logical",
        "mode": "or",
        "rules": [
          {
            "port": 853
          },
          {
            "network": "udp",
            "port": 443
          },
          {
            "protocol": "stun"
          }
        ],
        "action": "reject"
      },
      {
        "rule_set": "geosite-category-ads-all",
        "action": "reject",
        "method": "drop"
      },
      {
        "ip_is_private": true,
        "outbound": "direct"
      },
      {
        "clash_mode": "Direct",
        "outbound": "direct"
      },
      {
        "clash_mode": "Global",
        "outbound": "proxy"
      },
      {
        "rule_set": [
          "geosite-cn",
          "geoip-cn"
        ],
        "outbound": "direct"
      },
      {
        "rule_set": "geosite-geolocation-!cn",
        "outbound": "proxy"
      }
    ],
    "rule_set": [
      {
        "type": "remote",
        "tag": "geosite-category-ads-all",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
        "http_client": {
          "detour": "proxy"
        },
        "update_interval": "24h0m0s"
      },
      {
        "type": "remote",
        "tag": "geosite-cn",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
        "http_client": {
          "detour": "proxy"
        },
        "update_interval": "24h0m0s"
      },
      {
        "type": "remote",
        "tag": "geosite-geolocation-!cn",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
        "http_client": {
          "detour": "proxy"
        },
        "update_interval": "24h0m0s"
      },
      {
        "type": "remote",
        "tag": "geoip-cn",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
        "http_client": {
          "detour": "proxy"
        },
        "update_interval": "24h0m0s"
      }
    ],
    "final": "proxy",
    "auto_detect_interface": true,
    "default_domain_resolver": "dnspod"
  },
  "experimental": {
    "cache_file": {
      "enabled": true
    }
  }
}
"#;
