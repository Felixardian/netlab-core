//! Network namespace declaration + manager construction
//! validation (official `option/netns.go`,
//! `common/netns` NewManager). Sunk from option (Builder
//! convergence B2): platform's netns operations consume
//! the declaration without depending on option; option
//! parses JSON into it and re-exports the old paths.

/// One `network_namespaces[]` entry (`option/netns.go`).
#[derive(Debug, Clone)]
pub struct NetworkNamespace {
    /// "default" (empty in JSON) or "unshare".
    pub ns_type: String,
    pub tag: String,
    /// default: system namespace name or absolute path.
    pub path: Option<String>,
    /// unshare: optional file the holder pid is written to.
    pub pid_file: Option<String>,
}

/// `common/netns` NewManager construction validation (box.New,
/// before Start): on non-Linux any declared namespace fails
/// immediately (manager_stub.go; Android included — the Linux
/// manager is GOOS=linux only); on Linux, in declaration order,
/// missing tag, duplicated tag, and a default namespace
/// without path fail with the upstream texts.
pub fn validate_network_namespaces(namespaces: &[NetworkNamespace]) -> Result<(), String> {
    validate_network_namespaces_on(namespaces, cfg!(target_os = "linux"))
}

pub fn validate_network_namespaces_on(
    namespaces: &[NetworkNamespace],
    linux: bool,
) -> Result<(), String> {
    if !linux {
        if namespaces.is_empty() {
            return Ok(());
        }
        return Err("network namespaces are only supported on Linux".to_string());
    }
    let mut seen: Vec<&str> = Vec::new();
    for namespace in namespaces {
        if namespace.tag.is_empty() {
            return Err("network namespace: missing tag".to_string());
        }
        if seen.contains(&namespace.tag.as_str()) {
            return Err(format!(
                "network namespace: duplicated tag: {}",
                namespace.tag
            ));
        }
        seen.push(&namespace.tag);
        if namespace.ns_type == "default" && namespace.path.is_none() {
            return Err(format!(
                "network namespace[{}]: missing path",
                namespace.tag
            ));
        }
    }
    Ok(())
}
