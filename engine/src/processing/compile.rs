// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

pub(crate) fn compile_rewrite(config: &RewriteOptions) -> Result<RewriteProgram, CoreError> {
    for (name, resource) in &config.resources {
        if resource.data_type == "file" {
            compile_resource(&resource.data, false, false, resource.update_interval)
                .map_err(|e| msg(format!("resource {name:?}: {e}")))?;
        }
    }
    let mut headers = Vec::new();
    for (i, rule) in config.header_rewrite.iter().enumerate() {
        if rule.match_.disabled {
            continue;
        }
        let compiled = compile_rule(rule.clone(), &rule.match_, "header_rewrite", i)?;
        let regex = if rule.operation == "replace_regex" {
            Some(compile_pattern(&rule.regex)?)
        } else {
            None
        };
        headers.push((compiled, regex));
    }
    let mut urls = Vec::new();
    for (i, rule) in config.url_rewrite.iter().enumerate() {
        if !rule.match_.disabled {
            urls.push(compile_rule(rule.clone(), &rule.match_, "url_rewrite", i)?);
        }
    }
    let mut remote = Vec::new();
    for (i, rule) in config.map_remote.iter().enumerate() {
        if !rule.match_.disabled {
            remote.push(compile_rule(rule.clone(), &rule.match_, "map_remote", i)?);
        }
    }
    let mut bodies = Vec::new();
    for (i, rule) in config.body_rewrite.iter().enumerate() {
        if rule.match_.disabled {
            continue;
        }
        let compiled = compile_rule(rule.clone(), &rule.match_, "body_rewrite", i)?;
        let body_rule = if let Some(filter) = &rule.jq {
            BodyRule::Jq(compile_jq(filter))
        } else {
            BodyRule::Regex(compile_pattern(&format!("(?m){}", rule.regex))?)
        };
        bodies.push((compiled, body_rule));
    }
    let mut local = Vec::new();
    for (i, rule) in config.map_local.iter().enumerate() {
        if rule.match_.disabled {
            continue;
        }
        let data = if !rule.resource.is_empty() {
            let resource = config
                .resources
                .get(&rule.resource)
                .ok_or_else(|| msg(format!("map_local[{i}]: unknown resource")))?;
            local_data(resource, rule.update_interval)?
        } else if rule.data_type == "file" {
            LocalData::Resource(compile_resource(
                &rule.data,
                false,
                false,
                rule.update_interval,
            )?)
        } else {
            LocalData::Embedded(decode_resource_data(&RewriteResource {
                data_type: rule.data_type.clone(),
                data: rule.data.clone(),
                update_interval: 0,
            })?)
        };
        local.push((
            compile_rule(rule.clone(), &rule.match_, "map_local", i)?,
            data,
        ));
    }
    let request_limit = if config.max_request_body_bytes == 0 {
        config.max_body_bytes
    } else {
        config.max_request_body_bytes
    };
    let response_limit = if config.max_response_body_bytes == 0 {
        config.max_body_bytes
    } else {
        config.max_response_body_bytes
    };
    let count = headers.len() + urls.len() + remote.len() + bodies.len() + local.len();
    Ok(RewriteProgram {
        scope: Scope::new(&config.ports, &config.packages),
        request_limit,
        response_limit,
        headers,
        urls,
        remote,
        bodies,
        local,
        count,
    })
}

pub(crate) struct CompiledStream {
    pub(crate) options: option::StreamScript,
    pub(crate) pattern: regex::Regex,
    pub(crate) label: String,
}

/// Exactly one of source/resource/script_path, and any file or
/// URL shape is valid (checked without IO).
pub(crate) fn check_script_source(
    problems: &mut Vec<String>,
    label: &str,
    source: &str,
    resource: &str,
    script_path: &str,
    interval: i64,
    resources: &HashMap<String, RewriteResource>,
) {
    let chosen = [
        !source.is_empty(),
        !resource.is_empty(),
        !script_path.is_empty(),
    ]
    .into_iter()
    .filter(|set| *set)
    .count();
    if chosen != 1 {
        problems.push(format!(
            "{label}: exactly one of source, resource or script_path is required"
        ));
        return;
    }
    if interval < 0 {
        problems.push(format!(
            "{label}: script_update_interval must not be negative"
        ));
    }
    if !script_path.is_empty() {
        if let Err(e) = compile_resource(script_path, true, false, interval) {
            problems.push(format!("{label}: {e}"));
        }
    }
    if !resource.is_empty() {
        match resources.get(resource) {
            None => problems.push(format!("{label}: unknown script resource {resource:?}")),
            Some(entry) if entry.data_type == "file" => {
                let interval = if interval > 0 {
                    interval
                } else {
                    entry.update_interval
                };
                if let Err(e) = compile_resource(&entry.data, true, false, interval) {
                    problems.push(format!("{label}: {e}"));
                }
            }
            Some(_) => {}
        }
    }
}

pub(crate) fn compile_scripts(config: &ScriptsOptions) -> Result<ScriptProgram, CoreError> {
    let mut problems = Vec::new();
    for (name, resource) in &config.resources {
        if resource.data_type == "file" {
            if let Err(e) = compile_resource(&resource.data, true, false, resource.update_interval)
            {
                problems.push(format!("resource {name:?}: {e}"));
            }
        }
    }
    let mut http = Vec::new();
    for (i, rule) in config.http.iter().enumerate() {
        if rule.match_.disabled {
            continue;
        }
        check_script_source(
            &mut problems,
            &format!("scripts.http[{i}]"),
            &rule.source,
            &rule.resource,
            &rule.script_path,
            rule.script_update_interval,
            &config.resources,
        );
        if !rule.grpc_mode.is_empty() && rule.grpc_mode != "unary" {
            problems.push(format!(
                "scripts.http[{i}]: grpc_mode {:?} unimplemented (unary only)",
                rule.grpc_mode
            ));
        }
        http.push(compile_rule(rule.clone(), &rule.match_, "scripts.http", i)?);
    }
    let mut stream = Vec::new();
    for (i, rule) in config.stream.iter().enumerate() {
        if rule.disabled {
            continue;
        }
        let label = format!("scripts.stream[{i}] {}", rule.name);
        check_script_source(
            &mut problems,
            &label,
            &rule.source,
            &rule.resource,
            &rule.script_path,
            rule.script_update_interval,
            &config.resources,
        );
        if !matches!(rule.script_type.as_str(), "tcp" | "websocket") {
            problems.push(format!(
                "{label}: stream type {:?} unimplemented (tcp/websocket only)",
                rule.script_type
            ));
            continue;
        }
        if !matches!(rule.direction.as_str(), "" | "client" | "server" | "both") {
            problems.push(format!(
                "{label}: invalid stream direction {:?}",
                rule.direction
            ));
            continue;
        }
        let pattern = if rule.pattern.is_empty() {
            ".*"
        } else {
            &rule.pattern
        };
        stream.push(CompiledStream {
            pattern: compile_pattern(pattern).map_err(|e| msg(format!("{label}: {e}")))?,
            options: rule.clone(),
            label,
        });
    }
    for (i, rule) in config.cron.iter().enumerate() {
        if rule.disabled {
            continue;
        }
        check_script_source(
            &mut problems,
            &format!("scripts.cron[{i}]"),
            &rule.source,
            &rule.resource,
            &rule.script_path,
            rule.script_update_interval,
            &config.resources,
        );
        if let Err(e) = cron_timezone(&rule.timezone) {
            problems.push(format!("scripts.cron[{i}]: {e}"));
        }
        if let Err(e) = validate_cron_fields(&rule.cron) {
            problems.push(format!("scripts.cron[{i}]: {e}"));
        }
    }
    for (i, rule) in config.event.iter().enumerate() {
        if !rule.disabled {
            check_script_source(
                &mut problems,
                &format!("scripts.event[{i}]"),
                &rule.source,
                &rule.resource,
                &rule.script_path,
                rule.script_update_interval,
                &config.resources,
            );
        }
    }
    for (i, rule) in config.generic.iter().enumerate() {
        if !rule.disabled {
            check_script_source(
                &mut problems,
                &format!("scripts.generic[{i}]"),
                &rule.source,
                &rule.resource,
                &rule.script_path,
                rule.script_update_interval,
                &config.resources,
            );
        }
    }
    if !problems.is_empty() {
        return Err(msg(problems.join("; ")));
    }
    Ok(ScriptProgram {
        scope: Scope::new(&config.ports, &config.packages),
        limit: config.max_body_bytes,
        http,
        stream,
        cron: config.cron.clone(),
        event: config.event.clone(),
        generic: config.generic.clone(),
        resources: config.resources.clone(),
    })
}
