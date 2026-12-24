use super::config::pretty;
use super::{fatal, usage_err};
use serde_json::{Map, Value};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

/// common/tls/ech_shared.go ECHKeygenDefault: X25519 keypair,
/// ECHConfig (version 0xfe0d, config_id 0, DHKEM X25519,
/// HKDF-SHA256 with AES-128/256-GCM + ChaCha20Poly1305,
/// max_name_length 0, public name, no extensions).
/// CONFIGS pem wraps a u16-length-prefixed config list; KEYS
/// pem is u16-prefixed private key + u16-prefixed config
/// (ech.go UnmarshalECHKeys), which the inbound ECH parser
/// in tls::ech_server reads back.
fn headless_to_json(rule: &option::HeadlessRule) -> Result<Value, String> {
    match rule {
        option::HeadlessRule::Logical {
            mode,
            rules,
            invert,
        } => {
            let mut obj = Map::new();
            obj.insert("type".into(), Value::String("logical".into()));
            obj.insert("mode".into(), Value::String(mode.clone()));
            let mut items = Vec::new();
            for rule in rules {
                items.push(headless_to_json(rule)?);
            }
            obj.insert("rules".into(), Value::Array(items));
            if *invert {
                obj.insert("invert".into(), Value::Bool(true));
            }
            Ok(Value::Object(obj))
        }
        option::HeadlessRule::Default(c) => {
            if !c.adguard_domain.is_empty()
                || c.adguard_set.is_some()
                || !c.interface_address.is_empty()
            {
                return Err(
                    "decompile: adguard_domain/interface_address conditions have no JSON form here"
                        .into(),
                );
            }
            let mut obj = Map::new();
            let mut list = |key: &str, values: &[String]| {
                if !values.is_empty() {
                    obj.insert(
                        key.into(),
                        Value::Array(values.iter().map(|v| Value::String(v.clone())).collect()),
                    );
                }
            };
            let (domains, suffixes) = c.domain_lists();
            list("domain", &domains);
            list("domain_suffix", &suffixes);
            list("domain_keyword", &c.domain_keyword);
            list("domain_regex", &c.domain_regex);
            list("source_ip_cidr", &c.source_ip_cidr_list());
            list("ip_cidr", &c.ip_cidr_list());
            list("source_port_range", &c.source_port_range);
            list("port_range", &c.port_range);
            list("process_name", &c.process_name);
            list("process_path", &c.process_path);
            list("process_path_regex", &c.process_path_regex);
            list("package_name", &c.package_name);
            list("package_name_regex", &c.package_name_regex);
            list("network", &c.network);
            if !c.query_type.is_empty() {
                obj.insert(
                    "query_type".into(),
                    Value::Array(c.query_type.iter().map(|v| Value::from(*v)).collect()),
                );
            }
            if !c.source_port.is_empty() {
                obj.insert(
                    "source_port".into(),
                    Value::Array(c.source_port.iter().map(|v| Value::from(*v)).collect()),
                );
            }
            if !c.port.is_empty() {
                obj.insert(
                    "port".into(),
                    Value::Array(c.port.iter().map(|v| Value::from(*v)).collect()),
                );
            }
            if c.source_ip_is_private {
                obj.insert("source_ip_is_private".into(), Value::Bool(true));
            }
            if c.ip_is_private {
                obj.insert("ip_is_private".into(), Value::Bool(true));
            }
            if c.invert {
                obj.insert("invert".into(), Value::Bool(true));
            }
            Ok(Value::Object(obj))
        }
    }
}

/// common/convertor/adguard/convertor.go ToOptions: AdGuard DNS
/// filter lines -> one headless rule (logical AND/OR wrapping for
/// @@ exclusions and $important), raw-domain lists collapse to a
/// plain domain rule. Unsupported lines are counted and reported
/// in the returned note, never silently dropped.
fn adguard_to_rules(content: &str) -> Result<(Vec<option::HeadlessRule>, Option<String>), String> {
    #[derive(Default)]
    struct Line {
        text: String,
        raw_domain: bool,
        exclude: bool,
        suffix: bool,
        has_start: bool,
        has_end: bool,
        regexp: bool,
        important: bool,
    }
    fn is_domain_name(s: &str) -> bool {
        // Go net.IsDomainName (sing metadata.IsDomainName).
        if s.is_empty() || s.len() > 255 {
            return false;
        }
        let mut label_len = 0usize;
        let mut last = '.';
        for c in s.chars() {
            match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => label_len += 1,
                '-' => {
                    if last == '.' {
                        return false;
                    }
                    label_len += 1;
                }
                '.' => {
                    if last == '.' || last == '-' {
                        return false;
                    }
                    if label_len > 63 || label_len == 0 {
                        return false;
                    }
                    label_len = 0;
                }
                _ => return false,
            }
            last = c;
        }
        last != '-' && label_len <= 63
    }
    fn ignore_ip_cidr_regexp(mut line: &str) -> bool {
        if let Some(rest) = line.strip_prefix("(http?:\\/\\/)") {
            line = rest;
        } else if let Some(rest) = line.strip_prefix("(https?:\\/\\/)") {
            line = rest;
        } else if let Some(rest) = line.strip_prefix('^') {
            line = rest;
        }
        let before = |sep: &str| line.split(sep).next().unwrap_or("");
        before("\\.").parse::<u8>().is_ok() || before(".").parse::<u8>().is_ok()
    }
    fn is_ip_cidr_line(line: &str) -> bool {
        let (text, is_prefix) = match line.strip_suffix('.') {
            Some(stripped) => (stripped, true),
            None => (line, false),
        };
        let parts: Vec<&str> = text.split('.').collect();
        if parts.len() > 4 || (parts.len() < 4 && !is_prefix) {
            return false;
        }
        parts.iter().all(|part| part.parse::<u8>().is_ok())
    }
    let mut lines: Vec<Line> = Vec::new();
    let mut ignored = 0usize;
    'parse_line: for raw_line in content.lines() {
        let mut rule_line = raw_line.to_string();
        if rule_line.is_empty() || rule_line.starts_with('!') || rule_line.starts_with('#') {
            continue;
        }
        if is_domain_name(&rule_line) {
            lines.push(Line {
                text: rule_line,
                raw_domain: true,
                ..Default::default()
            });
            continue;
        }
        // Hosts line: "<unspecified ip> <domain>".
        if let Some((before, after)) = rule_line.split_once(' ') {
            if let Ok(addr) = before.parse::<std::net::IpAddr>() {
                if addr.is_unspecified() {
                    if !is_domain_name(after) {
                        return Err(format!("invalid domain name: {after}"));
                    }
                    lines.push(Line {
                        text: after.to_string(),
                        raw_domain: true,
                        has_start: true,
                        has_end: true,
                        ..Default::default()
                    });
                }
                continue;
            }
        }
        rule_line = rule_line.trim_end_matches('|').to_string();
        let mut line = Line::default();
        if !rule_line.starts_with('/') && rule_line.contains('$') {
            let params = rule_line.split_once('$').unwrap().1.to_string();
            for param in params.split(',') {
                let parts: Vec<&str> = param.split('=').collect();
                let mut param_ignored = false;
                if !parts.is_empty() && parts.len() <= 2 {
                    match parts[0] {
                        "important" => {
                            param_ignored = true;
                            line.important = true;
                        }
                        "dnsrewrite"
                            if parts.len() == 2
                                && parts[1]
                                    .parse::<std::net::IpAddr>()
                                    .is_ok_and(|addr| addr.is_unspecified()) =>
                        {
                            param_ignored = true;
                        }
                        _ => {}
                    }
                }
                if !param_ignored {
                    ignored += 1;
                    continue 'parse_line;
                }
            }
            rule_line = rule_line.split_once('$').unwrap().0.to_string();
        }
        if let Some(rest) = rule_line.strip_prefix("@@") {
            rule_line = rest.to_string();
            line.exclude = true;
        }
        rule_line = rule_line.trim_end_matches('|').to_string();
        if let Some(rest) = rule_line.strip_prefix("||") {
            rule_line = rest.to_string();
            line.suffix = true;
        } else if let Some(rest) = rule_line.strip_prefix('|') {
            rule_line = rest.to_string();
            line.has_start = true;
        }
        if let Some(rest) = rule_line.strip_suffix('^') {
            rule_line = rest.to_string();
            line.has_end = true;
        }
        if rule_line.starts_with('/') && rule_line.ends_with('/') && rule_line.len() >= 2 {
            rule_line = rule_line[1..rule_line.len() - 1].to_string();
            if ignore_ip_cidr_regexp(&rule_line) {
                ignored += 1;
                continue;
            }
            line.regexp = true;
        } else {
            if rule_line.contains("://") {
                rule_line = rule_line.split_once("://").unwrap().1.to_string();
                line.suffix = true;
            }
            if rule_line.contains('/')
                || rule_line.contains('?')
                || rule_line.contains('&')
                || rule_line.contains(['[', ']', '(', ')', '!', '#', '~'])
            {
                ignored += 1;
                continue;
            }
            let domain_check = if rule_line.starts_with('.') || rule_line.starts_with('-') {
                format!("r{rule_line}")
            } else {
                rule_line.clone()
            };
            if rule_line.is_empty() {
                ignored += 1;
                continue;
            }
            if !is_domain_name(&domain_check.replace('*', "x")) {
                let _ = is_ip_cidr_line(&rule_line);
                ignored += 1;
                continue;
            }
        }
        line.text = rule_line;
        lines.push(line);
    }
    if lines.is_empty() {
        return Err("AdGuard rule-set is empty or all rules are unsupported".into());
    }
    let note = if ignored > 0 {
        Some(format!(
            "parsed rules: {}/{}",
            lines.len(),
            lines.len() + ignored
        ))
    } else {
        None
    };
    if lines.iter().all(|line| line.raw_domain) {
        let conditions = option::Conditions {
            domain: lines.into_iter().map(|line| line.text).collect(),
            ..Default::default()
        };
        return Ok((
            vec![option::HeadlessRule::Default(Box::new(conditions))],
            note,
        ));
    }
    let map_domain = |line: &Line| {
        let mut text = if line.suffix {
            format!("||{}", line.text)
        } else if line.has_start {
            format!("|{}", line.text)
        } else {
            line.text.clone()
        };
        if line.has_end {
            text.push('^');
        }
        text
    };
    let collect = |important: bool, regexp: bool, exclude: bool| -> Vec<String> {
        lines
            .iter()
            .filter(|line| {
                line.important == important && line.regexp == regexp && line.exclude == exclude
            })
            .map(map_domain)
            .collect()
    };
    let default_rule = |adguard: Vec<String>, regex: Vec<String>, invert: bool| {
        let conditions = option::Conditions {
            adguard_domain: adguard,
            domain_regex: regex,
            invert,
            ..Default::default()
        };
        option::HeadlessRule::Default(Box::new(conditions))
    };
    let mut current = default_rule(
        collect(false, false, false),
        collect(false, true, false),
        false,
    );
    let (exclude_domain, exclude_regex) = (collect(false, false, true), collect(false, true, true));
    if !exclude_domain.is_empty() || !exclude_regex.is_empty() {
        current = option::HeadlessRule::Logical {
            mode: "and".into(),
            rules: vec![default_rule(exclude_domain, exclude_regex, true), current],
            invert: false,
        };
    }
    let (important_domain, important_regex) =
        (collect(true, false, false), collect(true, true, false));
    if !important_domain.is_empty() || !important_regex.is_empty() {
        current = option::HeadlessRule::Logical {
            mode: "or".into(),
            rules: vec![
                default_rule(important_domain, important_regex, false),
                current,
            ],
            invert: false,
        };
    }
    let (important_exclude, important_exclude_regex) =
        (collect(true, false, true), collect(true, true, true));
    if !important_exclude.is_empty() || !important_exclude_regex.is_empty() {
        current = option::HeadlessRule::Logical {
            mode: "and".into(),
            rules: vec![
                default_rule(important_exclude, important_exclude_regex, true),
                current,
            ],
            invert: false,
        };
    }
    Ok((vec![current], note))
}

pub(super) fn cmd_rule_set(args: &[String]) -> ExitCode {
    let Some(sub) = args.first().map(String::as_str) else {
        return usage_err("rule-set: missing subcommand");
    };
    let rest = &args[1..];
    let flag_value = |name: &str, short: &str| -> Option<String> {
        let mut iter = rest.iter();
        while let Some(arg) = iter.next() {
            if arg == name || arg == short {
                return iter.next().cloned();
            }
            if let Some(v) = arg.strip_prefix(&format!("{name}=")) {
                return Some(v.to_string());
            }
        }
        None
    };
    let positional: Vec<&String> = rest
        .iter()
        .filter(|a| !a.starts_with('-'))
        .filter(|a| {
            // drop flag values crudely: values follow -o/-f/-t/-c/-C
            let idx = rest.iter().position(|x| x == *a).unwrap_or(0);
            idx == 0
                || !matches!(
                    rest[idx - 1].as_str(),
                    "-o" | "--output"
                        | "-f"
                        | "--format"
                        | "-t"
                        | "--type"
                        | "-c"
                        | "--config"
                        | "-C"
                        | "--config-directory"
                )
        })
        .collect();
    match sub {
        "compile" => {
            let Some(path) = positional.first() else {
                return usage_err("rule-set compile [source-path] [-o output.srs]");
            };
            let output = flag_value("--output", "-o")
                .unwrap_or_else(|| format!("{}.srs", path.trim_end_matches(".json")));
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => return fatal(&format!("read {path}: {e}")),
            };
            let rules = match option::parse_plain_rule_set(&bytes) {
                Ok(r) => r,
                Err(e) => return fatal(&e.to_string()),
            };
            match route::srs::write_srs(&rules) {
                Ok(binary) => match std::fs::write(&output, binary) {
                    Ok(()) => {
                        eprintln!(
                            "{}",
                            std::fs::canonicalize(&output)
                                .unwrap_or_else(|_| PathBuf::from(&output))
                                .display()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => fatal(&e.to_string()),
                },
                Err(e) => fatal(&e.to_string()),
            }
        }
        "decompile" => {
            let Some(path) = positional.first() else {
                return usage_err("rule-set decompile [binary-path] [-o output.json]");
            };
            let output = flag_value("--output", "-o")
                .unwrap_or_else(|| format!("{}.json", path.trim_end_matches(".srs")));
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => return fatal(&format!("read {path}: {e}")),
            };
            let rules = match route::srs::parse_srs(&bytes) {
                Ok(r) => r,
                Err(e) => return fatal(&e.to_string()),
            };
            let mut items = Vec::new();
            for rule in &rules {
                match headless_to_json(rule) {
                    Ok(v) => items.push(v),
                    Err(e) => return fatal(&e),
                }
            }
            let doc = serde_json::json!({"version": 3, "rules": items});
            match std::fs::write(&output, pretty(&doc)) {
                Ok(()) => {
                    eprintln!(
                        "{}",
                        std::fs::canonicalize(&output)
                            .unwrap_or_else(|_| PathBuf::from(&output))
                            .display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e.to_string()),
            }
        }
        "format" => {
            let Some(path) = positional.first() else {
                return usage_err("rule-set format <source-path> [-w]");
            };
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => return fatal(&format!("read {path}: {e}")),
            };
            if let Err(e) = option::parse_plain_rule_set(&bytes) {
                return fatal(&e.to_string());
            }
            let value: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => return fatal(&e.to_string()),
            };
            let output = pretty(&value);
            if rest.iter().any(|a| a == "-w" || a == "--write") {
                match std::fs::write(path, &output) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fatal(&e.to_string()),
                }
            } else {
                print!("{output}");
                ExitCode::SUCCESS
            }
        }
        "match" => {
            if positional.len() < 2 {
                return usage_err(
                    "rule-set match <rule-set path> <IP address/domain> [-f source|binary]",
                );
            }
            let format = flag_value("--format", "-f").unwrap_or_else(|| "source".into());
            let bytes = match std::fs::read(positional[0]) {
                Ok(b) => b,
                Err(e) => return fatal(&format!("read {}: {e}", positional[0])),
            };
            let rules = match format.as_str() {
                "source" => option::parse_plain_rule_set(&bytes).map_err(|e| e.to_string()),
                "binary" => route::srs::parse_srs(&bytes).map_err(|e| e.to_string()),
                other => Err(format!("unknown rule-set format: {other}")),
            };
            let rules = match rules {
                Ok(r) => r,
                Err(e) => return fatal(&e),
            };
            let target = positional[1].as_str();
            let matched = route::ruleset::match_headless(&rules, target);
            println!("{}", if matched { "true" } else { "false" });
            ExitCode::SUCCESS
        }
        "merge" => {
            let Some(output) = positional.first() else {
                return usage_err("rule-set merge <output-path> -c <source>...");
            };
            let mut sources = Vec::new();
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                if arg == "-c" || arg == "--config" {
                    if let Some(v) = iter.next() {
                        sources.push(v.clone());
                    }
                } else if arg == "-C" || arg == "--config-directory" {
                    if let Some(dir) = iter.next() {
                        match std::fs::read_dir(dir) {
                            Ok(read) => {
                                for item in read.flatten() {
                                    if item.file_name().to_string_lossy().ends_with(".json") {
                                        sources.push(item.path().to_string_lossy().into_owned());
                                    }
                                }
                            }
                            Err(e) => {
                                return fatal(&format!("read config directory at {dir}: {e}"))
                            }
                        }
                    }
                }
            }
            sources.sort();
            let mut all_rules: Vec<Value> = Vec::new();
            for source in &sources {
                let bytes = match std::fs::read(source) {
                    Ok(b) => b,
                    Err(e) => return fatal(&format!("read {source}: {e}")),
                };
                if let Err(e) = option::parse_plain_rule_set(&bytes) {
                    return fatal(&e.to_string());
                }
                let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                if let Some(rules) = value.get("rules").and_then(Value::as_array) {
                    all_rules.extend(rules.iter().cloned());
                }
            }
            let doc = serde_json::json!({"version": 3, "rules": all_rules});
            match std::fs::write(output, pretty(&doc)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fatal(&e.to_string()),
            }
        }
        "convert" => {
            // cmd_rule_set_convert.go: -t adguard required,
            // output defaults to <source>.srs (.txt stripped),
            // SRS version 2.
            let Some(path) = positional.first() else {
                return usage_err("rule-set convert [source-path] -t adguard [-o output.srs]");
            };
            let source_type = flag_value("--type", "-t").unwrap_or_default();
            match source_type.as_str() {
                "adguard" => {}
                "" => return fatal("source type is required"),
                other => return fatal(&format!("unsupported source type: {other}")),
            }
            let content = if path.as_str() == "stdin" {
                let mut text = String::new();
                match std::io::stdin().read_to_string(&mut text) {
                    Ok(_) => text,
                    Err(e) => return fatal(&e.to_string()),
                }
            } else {
                match std::fs::read_to_string(path) {
                    Ok(text) => text,
                    Err(e) => return fatal(&e.to_string()),
                }
            };
            let (rules, note) = match adguard_to_rules(&content) {
                Ok(result) => result,
                Err(e) => return fatal(&e),
            };
            if let Some(note) = note {
                eprintln!("INFO[0000] {note}");
            }
            let output = flag_value("--output", "-o")
                .unwrap_or_else(|| format!("{}.srs", path.strip_suffix(".txt").unwrap_or(path)));
            match route::srs::write_srs_version(&rules, 2) {
                Ok(binary) => match std::fs::write(&output, binary) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fatal(&e.to_string()),
                },
                Err(e) => fatal(&e.to_string()),
            }
        }
        "upgrade" => {
            // cmd_rule_set_upgrade.go: only version 1 upgrades
            // (to current 5, rules unchanged); other versions log
            // "already up-to-date". -w writes back + prints the
            // absolute path to stderr.
            let Some(path) = positional.first() else {
                return usage_err("rule-set upgrade <source-path> [-w]");
            };
            let content = if path.as_str() == "stdin" {
                let mut bytes = Vec::new();
                match std::io::stdin().read_to_end(&mut bytes) {
                    Ok(_) => bytes,
                    Err(e) => return fatal(&e.to_string()),
                }
            } else {
                match std::fs::read(path) {
                    Ok(bytes) => bytes,
                    Err(e) => return fatal(&e.to_string()),
                }
            };
            if let Err(e) = option::parse_plain_rule_set(&content) {
                return fatal(&e.to_string());
            }
            let mut value: Value = match serde_json::from_slice(&content) {
                Ok(v) => v,
                Err(e) => return fatal(&e.to_string()),
            };
            let version = value.get("version").and_then(Value::as_u64).unwrap_or(0);
            if version != 1 {
                eprintln!("INFO[0000] already up-to-date");
                return ExitCode::SUCCESS;
            }
            if let Some(obj) = value.as_object_mut() {
                obj.insert("version".into(), Value::from(5));
            }
            let output = format!("{}\n", pretty(&value).trim_end());
            let write = rest.iter().any(|a| a == "-w" || a == "--write");
            if !write || path.as_str() == "stdin" {
                print!("{output}");
                return ExitCode::SUCCESS;
            }
            if content == output.as_bytes() {
                return ExitCode::SUCCESS;
            }
            match std::fs::write(path, &output) {
                Ok(()) => {
                    eprintln!(
                        "{}",
                        std::fs::canonicalize(path)
                            .unwrap_or_else(|_| PathBuf::from(path))
                            .display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fatal(&e.to_string()),
            }
        }
        other => usage_err(&format!("rule-set: unknown subcommand {other}")),
    }
}
