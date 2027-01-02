use super::{fatal, Entry, Global};
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// badjson.mergeJSON: source = later entry, destination =
/// accumulated. Arrays: destination ++ source. Objects: recurse
/// per key. Scalars: destination (earlier entry) wins.
fn merge_json(source: Value, destination: Value) -> Result<Value, String> {
    match (source, destination) {
        (Value::Array(src), Value::Array(mut dst)) => {
            dst.extend(src);
            Ok(Value::Array(dst))
        }
        (src, Value::Array(mut dst)) => {
            dst.push(src);
            Ok(Value::Array(dst))
        }
        (Value::Object(src), Value::Object(mut dst)) => {
            for (key, value) in src {
                match dst.remove(&key) {
                    Some(old) => {
                        let merged = merge_json(value, old)
                            .map_err(|e| format!("merge object item {key}: {e}"))?;
                        dst.insert(key, merged);
                    }
                    None => {
                        dst.insert(key, value);
                    }
                }
            }
            Ok(Value::Object(dst))
        }
        (Value::Object(_), other) => Err(format!(
            "cannot merge json object into {}",
            type_name(&other)
        )),
        (_, dst) => Ok(dst),
    }
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

const DEFAULT_CONFIG: &str = "config.json";

fn read_config(path: &str) -> Result<String, String> {
    if path == "stdin" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("read config at stdin: {e}"))?;
        Ok(buf)
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("read config at {path}: {e}"))
    }
}

fn read_entries(global: &Global) -> Result<Vec<Entry>, String> {
    let mut paths: Vec<String> = global.configs.clone();
    if paths.is_empty() && global.directories.is_empty() {
        paths.push(DEFAULT_CONFIG.to_string());
    }
    let mut entries = Vec::new();
    for path in &paths {
        let content = read_config(path)?;
        // Official decodes each entry before merging.
        option::check_fragment(&content).map_err(|e| format!("decode config at {path}: {e}"))?;
        entries.push(Entry {
            path: path.clone(),
            content,
        });
    }
    for directory in &global.directories {
        let read = std::fs::read_dir(directory)
            .map_err(|e| format!("read config directory at {directory}: {e}"))?;
        for item in read {
            let item = item.map_err(|e| format!("read config directory at {directory}: {e}"))?;
            let name = item.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".json") || item.path().is_dir() {
                continue;
            }
            let path = Path::new(directory).join(&name);
            let path_str = path.to_string_lossy().into_owned();
            let content = std::fs::read_to_string(&path)
                .map_err(|e| format!("read config at {path_str}: {e}"))?;
            option::check_fragment(&content)
                .map_err(|e| format!("decode config at {path_str}: {e}"))?;
            entries.push(Entry {
                path: path_str,
                content,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn merged_value(entries: &[Entry]) -> Result<Value, String> {
    let mut merged: Option<Value> = None;
    for entry in entries {
        let value: Value = option::config_value(&entry.content)
            .map_err(|e| format!("decode config at {}: {e}", entry.path))?;
        merged = Some(match merged {
            None => value,
            Some(acc) => merge_json(value, acc)
                .map_err(|e| format!("merge config at {}: {e}", entry.path))?,
        });
    }
    merged.ok_or_else(|| "no configuration".to_string())
}

pub(super) fn read_merged_options(global: &Global) -> Result<option::Options, String> {
    Ok(read_merged_options_with_stdin(global)?.0)
}

/// Also returns the stdin config content, if any, so the
/// user-namespace re-exec can feed it to the child
/// (cmd_run_userns_linux.go optionsList stdin entry).
pub(super) fn read_merged_options_with_stdin(
    global: &Global,
) -> Result<(option::Options, Option<String>), String> {
    // Only a known single input can skip the separate fragment pass.
    // Directories must keep the original read/decode order even on errors.
    if global.directories.is_empty() && global.configs.len() <= 1 {
        let path = global
            .configs
            .first()
            .map_or(DEFAULT_CONFIG, String::as_str);
        let content = read_config(path)?;
        let options = option::parse(&content).map_err(|error| {
            // Full validation can append reference errors. Preserve the
            // original fragment diagnostic when both stages would fail.
            let error = option::check_fragment(&content).err().unwrap_or(error);
            format!("decode config at {path}: {error}")
        })?;
        return Ok((options, (path == "stdin").then_some(content)));
    }
    let entries = read_entries(global)?;
    let stdin = entries
        .iter()
        .find(|entry| entry.path == "stdin")
        .map(|entry| entry.content.clone());
    if entries.len() == 1 {
        let options = option::parse(&entries[0].content)
            .map_err(|e| format!("decode config at {}: {e}", entries[0].path))?;
        return Ok((options, stdin));
    }
    let merged = merged_value(&entries)?;
    let options =
        option::parse_merged(&merged).map_err(|e| format!("unmarshal merged config: {e}"))?;
    Ok((options, stdin))
}

pub(super) fn pretty(value: &Value) -> String {
    let mut out = serde_json::to_string_pretty(value).unwrap_or_default();
    out.push('\n');
    out
}

/// Config precheck (official `check()`): parse already done by
/// the caller; construction-time validation beyond parsing
/// (box.New: netns manager, DNS transport-manager checks such
/// as fakeip default/multiplicity) without starting anything.
/// Returns the options unchanged on success so a reload can
/// hand them to the next generation.
pub(super) fn precheck_options(options: option::Options) -> Result<option::Options, String> {
    precheck_with_mode(options, false)
}

pub(super) fn precheck_reload(options: option::Options) -> Result<option::Options, String> {
    precheck_with_mode(options, true)
}

fn precheck_with_mode(
    options: option::Options,
    for_reload: bool,
) -> Result<option::Options, String> {
    let engine = engine::Engine::new(options.clone());
    if for_reload {
        validate_run_dns(&engine)?;
    }
    engine
        .validate_dns_startup()
        .map_err(|error| error.to_string())?;
    engine
        .route_manager()
        .validate_local_rule_sets()
        .map_err(|err| err.to_string())?;
    match engine.construction_error() {
        Some(error) => Err(error),
        None => Ok(options),
    }
}

/// experimental/deprecated/stderr.go accepts Go strconv.ParseBool true
/// spellings. A rejected reload must leave the old generation running.
pub(super) fn validate_run_dns(engine: &engine::Engine) -> Result<(), String> {
    let features = engine
        .dns_router()
        .legacy_cli_features()
        .map_err(|e| e.to_string())?;
    let mut missing = Vec::new();
    for feature in features {
        let name = format!("ENABLE_DEPRECATED_{feature}");
        if !matches!(
            std::env::var(&name).as_deref(),
            Ok("1" | "t" | "T" | "true" | "TRUE" | "True")
        ) {
            missing.push(name);
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "deprecated DNS options require explicit opt-in via {}",
            missing.join(", ")
        ));
    }
    Ok(())
}

pub(super) fn cmd_check(global: &Global) -> ExitCode {
    match read_merged_options(global).and_then(precheck_options) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => fatal(&e),
    }
}

pub(super) fn cmd_format(global: &Global, write: bool) -> ExitCode {
    let entries = match read_entries(global) {
        Ok(e) => e,
        Err(e) => return fatal(&e),
    };
    for entry in &entries {
        let value: Value = match option::config_value(&entry.content) {
            Ok(v) => v,
            Err(e) => return fatal(&format!("decode config at {}: {e}", entry.path)),
        };
        let output = pretty(&value);
        let abs = std::fs::canonicalize(&entry.path).unwrap_or_else(|_| PathBuf::from(&entry.path));
        if !write {
            if entries.len() > 1 {
                println!("{}", abs.display());
            }
            println!("{output}");
            continue;
        }
        if entry.content == output {
            continue;
        }
        if let Err(e) = std::fs::write(&entry.path, &output) {
            return fatal(&format!("write output: {e}"));
        }
        eprintln!("{}", abs.display());
    }
    ExitCode::SUCCESS
}

pub(super) fn cmd_merge(global: &Global, output_path: &str) -> ExitCode {
    let entries = match read_entries(global) {
        Ok(e) => e,
        Err(e) => return fatal(&e),
    };
    let merged = match merged_value(&entries) {
        Ok(v) => v,
        Err(e) => return fatal(&e),
    };
    // Validate the merged document like upstream re-unmarshal.
    if let Err(e) = option::parse_merged(&merged) {
        return fatal(&format!("unmarshal merged config: {e}"));
    }
    // Deviation: upstream merge also inlines tls certificate/key
    // and ssh private-key file contents (mergePathResources);
    // not reproduced.
    let output = pretty(&merged);
    if let Some(parent) = Path::new(output_path).parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return fatal(&e.to_string());
            }
        }
    }
    if let Err(e) = std::fs::write(output_path, &output) {
        return fatal(&e.to_string());
    }
    let abs = std::fs::canonicalize(output_path).unwrap_or_else(|_| PathBuf::from(output_path));
    eprintln!("{}", abs.display());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_semantics_match_badjson() {
        // Earlier entry wins scalars, arrays concatenate in order,
        // objects merge recursively (merge.go mergeJSON).
        let first: Value = serde_json::json!({"log":{"level":"info"},"outbounds":[{"tag":"a"}]});
        let second: Value =
            serde_json::json!({"log":{"level":"debug","timestamp":true},"outbounds":[{"tag":"b"}]});
        let merged = merge_json(second, first).unwrap();
        assert_eq!(merged["log"]["level"], "info");
        assert_eq!(merged["log"]["timestamp"], true);
        assert_eq!(merged["outbounds"][0]["tag"], "a");
        assert_eq!(merged["outbounds"][1]["tag"], "b");
    }
}
