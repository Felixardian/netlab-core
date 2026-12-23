//! Config-document parser injection (Builder convergence
//! B8).
//!
//! The service ui config-document transforms validate
//! edited documents by running the full config parse, but
//! parsing is the option crate's job and service must not
//! depend on option. The composition roots (engine, ffi,
//! box) register the parser once at startup; ui transforms
//! call [`parse_config`]. Unregistered use is an explicit
//! error, never a silent skip of validation.

use std::sync::OnceLock;

/// Full config parse: JSON text -> stable Options, error
/// text preserved from the parser.
pub type ConfigParser = fn(&str) -> Result<common::Options, String>;

static PARSER: OnceLock<ConfigParser> = OnceLock::new();

/// Register the config parser (idempotent; first
/// registration wins, all composition roots register the
/// same parser).
pub fn register_config_parser(parser: ConfigParser) {
    let _ = PARSER.set(parser);
}

/// Parse a config document through the registered parser.
pub fn parse_config(input: &str) -> Result<common::Options, String> {
    match PARSER.get() {
        Some(parser) => parser(input),
        None => Err("config parser not registered".to_string()),
    }
}
