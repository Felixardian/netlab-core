//! Structured logging / connection tracing placeholder.
//!
//! Official sing-box has `log/` with per-connection context ids.
//! Not ported yet: the kernel currently reports errors through
//! `CoreError` only. This module reserves the crate boundary so
//! tracing can land without another restructure.
