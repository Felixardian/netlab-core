//! Inbound startup and connection dispatch.
//!
//! Reference (official): `box.go` inbound start stages,
//! `common/listener` (TCP/UDP default 127.0.0.1),
//! `route/route.go` InboundDetour injection with loop
//! detection, per-protocol `protocol/*/inbound.go` listener
//! wiring (TLS -> transport -> protocol).

mod dispatch;
mod proxy_protocol;
mod start;
