#![allow(deprecated)]
//! Endpoints (official: `protocol/wireguard/endpoint.go`,
//! `protocol/masque/`, `protocol/openvpn/`, `protocol/openconnect/`,
//! `protocol/ikev2/`, `protocol/tailscale/`; registration in
//! `include/registry.go` EndpointRegistry).
//!
//! WireGuard, MASQUE (CONNECT-IP), OpenVPN, OpenConnect and IKEv2
//! run on the generic userspace inner stack in `stack` (official:
//! `transport/device` + sing-tun stack). Tailscale is tsnet (Go)
//! upstream; it is modeled/validated in `option` and errors
//! explicitly at start — no fake implementation.

pub mod dtls;
pub mod ikev2;
pub mod ikev2_auth;
pub mod masque;
pub mod on_demand;
pub mod openconnect;
pub mod openvpn;
pub mod stack;
pub mod wireguard;
