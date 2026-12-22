#![allow(deprecated)]
//! Endpoints (official: `protocol/wireguard/endpoint.go`,
//! `protocol/masque/`, `protocol/openvpn/`, `protocol/openconnect/`,
//! `protocol/ikev2/`, `protocol/sstp/`, `protocol/tailscale/`; registration in
//! `include/registry.go` EndpointRegistry).
//!
//! WireGuard, MASQUE (CONNECT-IP), OpenVPN, OpenConnect, IKEv2 and SSTP
//! run on the generic userspace inner stack in `stack` (official:
//! `transport/device` + sing-tun stack). Tailscale runs the Go
//! tsnet stack in a self-written sidecar shared library loaded
//! on demand (`tailscale` + `crates/endpoint/tsnet-go/`); a missing
//! library is an explicit start error, never a fake node.

pub mod dtls;
pub mod ikev2;
pub mod ikev2_auth;
pub mod masque;
pub mod on_demand;
pub mod openconnect;
pub mod openvpn;
pub mod sstp;
pub mod stack;
pub mod system_device;
pub mod tailscale;
pub mod wireguard;
