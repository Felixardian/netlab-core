#![allow(deprecated)]
//! Endpoints (official: `protocol/wireguard/endpoint.go`,
//! `protocol/masque/`, `protocol/openvpn/`, `protocol/openconnect/`,
//! `protocol/ikev2/`, `protocol/sstp/`, `protocol/tailscale/`; registration in
//! `include/registry.go` EndpointRegistry).
//!
//! WireGuard, MASQUE (CONNECT-IP), OpenVPN, OpenConnect, IKEv2 and SSTP
//! run on the generic userspace inner stack in `stack` (official:
//! `transport/device` + sing-tun stack). Tailscale runs the
//! in-tree Rust node (`tailscale` + `tailscale-node`); the former
//! Go tsnet sidecar was removed and selecting it errors explicitly.

pub mod dtls;
pub mod ikev2;
pub mod masque;
pub mod on_demand;
pub mod openconnect;
pub mod openvpn;
pub mod sstp;
pub mod stack;
pub mod system_device;
pub mod tailcat;
pub mod tailscale;
pub mod wireguard;
