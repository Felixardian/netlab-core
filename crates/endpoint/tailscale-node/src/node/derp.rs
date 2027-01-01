//! Control maps belong to one node. Only this host owns region selection and
//! the ordered list of TLS profiles used by its dialer.
use std::{net::IpAddr, num::NonZeroU32};
use ts_control::{DerpMap, DerpRegion};
use ts_derp::{IpUsage, RegionId, RegionInfo, ServerConnInfo, TlsValidationConfig};

const CUSTOM: u32 = 900;

pub struct DerpServer {
    pub host: String,
    pub port: u16,
    pub stun: u16,
}

#[derive(Default)]
pub struct DerpPolicy {
    pub region: u32,
    pub servers: Vec<DerpServer>,
    pub disable_control: bool,
}

impl DerpPolicy {
    pub(super) fn home(&self) -> Option<RegionId> {
        NonZeroU32::new(if self.servers.is_empty() {
            self.region
        } else {
            CUSTOM
        })
        .map(RegionId)
    }

    fn custom(&self) -> DerpRegion {
        let servers = self
            .servers
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let (ipv4, ipv6) = match node.host.parse::<IpAddr>() {
                    Ok(IpAddr::V4(ip)) => (IpUsage::FixedAddr(ip), IpUsage::Disable),
                    Ok(IpAddr::V6(ip)) => (IpUsage::Disable, IpUsage::FixedAddr(ip)),
                    Err(_) => (IpUsage::UseDns, IpUsage::UseDns),
                };
                ServerConnInfo {
                    hostname: node.host.clone(),
                    https_port: if node.port == 0 { 443 } else { node.port },
                    stun_port: Some(if node.stun == 0 { 3478 } else { node.stun }),
                    ipv4,
                    ipv6,
                    stun_only: false,
                    supports_port_80: false,
                    tls_validation_config: TlsValidationConfig::Host(index),
                }
            })
            .collect();
        DerpRegion {
            info: RegionInfo {
                name: CUSTOM.to_string(),
                code: CUSTOM.to_string(),
                no_measure_no_home: false,
            },
            servers,
        }
    }

    pub(super) fn project(
        &self,
        map: &mut Option<DerpMap>,
        first: bool,
        relay: Option<&dyn super::Relay>,
    ) {
        if !first && map.is_none() {
            return;
        }
        if self.disable_control {
            *map = Some(DerpMap::new());
        }
        if !self.servers.is_empty() {
            map.get_or_insert_with(DerpMap::new)
                .insert(self.home().unwrap(), self.custom());
        }
        // The optional relay must never probe a suppressed or overwritten server.
        if let Some(relay) = relay {
            let mut addresses = Vec::new();
            for server in map.iter().flat_map(|m| m.values()).flat_map(|r| &r.servers) {
                let Some(port) = server.stun_port else {
                    continue;
                };
                if let IpUsage::FixedAddr(ip) = server.ipv4 {
                    addresses.push((ip, port).into());
                }
                if let IpUsage::FixedAddr(ip) = server.ipv6 {
                    addresses.push((ip, port).into());
                }
                if addresses.len() >= 4 {
                    break;
                }
            }
            addresses.truncate(4);
            relay.set_stun(addresses);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_merge_suppress_and_preserve_absent_deltas() {
        let mut policy = DerpPolicy {
            servers: vec![
                DerpServer {
                    host: "relay.invalid".into(),
                    port: 0,
                    stun: 0,
                },
                DerpServer {
                    host: "2001:db8::1".into(),
                    port: 8443,
                    stun: 4567,
                },
            ],
            ..Default::default()
        };
        let home = policy.home().unwrap();
        assert_eq!(home.0.get(), 900);
        let mut first = None;
        policy.project(&mut first, true, None);
        let custom = first.unwrap().remove(&home).unwrap();
        assert_eq!(custom.servers[0].https_port, 443);
        assert_eq!(custom.servers[0].stun_port, Some(3478));
        assert_eq!(custom.servers[1].https_port, 8443);
        assert_eq!(custom.servers[1].stun_port, Some(4567));
        assert!(matches!(custom.servers[1].ipv4, IpUsage::Disable));
        assert!(matches!(
            custom.servers[1].tls_validation_config,
            TlsValidationConfig::Host(1)
        ));
        let mut delta = None;
        policy.project(&mut delta, false, None);
        assert!(delta.is_none());
        let other = RegionId(NonZeroU32::new(7).unwrap());
        let mut conflict = custom.clone();
        conflict.servers.clear();
        let mut update = Some(DerpMap::from([(home, conflict.clone()), (other, conflict)]));
        policy.project(&mut update, false, None);
        assert_eq!(update.as_ref().unwrap()[&home], custom);
        assert!(update.as_ref().unwrap().contains_key(&other));
        policy.disable_control = true;
        policy.project(&mut update, false, None);
        assert_eq!(update.as_ref().unwrap().len(), 1);
        policy.servers.clear();
        policy.project(&mut update, true, None);
        assert!(update.unwrap().is_empty());
        assert!(policy.home().is_none());
        policy.disable_control = false;
        policy.region = 7;
        assert_eq!(policy.home(), Some(other));
    }
}
