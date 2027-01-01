use super::*;
use futures_util::StreamExt;
use netlab_acl::AclAction;
use netlab_exit_node::ExitReason;
use netlab_peer_state::Phase;
use serde_json::{Value, json};
use ts_dataplane::async_tokio::DataPlane;
use ts_packet::PacketMut;
use ts_packetfilter::{FilterExt, IpProto, PacketInfo};
use ts_runtime::policy::Offline;
use ts_transport::{PeerId, UdpEndpoint};

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

const BASE: &str = r#"{"type":"tailscale","ephemeral":true}"#;
const IMPORT: &str =
    r#"{"type":"tailscale","ephemeral":true,"accept_routes":true,"exit_node":"auto"}"#;

fn rule(action: AclAction, src: &str, dst: &str) -> AclRule {
    AclRule {
        action,
        src: vec![src.into()],
        dst: vec![dst.into()],
    }
}

fn node(n: u8, routes: &[&str]) -> Value {
    let v4 = format!("100.64.0.{n}/32");
    let v6 = format!("fd7a:115c:a1e0::{n}/128");
    let mut allowed = vec![v4.as_str(), v6.as_str()];
    allowed.extend_from_slice(routes);
    json!({"ID":n,"StableID":format!("p{n}"),"Name":format!("n{n}.lab.test."),
           "Online":true,"Addresses":[v4,v6],"AllowedIPs":allowed,"Tags":[format!("tag:t{n}")]})
}

fn full(peers: Vec<Value>) -> Value {
    json!({"Node":node(1,&[]),"Peers":peers,"PacketFilter":[{
        "SrcIPs":["*"],"IPProto":[6,17],
        "DstPorts":[{"IP":"*","Ports":{"First":1,"Last":65535}}]
    }]})
}

// The official reader decodes the length-prefixed stream, including the
// full-vs-delta semantics and the null-vs-empty packet filter distinction.
async fn decode(body: Value) -> ts_control::StateUpdate {
    let encoded = serde_json::to_vec(&body).unwrap();
    let mut frame = (encoded.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(&encoded);
    let stream = ts_control::client::map_stream(frame.as_slice());
    futures_util::pin_mut!(stream);
    stream.next().await.expect("synthetic map rejected")
}

struct Lab {
    policy: Arc<Policy>,
    runtime: Offline,
    public: Value,
}

impl Lab {
    async fn new(json: &str, local: LocalPolicy) -> Self {
        let Prepared { device, policy, .. } = Prepared::parse(json, local, false, false).unwrap();
        let runtime = Offline::start(policy.clone(), &device.key_state)
            .await
            .unwrap();
        let public = json!(
            tailscale::keys::NodeState::from(&device.key_state)
                .node_keys
                .public
        );
        Self {
            policy,
            runtime,
            public,
        }
    }
    async fn apply(&mut self, mut map: Value) -> Arc<DataPlane> {
        if let Some(me) = map.get_mut("Node") {
            me["Key"] = self.public.clone();
        }
        timeout(
            Duration::from_secs(5),
            self.runtime.apply(decode(map).await),
        )
        .await
        .unwrap()
        .unwrap()
    }
    async fn stop(self) {
        timeout(Duration::from_secs(5), self.runtime.shutdown())
            .await
            .unwrap()
            .unwrap();
    }
}

fn routed(dp: &ts_dataplane::DataPlane, address: &str) -> Option<PeerId> {
    let packet = match ip(address) {
        IpAddr::V4(addr) => {
            let mut p = PacketMut::new(20);
            p[0] = 0x45;
            p[16..20].copy_from_slice(&addr.octets());
            p
        }
        IpAddr::V6(addr) => {
            let mut p = PacketMut::new(40);
            p[0] = 0x60;
            p[24..40].copy_from_slice(&addr.octets());
            p
        }
    };
    dp.or_out.route([packet]).to_wireguard.into_keys().next()
}

#[tokio::test]
async fn validation_precedes_device_and_reports_multiple_problems() {
    let invalid = r#"{"type":"tailscale","hostname":"-bad","advertise_routes":["bad"],
        "listen_port":17,"state_directory":"x","exit_node_allow_lan_access":true}"#;
    let result = Node::start(
        invalid,
        LocalPolicy::default(),
        String::new(),
        Underlay::default(),
    )
    .await;
    let Err(StartError::Configuration(errors)) = result else {
        panic!("preflight skipped")
    };
    for field in [
        "hostname",
        "advertise_routes[0]",
        "exit_node_allow_lan_access",
    ] {
        assert!(errors.iter().any(|e| e.field == field));
    }
    assert!(matches!(
        Node::start(
            BASE,
            LocalPolicy::default(),
            String::new(),
            Underlay::default()
        )
        .await,
        Err(StartError::MissingEnrollment)
    ));
    assert!(
        validate(
            r#"{"type":"tailscale","unknown":true}"#,
            LocalPolicy::default()
        )
        .is_err()
    );
    #[cfg(all(unix, not(target_os = "android")))]
    assert!(
        validate(
            r#"{"type":"tailscale","listen_port":17}"#,
            LocalPolicy::default()
        )
        .is_ok()
    );
    let cfg = Prepared::parse(
        r#"{"type":"tailscale","tag":"e","ephemeral":true,
        "hostname":"  lab-node ","advertise_tags":[" tag:lab "]}"#,
        LocalPolicy::default(),
        false,
        false,
    )
    .unwrap();
    assert!(cfg.device.ephemeral);
    assert_eq!(cfg.device.requested_hostname.as_deref(), Some("lab-node"));
    assert_eq!(cfg.device.requested_tags, ["tag:lab"]);
    // A host crypto provider never makes validation stricter.
    assert!(
        validate_with_crypto(
            r#"{"type":"tailscale","ephemeral":true}"#,
            LocalPolicy::default(),
            true
        )
        .is_ok()
    );
}

/// Restart with `auth_key` still configured must resume the
/// enrolled identity (enrollment ignored), not fail with
/// `Exists`; only a missing identity creates, and
/// busy/crypto failures never fall back to creation.
#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn open_identity_resumes_before_creating() {
    use crate::identity::{Error as IdentityError, LocalCipher, StorageOptions};
    struct Failing;
    impl StorageCrypto for Failing {
        fn seal(&self, _: &[u8], _: &[u8]) -> CryptoResult<Vec<u8>> {
            Err(CryptoError::Unavailable)
        }
        fn open(&self, _: &[u8], _: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
            Err(CryptoError::Invalidated)
        }
    }
    let root = std::env::temp_dir().join(format!("ts-node-{:032x}", rand::random::<u128>()));
    std::fs::create_dir(&root).unwrap();
    let options = StorageOptions {
        state_dir: "state".into(),
        ephemeral: false,
    };
    let provider = || Some(Arc::new(LocalCipher::new(&[0x5a; 32])) as Arc<dyn StorageCrypto>);
    // Missing without enrollment and without interactive
    // login: terminal Missing, nothing created.
    assert!(matches!(
        open_identity(&options, &root, provider(), false, false),
        Err(IdentityError::Missing)
    ));
    assert!(!root.join("state").exists());
    // Missing without enrollment but with interactive login:
    // creates and seals a persistent identity, presents no
    // credential (browser login instead).
    let (identity, use_enrollment) =
        open_identity(&options, &root, provider(), false, true).unwrap();
    assert!(!use_enrollment);
    assert!(root.join("state").join("identity.sealed").exists());
    // While the lease is held, a second opener gets Busy and
    // must not fall back to creation.
    assert!(matches!(
        open_identity(&options, &root, provider(), true, true),
        Err(IdentityError::Busy)
    ));
    drop(identity);
    // Restart mid-login (still no credential): resumes the
    // same identity instead of creating a second one.
    let (identity, use_enrollment) =
        open_identity(&options, &root, provider(), false, true).unwrap();
    assert!(!use_enrollment);
    drop(identity);
    // Restart with the credential still configured: resumes,
    // enrollment ignored.
    let (identity, use_enrollment) =
        open_identity(&options, &root, provider(), true, true).unwrap();
    assert!(!use_enrollment);
    drop(identity);
    // A failing provider is terminal too, and the stored
    // identity survives for the correct provider.
    assert!(matches!(
        open_identity(
            &options,
            &root,
            Some(Arc::new(Failing) as Arc<dyn StorageCrypto>),
            true,
            true
        ),
        Err(IdentityError::Crypto(CryptoError::Invalidated))
    ));
    let (identity, use_enrollment) =
        open_identity(&options, &root, provider(), true, true).unwrap();
    assert!(!use_enrollment);
    drop(identity);
    std::fs::remove_dir_all(&root).unwrap();
}

/// Interactive login phase machine: a login URL is reported
/// while pending, clears on the authorized edge, and the
/// identity authorized()/self_map() step runs once.
#[cfg(all(unix, not(target_os = "android")))]
#[tokio::test]
async fn interactive_login_phase_machine_and_identity_transition() {
    use crate::identity::{LocalCipher, StorageOptions};
    let mut auth = AuthMachine::new();
    assert_eq!(auth.status(), AuthStatus::Starting);
    assert_eq!(auth.status().auth_url(), "");
    assert!(auth.observe_login_url("https://login.example/a".into()));
    assert_eq!(auth.status().state_name(), "NeedsLogin");
    assert_eq!(auth.status().auth_url(), "https://login.example/a");
    // Same URL again: no change; a fresh URL replaces it.
    assert!(!auth.observe_login_url("https://login.example/a".into()));
    assert!(auth.observe_login_url("https://login.example/b".into()));
    // Authorized edge fires once and clears the URL.
    assert!(auth.observe_authorized());
    assert_eq!(auth.status(), AuthStatus::Starting);
    assert_eq!(auth.status().auth_url(), "");
    assert!(!auth.observe_authorized());
    // A late login URL must not regress an authorizing node.
    assert!(!auth.observe_login_url("https://login.example/c".into()));
    auth.mark_ready();
    assert_eq!(auth.status(), AuthStatus::Ready);
    assert_eq!(auth.status().state_name(), "Running");

    // Identity side of the same transition, from a fresh
    // interactive creation: begin -> authorized -> self map
    // (synthetic node view) admits access, and the sealed
    // record resumes afterwards.
    let root = std::env::temp_dir().join(format!("ts-node-{:032x}", rand::random::<u128>()));
    std::fs::create_dir(&root).unwrap();
    let options = StorageOptions {
        state_dir: "state".into(),
        ephemeral: false,
    };
    let provider = || Some(Arc::new(LocalCipher::new(&[0x5a; 32])) as Arc<dyn StorageCrypto>);
    let (mut identity, use_enrollment) =
        open_identity(&options, &root, provider(), false, true).unwrap();
    assert!(!use_enrollment);
    let cfg = identity.begin().unwrap();
    assert!(!cfg.ephemeral);
    identity.authorized().unwrap();
    let keys = tailscale::keys::NodeState::from(&cfg.key_state);
    // Synthetic self map through the official map decoder,
    // carrying this identity's node key.
    let mut map = full(vec![]);
    map["Node"]["Key"] = json!(keys.node_keys.public);
    let view = decode(map).await.node.expect("self node in map");
    assert!(view.node_key == keys.node_keys.public);
    identity.self_map(&view).unwrap();
    assert!(identity.access().is_ok());
    drop(identity);
    let (identity, use_enrollment) =
        open_identity(&options, &root, provider(), false, true).unwrap();
    assert!(!use_enrollment);
    drop(identity);
    std::fs::remove_dir_all(&root).unwrap();
}

/// StartError keeps the storage category and renders a
/// readable, path-free message; Missing without enrollment
/// or interactive login has its own explicit wording.
#[test]
fn start_error_categories_are_diagnosable() {
    assert!(
        StartError::MissingIdentity
            .to_string()
            .contains("interactive")
    );
    assert!(
        StartError::MissingEnrollment
            .to_string()
            .contains("auth_key")
    );
    #[cfg(unix)]
    {
        use crate::identity::{Error as IdentityError, IoDetail};
        for (error, needle) in [
            (IdentityError::Missing, "no stored identity"),
            (IdentityError::Busy, "busy"),
            (IdentityError::UnsafePath, "unsafe"),
            (
                IdentityError::Crypto(CryptoError::Invalidated),
                "Invalidated",
            ),
            (IdentityError::Io(IoDetail::from_errno(13)), "errno 13"),
        ] {
            let text = StartError::Storage(error).to_string();
            assert!(text.contains(needle), "{text}");
            assert!(!text.contains("identity.sealed"), "{text}");
        }
    }
}

#[tokio::test]
async fn direct_dual_stack_and_dns_with_subnets_disabled() {
    let mut lab = Lab::new(BASE, LocalPolicy::default()).await;
    let plane = lab
        .apply(full(vec![node(2, &["192.0.2.0/24", "0.0.0.0/0", "::/0"])]))
        .await;
    let expected = vec![ip("100.64.0.2"), ip("fd7a:115c:a1e0::2")];
    for query in ["N2", " n2.LaB.Test. "] {
        assert_eq!(lab.policy.resolve(query).as_ref(), Some(&expected));
    }
    assert_eq!(lab.policy.resolve("n2.foreign.test"), None);
    let dp = plane.inner().await;
    let peer = routed(&dp, "100.64.0.2").unwrap();
    assert_eq!(routed(&dp, "fd7a:115c:a1e0::2"), Some(peer));
    for address in ["192.0.2.7", "203.0.113.1", "2001:db8::1"] {
        assert_eq!(lab.policy.route(ip(address)), None);
        assert_eq!(routed(&dp, address), None);
    }
    assert_eq!(
        lab.policy.peer_state("p2").unwrap().phase,
        Phase::Connecting
    );
    drop(dp);
    lab.stop().await;
}

#[tokio::test]
async fn longest_prefix_and_exit_follow_selected_peer_in_overlay() {
    let mut lab = Lab::new(IMPORT, LocalPolicy::default()).await;
    let plane = lab
        .apply(full(vec![
            node(3, &["10.23.0.0/16", "2001:db8:5::/48", "0.0.0.0/0", "::/0"]),
            node(2, &["10.0.0.0/8", "0.0.0.0/0", "::/0"]),
        ]))
        .await;
    let dp = plane.inner().await;
    let a = routed(&dp, "100.64.0.2").unwrap();
    let b = routed(&dp, "100.64.0.3").unwrap();
    assert_ne!(a, b);
    for (address, owner, slot) in [
        ("10.23.4.5", "p3", b),
        ("10.24.1.1", "p2", a),
        ("2001:db8:5::1", "p3", b),
        ("203.0.113.5", "p2", a),
        ("2001:db8:6::1", "p2", a),
    ] {
        assert_eq!(lab.policy.route(ip(address)).as_deref(), Some(owner));
        assert_eq!(routed(&dp, address), Some(slot));
    }
    assert_eq!(routed(&dp, "100.64.0.1"), None);
    assert_eq!(routed(&dp, "100.64.0.99"), None);
    drop(dp);
    lab.stop().await;
}

#[tokio::test]
async fn online_delta_failover_retention_removal_and_reappearance() {
    let mut lab = Lab::new(IMPORT, LocalPolicy::default()).await;
    let routes = ["0.0.0.0/0", "::/0"];
    lab.apply(full(vec![node(2, &routes), node(3, &routes)]))
        .await;
    assert_eq!(lab.policy.exit().active.as_deref(), Some("p2"));
    let plane = lab.apply(json!({"OnlineChange":{"2":false}})).await;
    assert_eq!(lab.policy.peer_state("p2").unwrap().phase, Phase::Offline);
    assert_eq!(lab.policy.exit().active.as_deref(), Some("p3"));
    let dp = plane.inner().await;
    assert_eq!(routed(&dp, "100.64.0.2"), None);
    assert_eq!(routed(&dp, "203.0.113.17"), routed(&dp, "100.64.0.3"));
    drop(dp);
    lab.apply(json!({"OnlineChange":{"2":true}})).await;
    assert_eq!(lab.policy.exit().active.as_deref(), Some("p3"));
    lab.apply(json!({"PeersRemoved":[3]})).await;
    assert_eq!(lab.policy.peer_state("p3").unwrap().phase, Phase::Removed);
    assert_eq!(lab.policy.exit().active.as_deref(), Some("p2"));
    assert!(lab.policy.resolve("n3").is_none());
    lab.apply(json!({"PeersChanged":[node(3,&[])]})).await;
    assert_eq!(
        lab.policy.peer_state("p3").unwrap().phase,
        Phase::Connecting
    );
    lab.apply(json!({"Peers":[]})).await;
    assert_eq!(lab.policy.exit().active, None);
    assert_eq!(lab.policy.route(ip("203.0.113.17")), None);
    lab.stop().await;
}

#[tokio::test]
async fn pinned_family_and_lan_exclusion_never_fall_back_to_another_exit() {
    let cfg = r#"{"type":"tailscale","ephemeral":true,"exit_node":" p3 ",
        "exit_node_allow_lan_access":true,"accept_routes":true}"#;
    let mut lab = Lab::new(
        cfg,
        LocalPolicy {
            lan: vec!["192.168.4.0/24".parse().unwrap()],
            ..Default::default()
        },
    )
    .await;
    let plane = lab
        .apply(full(vec![
            node(2, &["::/0", "0.0.0.0/0", "192.168.4.0/25"]),
            node(3, &["0.0.0.0/0"]),
        ]))
        .await;
    let dp = plane.inner().await;
    assert_eq!(lab.policy.exit().reason, ExitReason::UserSelected);
    assert_eq!(lab.policy.route(ip("203.0.113.8")).as_deref(), Some("p3"));
    assert_eq!(routed(&dp, "203.0.113.8"), routed(&dp, "100.64.0.3"));
    for addr in ["192.168.4.4", "192.168.4.200", "2001:db8::9"] {
        assert_eq!(lab.policy.route(ip(addr)), None);
        assert_eq!(routed(&dp, addr), None);
    }
    drop(dp);
    lab.apply(json!({"OnlineChange":{"3":false}})).await;
    assert_eq!(lab.policy.exit().reason, ExitReason::SelectedOffline);
    assert!(lab.policy.route(ip("203.0.113.8")).is_none());
    lab.stop().await;
}

#[tokio::test]
async fn acl_intersection_revocation_and_no_tag_inheritance() {
    let local = LocalPolicy {
        rules: vec![
            rule(AclAction::Deny, "tag:t2", "*:22"),
            rule(AclAction::Accept, "tag:t2", "tag:t1:22,443"),
        ],
        ..Default::default()
    };
    let mut lab = Lab::new(IMPORT, local).await;
    let plane = lab.apply(full(vec![node(2, &["10.0.0.0/8"])])).await;
    let packet = |src: &str, port| PacketInfo {
        src: ip(src),
        dst: ip("100.64.0.1"),
        ip_proto: IpProto::TCP,
        port,
    };
    let dp = plane.inner().await;
    for (src, port, verdict) in [
        ("100.64.0.2", 443, true),
        ("100.64.0.2", 22, false),
        ("100.64.0.2", 80, false),
        ("10.0.0.4", 443, false),
        ("100.64.0.9", 443, false),
    ] {
        assert_eq!(dp.packet_filter.can_access(&packet(src, port), []), verdict);
    }
    drop(dp);
    lab.apply(json!({"PacketFilter":[]})).await;
    let pkt = packet("100.64.0.2", 443);
    assert!(lab.policy.inbound(pkt.src, pkt.dst, pkt.port).allowed);
    assert!(!plane.inner().await.packet_filter.can_access(&pkt, []));
    lab.stop().await;
}

#[tokio::test]
async fn self_only_updates_rename_and_concurrent_instance_isolation() {
    let (mut a, mut b) = tokio::join!(
        Lab::new(BASE, LocalPolicy::default()),
        Lab::new(
            r#"{"type":"tailscale","ephemeral":true,"accept_dns":false}"#,
            LocalPolicy::default()
        )
    );
    tokio::join!(
        a.apply(full(vec![node(2, &[])])),
        b.apply(full(vec![node(3, &[])]))
    );
    assert!(a.policy.resolve("n2").is_some());
    assert!(b.policy.resolve("n3").is_none());
    assert!(a.policy.route(ip("100.64.0.3")).is_none());
    let mut me = node(1, &[]);
    me["Name"] = json!("self.changed.test.");
    a.apply(json!({"Node":me})).await;
    assert!(a.policy.resolve("n2").is_none());
    assert!(a.policy.resolve("n2.lab.test.").is_some());
    let mut renamed = node(2, &[]);
    renamed["Name"] = json!("renamed.changed.test.");
    a.apply(json!({"PeersChanged":[renamed]})).await;
    assert!(a.policy.resolve("renamed").is_some());
    assert!(a.policy.resolve("n2.lab.test.").is_none());
    tokio::join!(a.stop(), b.stop());
}

// Only replace the physical underlay with queues. Feed complete IP packets
// through the device actors' installed overlay, tunnel, filters and delivery.
fn udp(port: u16, dst: [u8; 4]) -> PacketMut {
    let mut p = PacketMut::new(32);
    p[0] = 0x45;
    p[2..4].copy_from_slice(&32u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[100, 64, 0, 2]);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&41000u16.to_be_bytes());
    p[22..24].copy_from_slice(&port.to_be_bytes());
    p[24..26].copy_from_slice(&12u16.to_be_bytes());
    p[28..32].copy_from_slice(b"test");
    let sum = p[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|v| u16::from_be_bytes([v[0], v[1]]) as u32)
        .sum::<u32>();
    let sum = (sum & 0xffff) + (sum >> 16);
    p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    p
}

#[tokio::test]
async fn two_encrypted_planes_only_deliver_the_permitted_datagram() {
    encrypted_delivery(false).await;
}

#[tokio::test]
async fn two_encrypted_planes_subnet_delivery_checks_control_and_local_acl() {
    encrypted_delivery(true).await;
}

async fn encrypted_delivery(subnet: bool) {
    let routes: &[&str] = if subnet { &["10.6.2.0/24"] } else { &[] };
    let dst = if subnet {
        [10, 6, 2, 5]
    } else {
        [100, 64, 0, 1]
    };
    let mut receiver = Lab::new(
        if subnet {
            r#"{"type":"tailscale","ephemeral":true,"advertise_routes":["10.6.2.0/24"]}"#
        } else {
            BASE
        },
        LocalPolicy {
            rules: vec![rule(
                AclAction::Accept,
                "tag:t2",
                if subnet { "*:443" } else { "tag:t1:443" },
            )],
            ..Default::default()
        },
    )
    .await;
    let mut sender = Lab::new(
        r#"{"type":"tailscale","ephemeral":true,"accept_routes":true}"#,
        LocalPolicy::default(),
    )
    .await;
    let mut a = node(1, routes);
    let mut b = node(2, &[]);
    a["Key"] = receiver.public.clone();
    b["Key"] = sender.public.clone();
    let mut send_map = full(vec![a]);
    send_map["Node"] = b.clone();
    let mut recv_map = full(vec![b]);
    recv_map["Node"] = node(1, routes);
    let rx = receiver.apply(recv_map).await;
    let tx = sender.apply(send_map).await;
    {
        let mut left = tx.inner().await;
        let mut right = rx.inner().await;
        let next_left = routed(&left, "100.64.0.1").unwrap();
        let next_right = routed(&right, "100.64.0.2").unwrap();
        let sink = UdpEndpoint("192.0.2.1:9900".parse().unwrap());
        left.ur_out.table.insert(next_left, (1.into(), sink.into()));
        right
            .ur_out
            .table
            .insert(next_right, (1.into(), sink.into()));
        let init: Vec<_> = left
            .process_outbound(vec![udp(443, dst), udp(22, dst)])
            .to_peers
            .into_values()
            .flatten()
            .collect();
        assert_eq!(init.len(), 1);
        let response: Vec<_> = right
            .process_inbound(init)
            .to_peers
            .into_values()
            .flatten()
            .collect();
        assert_eq!(response.len(), 1);
        let data: Vec<_> = left
            .process_inbound(response)
            .to_peers
            .into_values()
            .flatten()
            .collect();
        assert_eq!(data.len(), 2);
        let delivered = right.process_inbound(data).to_local;
        let packets = delivered.into_values().flatten().collect::<Vec<_>>();
        assert_eq!(packets.len(), 1);
        assert!(packets[0].as_ref() == udp(443, dst).as_ref());
    }
    assert_eq!(
        receiver.policy.peer_state("p2").unwrap().phase,
        Phase::Online
    );
    tokio::join!(receiver.stop(), sender.stop());
}

#[test]
fn port_mapping_has_no_shared_lease_and_only_returns_actions() {
    use netlab_portmap::{PortmapAction::*, PortmapEvent::*, Protocol::*};
    let mut mapping = PortMapping::default();
    assert_eq!(mapping.event(NetworkChanged, 0), [Probe(Pcp)]);
    assert_eq!(
        mapping.event(
            ProbeResult {
                protocol: Pcp,
                success: false
            },
            1
        ),
        [Probe(NatPmp)]
    );
    assert_eq!(
        mapping.event(
            LeaseGranted {
                protocol: NatPmp,
                external_port: 40000,
                ttl_secs: 60
            },
            2
        ),
        [ScheduleRetry(30)]
    );
    assert_eq!(mapping.retry_due(), [Renew(NatPmp)]);
    assert!(PortMapping::default().retry_due().is_empty());
    assert_eq!(mapping.event(NetworkChanged, 3), [Release, Probe(Pcp)]);
}

#[tokio::test]
async fn replacing_routes_never_steals_host_addresses_or_an_unselected_default() {
    let mut lab = Lab::new(
        r#"{"type":"tailscale","ephemeral":true,"accept_routes":true}"#,
        LocalPolicy::default(),
    )
    .await;
    let plane = lab
        .apply(full(vec![
            node(
                2,
                &[
                    "100.64.0.3/32",
                    "100.64.0.0/10",
                    "192.0.2.0/24",
                    "0.0.0.0/0",
                ],
            ),
            node(3, &["192.0.2.0/24", "::/0"]),
        ]))
        .await;
    let dp = plane.inner().await;
    let a = routed(&dp, "100.64.0.2").unwrap();
    let b = routed(&dp, "100.64.0.3").unwrap();
    assert_ne!(a, b);
    assert_eq!(routed(&dp, "192.0.2.10"), Some(a));
    assert_eq!(routed(&dp, "203.0.113.2"), None);
    assert_eq!(routed(&dp, "2001:db8::2"), None);
    assert_eq!(routed(&dp, "100.64.0.7"), None);
    drop(dp);
    lab.apply(json!({"PeersChanged":[node(2,&[])]})).await;
    let dp = plane.inner().await;
    assert_eq!(routed(&dp, "192.0.2.10"), Some(b));
    assert_eq!(lab.policy.route(ip("192.0.2.10")).as_deref(), Some("p3"));
    drop(dp);
    lab.stop().await;
}

#[test]
fn node_shutdown_32_runtimes() {
    // Isolate the process-wide panic hook from Rust's parallel test runner.
    use std::sync::atomic::{AtomicUsize, Ordering};
    const CHILD: &str = "SLICE_OFFLINE_ROUNDS";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .env(CHILD, "1")
            .args([
                "--exact",
                "node::tests::node_shutdown_32_runtimes",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(status.status.success());
        assert!(String::from_utf8_lossy(&status.stdout).contains("node releases=32 panics=0"));
        assert!(status.stderr.is_empty());
        return;
    }
    static PANICS: AtomicUsize = AtomicUsize::new(0);
    std::panic::set_hook(Box::new(|_| {
        PANICS.fetch_add(1, Ordering::SeqCst);
    }));
    for _ in 0..32 {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_time()
            .build()
            .unwrap();
        let weak = rt.block_on(async {
            let mut lab = Lab::new(IMPORT, LocalPolicy::default()).await;
            let weak = Arc::downgrade(&lab.policy);
            lab.apply(full(vec![node(2, &["0.0.0.0/0", "::/0"])])).await;
            assert!(lab.policy.route(ip("203.0.113.1")).is_some());
            lab.apply(json!({"PeersRemoved":[2]})).await;
            assert!(lab.policy.route(ip("203.0.113.1")).is_none());
            lab.stop().await;
            weak
        });
        drop(rt);
        assert!(weak.upgrade().is_none());
    }
    assert_eq!(PANICS.load(Ordering::SeqCst), 0);
    println!("node releases=32 panics=0");
}

#[tokio::test]
async fn no_forwarding_before_self_or_after_identity_mismatch() {
    let mut lab = Lab::new(IMPORT, LocalPolicy::default()).await;
    let plane = lab.apply(json!({"Peers":[node(2,&["0.0.0.0/0"])]})).await;
    assert!(lab.policy.resolve("n2").is_none());
    assert!(lab.policy.route(ip("100.64.0.2")).is_none());
    lab.apply(json!({"Node":node(1,&[])})).await;
    assert!(lab.policy.resolve("n2").is_some());
    assert!(lab.policy.route(ip("203.0.113.12")).is_some());
    let bad = decode(json!({"Node":node(1,&[])})).await;
    lab.runtime.apply(bad).await.unwrap();
    assert!(lab.policy.resolve("n2").is_none());
    assert!(lab.policy.route(ip("100.64.0.2")).is_none());
    assert_eq!(routed(&*plane.inner().await, "203.0.113.12"), None);
    lab.stop().await;
}

#[tokio::test]
async fn exit_rtt_changes_the_live_table_and_ignores_wrong_key_or_epoch() {
    let mut lab = Lab::new(IMPORT, LocalPolicy::default()).await;
    let mut first = node(2, &["0.0.0.0/0", "::/0"]);
    let mut second = node(3, &["0.0.0.0/0", "::/0"]);
    let a = tailscale::keys::NodeState::from(&tailscale::Config::default().key_state)
        .disco_keys
        .public;
    let b = tailscale::keys::NodeState::from(&tailscale::Config::default().key_state)
        .disco_keys
        .public;
    first["DiscoKey"] = json!(a);
    second["DiscoKey"] = json!(b);
    let plane = lab.apply(full(vec![first, second])).await;
    let (left, right) = {
        let dp = plane.inner().await;
        (
            routed(&dp, "100.64.0.2").unwrap(),
            routed(&dp, "100.64.0.3").unwrap(),
        )
    };
    let ms = |value| Some(Duration::from_millis(value));
    lab.runtime.rtt(left, a, 0, ms(120)).await.unwrap();
    lab.runtime.rtt(right, b, 99, ms(1)).await.unwrap();
    lab.runtime.rtt(right, a, 0, ms(1)).await.unwrap();
    assert_eq!(lab.policy.exit().active.as_deref(), Some("p2"));
    lab.runtime.rtt(right, b, 0, ms(100)).await.unwrap();
    assert_eq!(lab.policy.exit().active.as_deref(), Some("p2"));
    lab.runtime.rtt(right, b, 0, ms(99)).await.unwrap();
    assert_eq!(lab.policy.exit().active.as_deref(), Some("p3"));
    {
        let dp = plane.inner().await;
        assert_eq!(routed(&dp, "203.0.113.8"), Some(right));
        assert_eq!(routed(&dp, "2001:db8::7"), Some(right));
    }
    lab.runtime.rtt(right, b, 0, None).await.unwrap();
    assert_eq!(lab.policy.exit().active.as_deref(), Some("p2"));
    lab.apply(json!({"PeersRemoved":[3]})).await;
    lab.runtime.rtt(right, b, 0, ms(1)).await.unwrap();
    assert_eq!(lab.policy.exit().active.as_deref(), Some("p2"));
    lab.stop().await;
}

#[tokio::test]
async fn dns_view_preserves_omitted_deltas_and_clears_explicit_empty() {
    let mut lab = Lab::new(BASE, LocalPolicy::default()).await;
    let mut initial = full(vec![node(2, &[])]);
    initial["DNSConfig"] = json!({"Proxied":true,"Domains":["lab.test"],
        "Resolvers":[{"Addr":"100.64.0.2"}],
        "Routes":{"test.":null,"nested.test.":[{"Addr":"100.64.0.2:5353"}]},
        "ExtraRecords":[{"Name":"alias.lab.test.","Type":"A","Value":"192.0.2.9"}]});
    lab.apply(initial).await;
    let view = lab.policy.snapshot().unwrap();
    assert_eq!(view.dns.resolvers, ["100.64.0.2:53"]);
    assert_eq!(view.dns.routes[0].0, "nested.test");
    assert_eq!(view.dns.routes[0].1, ["100.64.0.2:5353"]);
    assert!(view.dns.routes[1].1.is_empty());
    assert_eq!(
        lab.policy.resolve("ALIAS.lab.test"),
        Some(vec![ip("192.0.2.9")])
    );
    assert_eq!(lab.policy.resolve("n1.lab.test").unwrap().len(), 2);
    lab.apply(json!({"OnlineChange":{"2":false}})).await;
    assert_eq!(lab.policy.snapshot().unwrap().dns.search, ["lab.test"]);
    lab.apply(json!({"DNSConfig":{}})).await;
    assert!(lab.policy.snapshot().unwrap().dns.resolvers.is_empty());
    assert!(lab.policy.resolve("n2.lab.test").is_none());
    lab.stop().await;
}

#[tokio::test]
async fn service_map_wire_advertisement_grants_and_revocation() {
    use ts_runtime::policy::NodePolicy;
    let mut lab = Lab::new(
        BASE,
        LocalPolicy {
            advertisement: Advertisement {
                peer_api: Some(4444),
                ssh_keys: vec!["synthetic".into()],
            },
            ..Default::default()
        },
    )
    .await;
    let mut host = ts_control_serde::HostInfo::default();
    lab.policy.host_info(&mut host);
    let host = serde_json::to_value(host).unwrap();
    assert_eq!(host["sshHostKeys"][0], "synthetic");
    assert_eq!(host["Services"][0]["Proto"], "peerapi4");
    assert_eq!(host["Services"][1]["Proto"], "peerapi6");
    let mut initial = full(vec![node(2, &[])]);
    initial["Node"]["Key"] = lab.public.clone();
    initial["Node"]["User"] = json!(7);
    initial["Node"]["CapMap"] =
        json!({"https://tailscale.com/cap/file-sharing":null,"https://tailscale.com/cap/ssh":null});
    initial["SSHPolicy"] = json!({"rules":[]});
    initial["Peers"][0]["Hostinfo"] = json!({"OS":"linux","sshHostKeys":["test-key"],"Services":[{"Proto":"peerapi4","Port":4444}]});
    initial["Peers"][0]["User"] = json!(8);
    let grant = json!({"PacketFilters":{"files":[{"SrcIPs":["100.64.0.2"],"CapGrant":[{"Dsts":["100.64.0.1/32"],"CapMap":{"https://tailscale.com/cap/file-send":null,"https://tailscale.com/cap/file-sharing-target":null}}]}]}});
    let mut wire = Vec::new();
    for map in [
        initial,
        grant,
        json!({"PacketFilters":{"files":null},"SSHPolicy":{}}),
        json!({"PeersRemoved":[2]}),
    ] {
        let encoded = serde_json::to_vec(&map).unwrap();
        wire.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        wire.extend_from_slice(&encoded);
    }
    let policy = lab.policy.clone();
    let stream = ts_control::client::map_stream_with(wire.as_slice(), |f, first| {
        policy.observe_map(f, first)
    });
    futures_util::pin_mut!(stream);
    for index in 0..4 {
        lab.runtime
            .apply(stream.next().await.unwrap())
            .await
            .unwrap();
        let view = policy.snapshot().unwrap();
        assert!(view.me.services.file_sharing && view.me.services.ssh);
        if index == 3 {
            assert!(view.peers.is_empty());
            break;
        }
        let p = &view.peers[0].services;
        assert_eq!(p.os, "linux");
        assert_eq!(p.keys, ["test-key"]);
        assert_eq!(p.api[0].to_string(), "100.64.0.2:4444");
        assert_eq!(p.receive_from, index == 1);
        assert_eq!(p.send_to, index == 1);
        assert_eq!(view.ssh_policy.unwrap()["rules"].is_array(), index < 2);
    }
    lab.stop().await;
}

#[tokio::test]
async fn advertisement_requires_matching_self_approval_and_obeys_withdrawal() {
    use ts_runtime::policy::NodePolicy;
    let mut lab = Lab::new(
        r#"{"type":"tailscale","ephemeral":true,"advertise_routes":["10.6.2.9/24","10.6.2.0/24","2001:db8:1::5/64"],"advertise_exit_node":true}"#,
        LocalPolicy {
            rules: vec![rule(AclAction::Accept, "*", "*:*")],
            lan: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        },
    ).await;
    let mut host = ts_control_serde::HostInfo::default();
    lab.policy.host_info(&mut host);
    let value = serde_json::to_value(host).unwrap();
    assert_eq!(
        value["RoutableIPs"],
        json!(["10.6.2.0/24", "2001:db8:1::/64", "0.0.0.0/0", "::/0"])
    );
    assert!(value.get("RoutableIps").is_none() && value.get("PeerRelay").is_none());
    let policy = lab.policy.clone();
    let allowed = |dst: &str| {
        policy
            .inbound(
                ip(if dst.contains(':') {
                    "fd7a:115c:a1e0::2"
                } else {
                    "100.64.0.2"
                }),
                ip(dst),
                443,
            )
            .allowed
    };
    lab.apply(full(vec![node(2, &[])])).await;
    assert!(!allowed("10.6.2.5") && !allowed("203.0.113.9"));
    let mut update = full(vec![node(2, &[])]);
    update["Node"] = node(1, &["10.6.2.0/24", "2001:db8:1::/64", "0.0.0.0/0", "::/0"]);
    lab.apply(update).await;
    for dst in [
        "10.6.2.5",
        "2001:db8:1::5",
        "203.0.113.9",
        "2001:db8:2::3",
        "100.64.0.1",
    ] {
        assert!(allowed(dst), "{dst}");
    }
    for dst in [
        "10.6.3.5",
        "192.168.1.2",
        "192.0.2.1",
        "100.64.0.3",
        "127.0.0.1",
        "::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(!allowed(dst), "{dst}");
    }
    assert!(policy.replace_lan(vec!["::/0".parse().unwrap()]).is_err());
    policy
        .replace_lan(vec!["203.0.113.0/24".parse().unwrap()])
        .unwrap();
    assert!(!allowed("203.0.113.9"));
    lab.apply(json!({"Node":node(1,&[])})).await;
    assert!(!allowed("10.6.2.5") && !allowed("2001:db8:1::5"));
    lab.stop().await;
}

#[test]
fn direct_sdk_does_not_accept_default_as_subnet_or_dual_exit() {
    for config in [
        r#"{"type":"tailscale","ephemeral":true,"advertise_routes":["0.0.0.0/0"]}"#,
        r#"{"type":"tailscale","ephemeral":true,"advertise_routes":["::/0"]}"#,
        r#"{"type":"tailscale","ephemeral":true,"advertise_exit_node":true,"exit_node":"auto"}"#,
    ] {
        assert!(validate(config, LocalPolicy::default()).is_err());
    }
}

#[tokio::test]
async fn peer_relay_needs_current_disco_owner_and_explicit_grant() {
    use ts_runtime::policy::NodePolicy;
    #[derive(Default)]
    struct Probe(std::sync::Mutex<Vec<[u8; 32]>>);
    impl Relay for Probe {
        fn allocate(&self, sender: [u8; 32], body: &[u8]) -> Option<Vec<u8>> {
            self.0.lock().unwrap().push(sender);
            Some(body.to_vec())
        }
        fn retain(&self, allowed: &[[u8; 32]]) {
            self.0.lock().unwrap().retain(|k| allowed.contains(k));
        }
    }
    let relay = Arc::new(Probe::default());
    let mut lab = Lab::new(
        BASE,
        LocalPolicy {
            relay: Some(relay.clone()),
            ..Default::default()
        },
    )
    .await;
    let policy = lab.policy.clone();
    let mut host = ts_control_serde::HostInfo::default();
    policy.host_info(&mut host);
    let host = serde_json::to_value(&host).unwrap();
    assert_eq!(host["PeerRelay"], true);
    assert!(host.get("RoutableIPs").is_none());
    let mut initial = full(vec![node(2, &[])]);
    initial["Node"]["Key"] = lab.public.clone();
    let key = tailscale::keys::DiscoKeyPair::random().public;
    initial["Peers"][0]["DiscoKey"] = json!(key);
    let sender = key.to_x25519_dalek().to_bytes();
    let grant = json!({"PacketFilters":{"relay":[{"SrcIPs":["100.64.0.2"],"CapGrant":[{"Dsts":["100.64.0.1/32"],"CapMap":{"tailscale.com/cap/relay":null}}]}]}});
    let mut disabled = initial["Node"].clone();
    disabled["CapMap"] = json!({"disable-relay-server":null});
    let mut wire = Vec::new();
    for map in [
        initial,
        grant.clone(),
        json!({"PacketFilters":{"relay":null}}),
        grant,
        json!({"Node":disabled}),
    ] {
        let encoded = serde_json::to_vec(&map).unwrap();
        wire.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        wire.extend(encoded);
    }
    let stream = ts_control::client::map_stream_with(wire.as_slice(), |f, first| {
        policy.observe_map(f, first)
    });
    futures_util::pin_mut!(stream);
    for permitted in [false, true, false, true, false] {
        lab.runtime
            .apply(stream.next().await.unwrap())
            .await
            .unwrap();
        assert!(policy.allocate_relay([0; 32], b"test").is_none());
        assert_eq!(policy.allocate_relay(sender, b"test").is_some(), permitted);
        assert_eq!(!relay.0.lock().unwrap().is_empty(), permitted);
    }
    lab.stop().await;
}
