//! JNI adapters for a host-owned underlay. No device registration over JNI.
//! Rust callers pass network(handle) to Device::new_with_underlay and logout.
use crate::netmon::{
    NetworkEvent, PortmapAction, PortmapEvent, ProtectHook, Protocol, Resolver, SocketHandle,
    SocketKind, Underlay,
};
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JClass, JObject, JObjectArray, JValue},
    sys::{jint, jlong},
};
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    os::fd::AsRawFd,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::{Arc, LazyLock, Mutex, Weak},
};
use tokio::sync::Semaphore;

struct Host {
    vm: JavaVM,
    object: GlobalRef,
    dns_slots: Arc<Semaphore>,
}
struct Callbacks(Weak<Host>);

impl Host {
    // A callback can also originate on an already-attached Java worker. Clear
    // exceptions here and discard *all* local refs at the end of each call.
    fn invoke<T>(
        &self,
        f: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> jni::errors::Result<T>,
    ) -> Option<T> {
        let mut env = self.vm.attach_current_thread().ok()?;
        let result = env.with_local_frame(64, |env| f(env, self.object.as_obj()));
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
            return None;
        }
        result.ok()
    }
}

impl ProtectHook for Callbacks {
    fn protect(&self, fd: SocketHandle<'_>, _: SocketKind, epoch: u64) -> bool {
        self.0
            .upgrade()
            .and_then(|host| {
                host.invoke(|env, obj| {
                    env.call_method(
                        obj,
                        "prepare",
                        "(IJ)Z",
                        &[JValue::Int(fd.as_raw_fd()), JValue::Long(epoch as jlong)],
                    )?
                    .z()
                })
            })
            .unwrap_or(false)
    }
}

fn dns_failure() -> io::Error {
    io::Error::new(io::ErrorKind::AddrNotAvailable, "host resolution failed")
}

impl Resolver for Callbacks {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        epoch: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            let owner = self.0.upgrade().ok_or_else(dns_failure)?;
            let slots = owner.dns_slots.clone();
            drop(owner);
            let permit = slots.acquire_owned().await.map_err(|_| dns_failure())?;
            let owner = self.0.clone();
            let name = host.to_owned();
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let owner = owner.upgrade().ok_or_else(dns_failure)?;
                owner
                    .invoke(|env, obj| {
                        let name = env.new_string(name)?;
                        let result = env
                            .call_method(
                                obj,
                                "resolve",
                                "(Ljava/lang/String;J)[[B",
                                &[JValue::Object(&name), JValue::Long(epoch as jlong)],
                            )?
                            .l()?;
                        if result.is_null() {
                            return Ok(None);
                        }
                        let array = JObjectArray::from(result);
                        let count = env.get_array_length(&array)?;
                        if !(1..=32).contains(&count) {
                            return Ok(None);
                        }
                        let mut ips = Vec::with_capacity(count as usize);
                        for i in 0..count {
                            let bytes = JByteArray::from(env.get_object_array_element(&array, i)?);
                            if bytes.is_null() || !matches!(env.get_array_length(&bytes)?, 4 | 16) {
                                return Ok(None);
                            }
                            let bytes = env.convert_byte_array(bytes)?;
                            let ip = match <[u8; 4]>::try_from(bytes.as_slice()) {
                                Ok(v4) => IpAddr::from(v4),
                                Err(_) => match <[u8; 16]>::try_from(bytes.as_slice()) {
                                    Ok(v6) => IpAddr::from(v6),
                                    Err(_) => return Ok(None),
                                },
                            };
                            ips.push(ip);
                        }
                        Ok(Some(ips))
                    })
                    .flatten()
                    .ok_or_else(dns_failure)
            })
            .await
            .map_err(|_| dns_failure())?
        })
    }
}

struct Entry {
    network: Underlay,
    _host: Arc<Host>,
}

// Handles never wrap or alias Java pointers. No registry lock spans a callback.
static NEXT: Mutex<i64> = Mutex::new(1);
static INSTANCES: LazyLock<Mutex<HashMap<i64, Entry>>> = LazyLock::new(Default::default);

pub fn network(handle: i64) -> Option<Underlay> {
    Some(INSTANCES.lock().ok()?.get(&handle)?.network.clone())
}

fn boundary<T>(failure: T, run: impl FnOnce() -> Option<T>) -> T {
    catch_unwind(AssertUnwindSafe(run))
        .ok()
        .flatten()
        .unwrap_or(failure)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_net_netlab_probe_contract_UnderlayBridge_nativeCreate(
    mut env: JNIEnv<'_>,
    _: JClass<'_>,
    callback: JObject<'_>,
) -> jlong {
    boundary(0, || {
        if callback.is_null() {
            return None;
        }
        let result = (|| -> jni::errors::Result<_> {
            let class = env.get_object_class(&callback)?;
            env.get_method_id(&class, "prepare", "(IJ)Z")?;
            env.get_method_id(&class, "resolve", "(Ljava/lang/String;J)[[B")?;
            Ok(Arc::new(Host {
                vm: env.get_java_vm()?,
                object: env.new_global_ref(&callback)?,
                dns_slots: Arc::new(Semaphore::new(4)),
            }))
        })();
        if env.exception_check().unwrap_or(true) {
            let _ = env.exception_clear();
            return None;
        }
        let host = result.ok()?;
        let callbacks = Arc::new(Callbacks(Arc::downgrade(&host)));
        let network = Underlay::new(callbacks.clone(), callbacks);
        let id = {
            let mut next = NEXT.lock().ok()?;
            let id = *next;
            *next = id.checked_add(1)?;
            id
        };
        INSTANCES.lock().ok()?.insert(
            id,
            Entry {
                network,
                _host: host,
            },
        );
        Some(id)
    })
}

fn protocol(n: jint) -> Option<Protocol> {
    match n {
        1 => Some(Protocol::Pcp),
        2 => Some(Protocol::NatPmp),
        3 => Some(Protocol::Upnp),
        _ => None,
    }
}
fn encode(actions: Vec<PortmapAction>) -> i64 {
    let bit = |p| match p {
        Protocol::Pcp => 1,
        Protocol::NatPmp => 2,
        Protocol::Upnp => 4,
    };
    actions.into_iter().fold(0, |work, action| {
        work | match action {
            PortmapAction::Release => 1,
            PortmapAction::Probe(p) => bit(p) << 1,
            PortmapAction::Renew(p) => bit(p) << 4,
            PortmapAction::ScheduleRetry(delay) => i64::from(delay) << 8,
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_net_netlab_probe_contract_UnderlayBridge_nativeNetworkEvent(
    _: JNIEnv<'_>,
    _: JClass<'_>,
    id: jlong,
    epoch: jlong,
    code: jint,
) -> jint {
    boundary(-1, || {
        let event = NetworkEvent::try_from(code).ok()?;
        let work = network(id)?.publish(epoch.try_into().ok()?, event).ok()?;
        Some(encode(work) as jint)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_net_netlab_probe_contract_UnderlayBridge_nativePortmap(
    _: JNIEnv<'_>,
    _: JClass<'_>,
    id: jlong,
    epoch: jlong,
    code: jint,
    proto: jint,
    port: jint,
    ttl: jint,
) -> jlong {
    boundary(-1, || {
        let result = match code {
            0 => None,
            1 | 2 => Some(PortmapEvent::ProbeResult {
                protocol: protocol(proto)?,
                success: code == 1,
            }),
            3 if port > 0 && ttl > 0 => Some(PortmapEvent::LeaseGranted {
                protocol: protocol(proto)?,
                external_port: port.try_into().ok()?,
                ttl_secs: ttl.try_into().ok()?,
            }),
            4 => Some(PortmapEvent::LeaseExpired),
            5 => Some(PortmapEvent::RenewFailed {
                protocol: protocol(proto)?,
            }),
            _ => return None,
        };
        Some(encode(
            network(id)?.portmap(epoch.try_into().ok()?, result).ok()?,
        ))
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_net_netlab_probe_contract_UnderlayBridge_nativeLastProtectFailure(
    _: JNIEnv<'_>,
    _: JClass<'_>,
    id: jlong,
) -> jlong {
    boundary(-1, || {
        Some(network(id)?.last_protect_failure().unwrap_or(0) as jlong)
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_net_netlab_probe_contract_UnderlayBridge_nativeClose(
    _: JNIEnv<'_>,
    _: JClass<'_>,
    id: jlong,
) -> jint {
    boundary(-1, || {
        let entry = INSTANCES.lock().ok()?.remove(&id)?;
        entry.network.close();
        Some(0)
    })
}

// Host JVM tests only. No DNS fallback, destination, connect, or packet send.
#[cfg(all(feature = "bridge-checks", not(target_os = "android")))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_net_netlab_probe_contract_BridgeCheck_exercise(
    _: JNIEnv<'_>,
    _: JClass<'_>,
    id: jlong,
) -> jint {
    boundary(-1, || {
        let net = network(id)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        runtime.block_on(async {
            let ips = net.resolve("offline.invalid", 1).await.ok()?;
            if ips.len() != 2 || !ips.iter().all(|ip| ip.ip().is_loopback()) {
                return None;
            }
            match net.bind_udp((std::net::Ipv4Addr::LOCALHOST, 0).into()) {
                Ok(_) => Some(0),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Some(1),
                _ => None,
            }
        })
    })
}
