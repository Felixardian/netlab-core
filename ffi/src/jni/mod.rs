//! Android JNI thin layer over the C-ABI surface
//! (`#[cfg(target_os = "android")]` only; desktop builds never
//! link the `jni` crate).
//!
//! Kotlin side (SBR client, not in this repo):
//!
//! ```kotlin
//! package com.sbr.box.core
//!
//! interface PlatformCallbacks {
//!     fun protectSocket(fd: Int, destination: String?): Boolean
//!     fun openTun(tag: String, optionsJson: String): Int // fd or -1
//!     fun getInterfacesJson(): String?
//!     fun readWifiState(): Array<String>? // [ssid, bssid]
//!     fun findConnectionOwnerJson(ipProtocol: Int, source: String,
//!         sourcePort: Int, destination: String,
//!         destinationPort: Int): String?
//!     fun sendNotification(identifier: String, typeName: String,
//!         typeId: Int, title: String, body: String,
//!         openUrl: String): Boolean
//!     fun clearDnsCache()
//!     // LocalDNSTransport (libbox): null raw = unavailable;
//!     // lookup returns newline-separated addresses.
//!     fun localDnsRaw(): Boolean?
//!     fun localDnsExchange(query: ByteArray): ByteArray?
//!     fun localDnsLookup(network: String, domain: String): String?
//!     fun onLog(level: Int, message: String)
//!     fun onClashMode(mode: String)
//!     fun onSelect(group: String, member: String)
//! }
//!
//! object SingBoxNative {
//!     init { System.loadLibrary("singbox_ffi") }
//!     external fun nativeVersion(): String
//!     external fun nativeCheckConfig(config: String) // throws
//!     external fun nativeCreate(config: String,
//!         callbacks: PlatformCallbacks?): Long
//!     external fun nativeStart(handle: Long)
//!     external fun nativeStop(handle: Long)
//!     external fun nativeReload(handle: Long, config: String)
//!     external fun nativeDestroy(handle: Long)
//!     external fun nativeSelectOutbound(handle: Long,
//!         group: String, member: String)
//!     external fun nativeUrlTest(handle: Long, group: String): String
//!     external fun nativeSetClashMode(handle: Long, mode: String)
//!     external fun nativeClashMode(handle: Long): String
//!     external fun nativeGroups(handle: Long): String
//!     external fun nativeOutbounds(handle: Long): String
//!     external fun nativeProviders(handle: Long): String
//!     external fun nativeRefreshProvider(handle: Long, tag: String)
//!     external fun nativeRuleSets(handle: Long): String
//!     external fun nativeRefreshRuleSet(handle: Long, tag: String)
//!     external fun nativeConnections(handle: Long): String
//!     external fun nativeStatus(handle: Long): String
//!     external fun nativeUpdateHostEnvironment(handle: Long, json: String)
//!     external fun nativeRefreshPlatformState(handle: Long)
//!     external fun nativeUpdateDefaultInterface(handle: Long,
//!         name: String, index: Int, type: Int,
//!         expensive: Boolean, constrained: Boolean)
//!     // R5 fail-closed protect gate: state 1 starting /
//!     // 2 running / 3 stopping / 4 stopped / 5 revoked;
//!     // routesWithdrawn confirms VPN routes no longer
//!     // capture egress. No service lock: safe inside
//!     // openTun and during blocking start/stop.
//!     external fun nativeSetVpnLifecycle(handle: Long,
//!         state: Int, routesWithdrawn: Boolean)
//!     // SBR ui_* transforms (batches 1-2); add returns JSON
//!     // {"config","added","skipped"}, subscription apply returns
//!     // {"config","tags","added","skipped","warnings"}.
//!     external fun nativeUiDefaultConfig(): String
//!     external fun nativeUiParseNodes(content: String): String
//!     external fun nativeUiAddConfigNodes(config: String,
//!         nodes: String, defaultProfile: Boolean): String
//!     external fun nativeUiSetConfigNode(config: String,
//!         tag: String, node: String): String
//!     external fun nativeUiRemoveConfigNodes(config: String,
//!         tags: String, defaultProfile: Boolean): String
//!     external fun nativeUiPreserveConfigNodes(previous: String,
//!         edited: String): String
//!     external fun nativeUiApplySubscriptionNodes(config: String,
//!         subscription: String, previousTags: String,
//!         defaultProfile: Boolean): String
//!     external fun nativeUiRetainSubscriptionNodes(config: String,
//!         tags: String): String
//!     external fun nativeUiApplyProviderSubscription(
//!         config: String, provider: String, groups: String): String
//!     external fun nativeUiRemoveProviderSubscription(
//!         config: String, tag: String): String
//!     external fun nativeUiListConfigProviders(config: String): String
//!     // SBR ui_* batch 3.
//!     external fun nativeUiSetLanProxyEnabled(config: String,
//!         enabled: Boolean, initialPort: Int): String
//!     external fun nativeUiReadLanProxyListeners(config: String,
//!         interfaceAddressesJson: String): String
//!     external fun nativeUiRemoveRetiredCaptureOptions(
//!         config: String): String
//!     external fun nativeUiDecodeProfileContent(
//!         data: ByteArray): String // ProfileContent JSON
//!     external fun nativeUiWarpTaskCreate(): Long
//!     external fun nativeUiWarpTaskRegister(task: Long,
//!         name: String, httpVersion: Int): String
//!     external fun nativeUiWarpTaskRegisterWireGuard(task: Long,
//!         name: String): String
//!     external fun nativeUiWarpTaskClose(task: Long)
//!     external fun nativeUiWarpTaskDestroy(task: Long)
//!     external fun nativeUiHttpTaskCreate(): Long
//!     external fun nativeUiHttpTaskProfileGet(task: Long,
//!         url: String, userAgent: String): String
//!     external fun nativeUiHttpTaskClose(task: Long)
//!     external fun nativeUiHttpTaskDestroy(task: Long)
//!     external fun nativeUiDescribeProfileModule(config: String,
//!         id: String): String
//!     external fun nativeUiDescribeProfileModulePanels(
//!         config: String): String
//!     external fun nativeUiStopCapture()
//!     external fun nativeUiReadCaptureStatus(handle: Long): String
//!     external fun nativeUiGenerateCaptureCa(
//!         publicKeyDer: ByteArray, signer: CaptureSigner): String
//!     external fun nativeUiSetScriptNotificationHandler(
//!         handle: Long, handler: ScriptNotificationHandler?)
//!     // SBR ui_* runtime diagnostics (running service).
//!     external fun nativeUiListProviders(handle: Long): String
//!     external fun nativeUiUpdateProvider(handle: Long, tag: String)
//!     external fun nativeUiRuleSetUpdateTaskCreate(
//!         handle: Long, tag: String): Long
//!     external fun nativeUiRuleSetUpdateTaskRun(task: Long)
//!     external fun nativeUiRuleSetUpdateTaskClose(task: Long)
//!     external fun nativeUiRuleSetUpdateTaskJoin(task: Long)
//!     external fun nativeUiRuleSetUpdateTaskDestroy(task: Long)
//!     external fun nativeUiServiceWarpTaskCreate(handle: Long): Long
//!     external fun nativeUiListDnsTransports(handle: Long): String
//!     external fun nativeUiClearDnsCache(handle: Long)
//!     external fun nativeUiQueryDns(handle: Long,
//!         request: String): String
//!     external fun nativeUiTestRouteMatch(handle: Long,
//!         request: String): String
//!     external fun nativeUiProbeEndpoint(handle: Long,
//!         request: String): String
//! }
//!
//! interface CaptureSigner { fun sign(digest: ByteArray): ByteArray }
//! interface ScriptNotificationHandler {
//!     fun onScriptNotification(title: String, subtitle: String,
//!         body: String, url: String)
//! }
//! ```
//!
//! Errors throw `IllegalStateException` with the kernel message.
//! Callbacks run on kernel worker threads (attached to the JVM
//! per call); the Kotlin object is held via a global reference
//! until `nativeDestroy`.

use super::*;
use ::jni::objects::{GlobalRef, JClass, JObject, JObjectArray, JString, JValue};
use ::jni::sys::{jboolean, jint, jlong, jstring};
use ::jni::{JNIEnv, JavaVM};
use std::collections::HashMap;
use std::sync::Mutex as StdMutex;

// Split into submodules below (move-only refactor); the
// glob re-exports keep every `crate::...` path unchanged.
mod callbacks;
mod helpers;
mod native_capture;
mod native_core;
mod native_diag;
mod native_service;
mod native_ui_batch3;
mod native_ui_nodes;

#[allow(unused_imports)]
pub use callbacks::*;
#[allow(unused_imports)]
pub use helpers::*;
#[allow(unused_imports)]
pub use native_capture::*;
#[allow(unused_imports)]
pub use native_core::*;
#[allow(unused_imports)]
pub use native_diag::*;
#[allow(unused_imports)]
pub use native_service::*;
#[allow(unused_imports)]
pub use native_ui_batch3::*;
#[allow(unused_imports)]
pub use native_ui_nodes::*;
