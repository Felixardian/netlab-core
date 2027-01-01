/* sing-box-rust host interface: hub mode.
 *
 * A host talks to the kernel through a hub session: register
 * the platform callbacks once, open a session (Dart
 * ReceivePort or C callback), and exchange JSON messages.
 * Method table and semantics: ffi/README.md.
 *
 *   request:      {"jsonrpc":"2.0","id":1,"method":"service.status","params":{"service":1}}
 *   response:     {"jsonrpc":"2.0","id":1,"result":"<status JSON text>"}
 *   error:        {"jsonrpc":"2.0","id":1,"error":{"code":-32003,"message":"...","data":{"kind":"error","legacy_code":1}}}
 *   event:        {"jsonrpc":"2.0","method":"events.log","params":{"service":1,"level":4,"message":"..."}}
 *
 * Subscribe with method events.watch {"topics":["log",
 * "clash_mode","select","status"], ...}; cancel with
 * {"method":"$/cancel","params":{"id":<id>}} (best effort:
 * the response is dropped, blocking work is not interrupted).
 * One running service per process. Platform callbacks may
 * run on kernel worker threads and must not synchronously
 * call hub methods that need the same service's lock.
 * Buffer callbacks are snprintf-style: write NUL-terminated
 * UTF-8 JSON, return bytes needed including the NUL;
 * negative = error, 0 = no result (owner lookup only).
 */
#ifndef SINGBOX_FFI_H
#define SINGBOX_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SbService SbService;
typedef struct SbWarpTask SbWarpTask;
typedef struct SbHttpTask SbHttpTask;
typedef struct SbRuleSetUpdateTask SbRuleSetUpdateTask;

/* Reverse platform calls (libbox PlatformInterface). Any
 * field may be NULL; features needing a missing callback
 * fail explicitly. The struct is copied at registration;
 * user_data must outlive every service created with it.
 * on_log/on_clash_mode/on_select are ignored for
 * hub-created services (those are events.watch topics) and
 * only fire for services created through the deprecated
 * sbffi_service_create shim. */
typedef struct SbPlatformCallbacks {
    void *user_data;
    /* AutoDetectInterfaceControl: VpnService.protect(fd).
       destination is the dial destination IP as text (NULL
       when unknown) so the host can bind LAN destinations to
       the network holding their connected route first.
       Return 0 on success. */
    int32_t (*protect_socket)(void *user_data, int32_t fd,
                              const char *destination);
    /* OpenTun: apply TunOptions JSON (auto_route etc. are
       host-owned), return the tun fd in out_fd. Borrowed-fd
       contract: the host keeps ownership and closes it on
       stop; the kernel dups it. */
    int32_t (*open_tun)(void *user_data, const char *tag,
                        const char *tun_options_json, int32_t *out_fd);
    /* GetInterfaces: JSON array, snprintf-style. */
    int32_t (*get_interfaces)(void *user_data, char *buf, int32_t cap);
    /* ReadWIFIState: fill ssid/bssid; non-zero = unavailable. */
    int32_t (*read_wifi_state)(void *user_data, char *ssid_buf,
                               int32_t ssid_cap, char *bssid_buf,
                               int32_t bssid_cap);
    /* FindConnectionOwner: JSON object, snprintf-style,
       0 = unknown. */
    int32_t (*find_connection_owner)(void *user_data, int32_t ip_protocol,
                                     const char *source_address,
                                     int32_t source_port,
                                     const char *destination_address,
                                     int32_t destination_port, char *buf,
                                     int32_t cap);
    int32_t (*send_notification)(void *user_data, const char *identifier,
                                 const char *type_name, int32_t type_id,
                                 const char *title, const char *body,
                                 const char *open_url);
    int32_t (*cancel_notification)(void *user_data, const char *identifier,
                                   int32_t type_id);
    void (*clear_dns_cache)(void *user_data);
    /* Deprecated-shim services only; see above. level:
       0 panic .. 6 trace. */
    void (*on_log)(void *user_data, int32_t level, const char *message);
    void (*on_clash_mode)(void *user_data, const char *mode);
    void (*on_select)(void *user_data, const char *group, const char *member);
    /* LocalDNSTransport: raw returns 1 raw / 0 lookup /
       negative unavailable. Exchange: raw wire query in,
       response into out_buf; return 0 + *out_len, or 2 +
       needed *out_len when too small (kernel retries once),
       other non-zero = failure. Lookup: network "ip4"/"ip6",
       snprintf-style newline-separated addresses. On Android
       a local DNS server without these fails explicitly
       instead of looping into the TUN. */
    int32_t (*local_dns_raw)(void *user_data);
    int32_t (*local_dns_exchange)(void *user_data,
                                  const uint8_t *query,
                                  size_t query_len, uint8_t *out_buf,
                                  size_t out_cap, size_t *out_len);
    int32_t (*local_dns_lookup)(void *user_data, const char *network,
                                const char *domain, char *buf,
                                int32_t cap);
    /* ABI 4: host storage crypto for the native Tailscale
       persistent identity. Seal = authenticated-encrypt
       input under aad (fresh nonce; output nonce +
       ciphertext + tag), open = decrypt. The key stays with
       the host (Android keystore). Same buffer contract as
       local_dns_exchange: return 0 + *out_len, or 2 + needed
       *out_len when out is too small (kernel retries once),
       other non-zero = failure. Both must be set together;
       on Android a persistent identity without them fails
       explicitly instead of storing plaintext. */
    int32_t (*tailscale_seal)(void *user_data, const uint8_t *aad,
                              size_t aad_len, const uint8_t *input,
                              size_t input_len, uint8_t *out,
                              size_t out_cap, size_t *out_len);
    int32_t (*tailscale_open)(void *user_data, const uint8_t *aad,
                              size_t aad_len, const uint8_t *input,
                              size_t input_len, uint8_t *out,
                              size_t out_cap, size_t *out_len);
} SbPlatformCallbacks;

/* ---- Hub entry points (the whole host surface) ---- */

/* Register the platform host service.create uses unless its
 * params say "platform":"none". NULL clears it. */
void sbffi_hub_set_platform_host(const SbPlatformCallbacks *callbacks);

/* Dart_InitializeApiDL: call once with
 * NativeApi.initializeApiDLData before the first Dart
 * session. Returns 0 on success. */
int32_t sbffi_hub_init_dart_api(const void *data);

/* Open a session posting messages to a Dart ReceivePort as
 * Uint8List. Returns the session id, 0 if the Dart API was
 * not initialised or the port is not positive. */
uint64_t sbffi_hub_open(int64_t port);

/* Deliver one message; bytes valid only during the call.
 * Return false once the host is gone (ends the session). */
typedef bool (*SbHubDeliverFn)(void *user_data, const uint8_t *data,
                               size_t len);
/* Runs once when the core no longer holds the session. */
typedef void (*SbHubReleaseFn)(void *user_data);

/* Open a session delivering to a C callback, one message at
 * a time in order on the session's delivery thread, no kernel
 * lock held. The callback may reenter sbffi_hub_send/close
 * (enqueue only) but must not block waiting for another
 * message on its own session; blocking delays only this
 * session's bounded queue (events drop past the bound, a
 * response past the bound ends the session). Returning false
 * ends the session; release runs on the delivery thread once
 * the session ended and any delivery in progress returned.
 * A NULL deliver is refused (returns 0) and release still
 * runs with user_data. */
uint64_t sbffi_hub_open_callback(SbHubDeliverFn deliver, void *user_data,
                                 SbHubReleaseFn release);

/* Send one JSON message. Returns 1 when the session exists,
 * 0 when it does not. Oversized messages are answered
 * payload_too_large with a null id; the session goes on. */
int32_t sbffi_hub_send(uint64_t session, const uint8_t *data, size_t len);

/* Close a session. Never blocks on the receiver; closing
 * twice is harmless and closing inside the callback is safe. */
void sbffi_hub_close(uint64_t session);

#if defined(__unix__) || defined(__APPLE__)
/* Hand the core a TUN descriptor it takes ownership of.
 * The returned handle is named by tun.adoptFd params
 * {"service":...,"tag":...,"fd_handle":...}; 0 = rejected
 * (descriptor closed, except an invalid or already-adopted
 * number, which is left alone). */
uint64_t sbffi_hub_adopt_fd(int32_t fd);
#endif

/* Signer for the removed capture CA (shim only): sign the
 * 32-byte SHA-256 digest, write DER signature, set *sig_len. */
typedef int32_t (*SbCaptureSignFn)(void *user_data, const uint8_t *digest,
                                   size_t digest_len, uint8_t *sig_buf,
                                   size_t sig_cap, size_t *sig_len);
typedef void (*SbScriptNotificationFn)(void *user_data, const char *title,
                                       const char *subtitle,
                                       const char *body, const char *url);

/* ---- Deprecated sbffi_* shim ----
 * Compatibility only: each function forwards through hub
 * dispatch to the method named in ffi/README.md. Strings
 * out are heap, caller-owned, released with
 * sbffi_free_string (never free()). Return 0 ok / 1 error /
 * 2 invalid argument; err_out (if non-NULL) receives the
 * message. New hosts must use the hub. */
#if defined(__GNUC__) || defined(__clang__)
#define SBFFI_DEPRECATED __attribute__((deprecated("use the hub: sbffi_hub_* (ffi/README.md)")))
#else
#define SBFFI_DEPRECATED
#endif


/* -> core.abiVersion */
SBFFI_DEPRECATED uint32_t sbffi_abi_version(void);
/* -> config.check */
SBFFI_DEPRECATED int32_t sbffi_check_config(const char *config, char **err_out);
/* -> service.clashMode */
SBFFI_DEPRECATED int32_t sbffi_clash_mode(SbService *service, char **out_json, char **err_out);
/* -> service.clearLogs */
SBFFI_DEPRECATED int32_t sbffi_clear_logs(SbService *service, char **err_out);
/* -> service.closeConnection */
SBFFI_DEPRECATED int32_t sbffi_close_connection(SbService *service, const char *id, char **err_out);
/* -> service.closeConnections */
SBFFI_DEPRECATED int32_t sbffi_close_connections(SbService *service, char **err_out);
/* -> service.connections */
SBFFI_DEPRECATED int32_t sbffi_connections(SbService *service, char **out_json, char **err_out);
/* -> config.describeModule */
SBFFI_DEPRECATED int32_t sbffi_describe_module(const char *config, const char *id, char **out, char **err_out);
/* -> config.format */
SBFFI_DEPRECATED int32_t sbffi_format_config(const char *config, char **out, char **err_out);
/* -> core.freeString */
SBFFI_DEPRECATED void sbffi_free_string(char *ptr);
/* -> service.groups */
SBFFI_DEPRECATED int32_t sbffi_groups(SbService *service, char **out_json, char **err_out);
/* -> config.hasTunInbound */
SBFFI_DEPRECATED int32_t sbffi_has_tun_inbound(const char *config, int32_t *out_has_tun, char **err_out);
/* -> service.mitmGenerateCa */
SBFFI_DEPRECATED int32_t sbffi_mitm_generate_ca(char **out, char **err_out);
/* -> config.modulePanels */
SBFFI_DEPRECATED int32_t sbffi_module_panels(const char *config, char **out, char **err_out);
/* -> config.modules */
SBFFI_DEPRECATED int32_t sbffi_modules(const char *config, char **out, char **err_out);
/* -> config.needsMitmCa */
SBFFI_DEPRECATED int32_t sbffi_needs_mitm_ca(const char *config, int32_t *out_needs, char **err_out);
/* -> service.notifyScriptEvent */
SBFFI_DEPRECATED int32_t sbffi_notify_script_event(SbService *service, const char *event, char **err_out);
/* -> service.outbounds */
SBFFI_DEPRECATED int32_t sbffi_outbounds(SbService *service, char **out_json, char **err_out);
/* -> service.processingStatus */
SBFFI_DEPRECATED int32_t sbffi_processing_status(SbService *service, char **out, char **err_out);
/* -> service.providerHealthCheck */
SBFFI_DEPRECATED int32_t sbffi_provider_health_check(SbService *service, const char *tag, char **out_json, char **err_out);
/* -> service.providers */
SBFFI_DEPRECATED int32_t sbffi_providers(SbService *service, char **out_json, char **err_out);
/* -> service.refreshPlatformState */
SBFFI_DEPRECATED int32_t sbffi_refresh_platform_state(SbService *service, char **err_out);
/* -> service.refreshProvider */
SBFFI_DEPRECATED int32_t sbffi_refresh_provider(SbService *service, const char *tag, char **err_out);
/* -> service.refreshRuleSet */
SBFFI_DEPRECATED int32_t sbffi_refresh_rule_set(SbService *service, const char *tag, char **err_out);
/* -> service.ruleSets */
SBFFI_DEPRECATED int32_t sbffi_rule_sets(SbService *service, char **out_json, char **err_out);
/* -> service.runScriptTask */
SBFFI_DEPRECATED int32_t sbffi_run_script_task(SbService *service, const char *kind, int32_t index, char **err_out);
/* -> service.selectOutbound */
SBFFI_DEPRECATED int32_t sbffi_select_outbound(SbService *service, const char *group, const char *member, char **err_out);
/* -> service.sendNotification */
SBFFI_DEPRECATED int32_t sbffi_send_notification(SbService *service, const char *identifier, const char *type_name, int32_t type_id, const char *title, const char *body, const char *open_url, char **err_out);
/* -> service.create */
SBFFI_DEPRECATED SbService * sbffi_service_create(const char *config, const SbPlatformCallbacks *callbacks, char **err_out);
/* -> service.destroy */
SBFFI_DEPRECATED void sbffi_service_destroy(SbService *service);
/* -> service.reload */
SBFFI_DEPRECATED int32_t sbffi_service_reload(SbService *service, const char *config, char **err_out);
/* -> service.setMitmCa */
SBFFI_DEPRECATED int32_t sbffi_service_set_mitm_ca(SbService *service, const char *cert_pem, const char *key_pem, char **err_out);
/* -> service.setProcessingDirectory */
SBFFI_DEPRECATED int32_t sbffi_service_set_processing_directory(SbService *service, const char *directory, char **err_out);
/* -> service.setWorkingDirectory */
SBFFI_DEPRECATED int32_t sbffi_service_set_working_directory(SbService *service, const char *directory, char **err_out);
/* -> service.start */
SBFFI_DEPRECATED int32_t sbffi_service_start(SbService *service, char **err_out);
/* -> service.startedAt */
SBFFI_DEPRECATED int32_t sbffi_service_started_at(SbService *service, int64_t *out_started_at, char **err_out);
/* -> service.stop */
SBFFI_DEPRECATED int32_t sbffi_service_stop(SbService *service, char **err_out);
/* -> ui.clearDnsCache */
SBFFI_DEPRECATED int32_t sbffi_service_ui_clear_dns_cache(SbService *service, char **err_out);
/* -> ui.listDnsTransports */
SBFFI_DEPRECATED int32_t sbffi_service_ui_list_dns_transports(SbService *service, char **out, char **err_out);
/* -> ui.listProviders */
SBFFI_DEPRECATED int32_t sbffi_service_ui_list_providers(SbService *service, char **out, char **err_out);
/* -> ui.probeEndpoint */
SBFFI_DEPRECATED int32_t sbffi_service_ui_probe_endpoint(SbService *service, const char *request, char **out, char **err_out);
/* -> ui.queryDns */
SBFFI_DEPRECATED int32_t sbffi_service_ui_query_dns(SbService *service, const char *request, char **out, char **err_out);
/* -> ui.ruleSetUpdateTaskCreate */
SBFFI_DEPRECATED int32_t sbffi_service_ui_rule_set_update_task_create(SbService *service, const char *tag, SbRuleSetUpdateTask **out_task, char **err_out);
/* -> ui.testRouteMatch */
SBFFI_DEPRECATED int32_t sbffi_service_ui_test_route_match(SbService *service, const char *request, char **out, char **err_out);
/* -> ui.updateProvider */
SBFFI_DEPRECATED int32_t sbffi_service_ui_update_provider(SbService *service, const char *tag, char **err_out);
/* -> ui.serviceWarpTaskCreate */
SBFFI_DEPRECATED int32_t sbffi_service_ui_warp_task_create(SbService *service, SbWarpTask **out_task, char **err_out);
/* -> service.setClashMode */
SBFFI_DEPRECATED int32_t sbffi_set_clash_mode(SbService *service, const char *mode, char **err_out);
/* -> service.setVpnLifecycle */
SBFFI_DEPRECATED int32_t sbffi_set_vpn_lifecycle(SbService *service, int32_t state, int32_t routes_withdrawn, char **err_out);
/* -> service.setVpnLifecycle with generation tag (from service.status/start result);
   late reports from older generations are ignored */
int32_t sbffi_set_vpn_lifecycle_generation(SbService *service, int32_t state, int32_t routes_withdrawn, int64_t generation, char **err_out);
/* -> service.status */
SBFFI_DEPRECATED int32_t sbffi_status(SbService *service, char **out_json, char **err_out);
/* -> ui.addConfigNodes */
SBFFI_DEPRECATED int32_t sbffi_ui_add_config_nodes(const char *config, const char *nodes, int32_t default_profile, char **out, char **err_out);
/* -> ui.applyProviderSubscription */
SBFFI_DEPRECATED int32_t sbffi_ui_apply_provider_subscription(const char *config, const char *provider, const char *groups, char **out, char **err_out);
/* -> ui.applySubscriptionNodes */
SBFFI_DEPRECATED int32_t sbffi_ui_apply_subscription_nodes(const char *config, const char *subscription, const char *previous_tags, int32_t default_profile, char **out, char **err_out);
/* -> ui.decodeProfileContent */
SBFFI_DEPRECATED int32_t sbffi_ui_decode_profile_content(const uint8_t *data, size_t data_len, char **out, char **err_out);
/* -> ui.defaultConfig */
SBFFI_DEPRECATED int32_t sbffi_ui_default_config(char **out, char **err_out);
/* -> ui.describeProfileModule */
SBFFI_DEPRECATED int32_t sbffi_ui_describe_profile_module(const char *config, const char *id, char **out, char **err_out);
/* -> ui.describeProfileModulePanels */
SBFFI_DEPRECATED int32_t sbffi_ui_describe_profile_module_panels(const char *config, char **out, char **err_out);
/* -> ui.generateCaptureCa */
SBFFI_DEPRECATED int32_t sbffi_ui_generate_capture_ca(const uint8_t *public_key_der, size_t public_key_len, SbCaptureSignFn sign, void *user_data, char **out, char **err_out);
/* -> httpTask.close */
SBFFI_DEPRECATED void sbffi_ui_http_task_close(SbHttpTask *task);
/* -> httpTask.create */
SBFFI_DEPRECATED int32_t sbffi_ui_http_task_create(SbHttpTask **out_task, char **err_out);
/* -> httpTask.destroy */
SBFFI_DEPRECATED void sbffi_ui_http_task_destroy(SbHttpTask *task);
/* -> httpTask.profileGet */
SBFFI_DEPRECATED int32_t sbffi_ui_http_task_profile_get(SbHttpTask *task, const char *url, const char *user_agent, char **out, char **err_out);
/* -> ui.listConfigProviders */
SBFFI_DEPRECATED int32_t sbffi_ui_list_config_providers(const char *config, char **out, char **err_out);
/* -> ui.parseNodes */
SBFFI_DEPRECATED int32_t sbffi_ui_parse_nodes(const char *content, char **out, char **err_out);
/* -> ui.preserveConfigNodes */
SBFFI_DEPRECATED int32_t sbffi_ui_preserve_config_nodes(const char *previous, const char *edited, char **out, char **err_out);
/* -> ui.readCaptureStatus */
SBFFI_DEPRECATED int32_t sbffi_ui_read_capture_status(SbService *service, char **out, char **err_out);
/* -> ui.readLanProxyListeners */
SBFFI_DEPRECATED int32_t sbffi_ui_read_lan_proxy_listeners(const char *config, const char *interface_addresses, char **out, char **err_out);
/* -> ui.removeConfigNodes */
SBFFI_DEPRECATED int32_t sbffi_ui_remove_config_nodes(const char *config, const char *tags, int32_t default_profile, char **out, char **err_out);
/* -> ui.removeProviderSubscription */
SBFFI_DEPRECATED int32_t sbffi_ui_remove_provider_subscription(const char *config, const char *tag, char **out, char **err_out);
/* -> ui.removeRetiredCaptureOptions */
SBFFI_DEPRECATED int32_t sbffi_ui_remove_retired_capture_options(const char *config, char **out, char **err_out);
/* -> ui.retainSubscriptionNodes */
SBFFI_DEPRECATED int32_t sbffi_ui_retain_subscription_nodes(const char *config, const char *tags, char **out, char **err_out);
/* -> ruleSetUpdateTask.close */
SBFFI_DEPRECATED void sbffi_ui_rule_set_update_task_close(SbRuleSetUpdateTask *task);
/* -> ruleSetUpdateTask.destroy */
SBFFI_DEPRECATED void sbffi_ui_rule_set_update_task_destroy(SbRuleSetUpdateTask *task);
/* -> ruleSetUpdateTask.join */
SBFFI_DEPRECATED void sbffi_ui_rule_set_update_task_join(SbRuleSetUpdateTask *task);
/* -> ruleSetUpdateTask.run */
SBFFI_DEPRECATED int32_t sbffi_ui_rule_set_update_task_run(SbRuleSetUpdateTask *task, char **err_out);
/* -> ui.setConfigNode */
SBFFI_DEPRECATED int32_t sbffi_ui_set_config_node(const char *config, const char *tag, const char *node, char **out, char **err_out);
/* -> ui.setLanProxyEnabled */
SBFFI_DEPRECATED int32_t sbffi_ui_set_lan_proxy_enabled(const char *config, int32_t enabled, int32_t initial_port, char **out, char **err_out);
/* -> ui.setScriptNotificationHandler */
SBFFI_DEPRECATED int32_t sbffi_ui_set_script_notification_handler(SbService *service, SbScriptNotificationFn callback, void *user_data, char **err_out);
/* -> ui.stopCapture */
SBFFI_DEPRECATED int32_t sbffi_ui_stop_capture(void);
/* -> warpTask.close */
SBFFI_DEPRECATED void sbffi_ui_warp_task_close(SbWarpTask *task);
/* -> warpTask.create */
SBFFI_DEPRECATED int32_t sbffi_ui_warp_task_create(SbWarpTask **out_task, char **err_out);
/* -> warpTask.destroy */
SBFFI_DEPRECATED void sbffi_ui_warp_task_destroy(SbWarpTask *task);
/* -> warpTask.register */
SBFFI_DEPRECATED int32_t sbffi_ui_warp_task_register(SbWarpTask *task, const char *name, int32_t http_version, char **out, char **err_out);
/* -> warpTask.registerWireGuard */
SBFFI_DEPRECATED int32_t sbffi_ui_warp_task_register_wireguard(SbWarpTask *task, const char *name, char **out, char **err_out);
/* -> core.unimplemented */
SBFFI_DEPRECATED int32_t sbffi_unimplemented(const char *feature, char **err_out);
/* -> service.updateDefaultInterface */
SBFFI_DEPRECATED int32_t sbffi_update_default_interface(SbService *service, const char *interface_name, int32_t interface_index, int32_t interface_type, int32_t is_expensive, int32_t is_constrained, char **err_out);
/* -> service.updateHostEnvironment */
SBFFI_DEPRECATED int32_t sbffi_update_host_environment(SbService *service, const char *environment_json, char **err_out);
/* -> service.urlTest */
SBFFI_DEPRECATED int32_t sbffi_urltest(SbService *service, const char *group, char **out_json, char **err_out);
/* -> core.version */
SBFFI_DEPRECATED const char * sbffi_version(void);
/* -> service.writeLog */
SBFFI_DEPRECATED int32_t sbffi_write_log(SbService *service, int32_t level, const char *message, char **err_out);

#ifdef __cplusplus
}
#endif

#endif /* SINGBOX_FFI_H */
