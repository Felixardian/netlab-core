/* sing-box-rust host interface (libbox equivalent).
 *
 * Conventions:
 * - Strings in: NUL-terminated UTF-8, borrowed for the call.
 * - Strings out (char**): heap, caller-owned, release with
 *   sbffi_free_string() (never free()). JSON payloads are UTF-8.
 * - Return: 0 ok, 1 error, 2 invalid argument. On failure err_out
 *   (if non-NULL) receives the message.
 * - Callbacks may run on kernel worker threads and must not call
 *   back into the same service synchronously.
 * - Buffer callbacks are snprintf-style: write NUL-terminated JSON,
 *   return bytes needed including NUL; negative = error,
 *   0 = no result (owner lookup only).
 * - One started service per process (libbox registers one
 *   platform interface per process).
 */
#ifndef SINGBOX_FFI_H
#define SINGBOX_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SbService SbService;

typedef struct SbPlatformCallbacks {
    void *user_data;
    /* AutoDetectInterfaceControl: VpnService.protect(fd). Called
       for egress sockets only when the config sets
       route.auto_detect_interface (upstream semantics). */
    int32_t (*protect_socket)(void *user_data, int32_t fd);
    /* OpenTun: apply TunOptions JSON (auto_route etc. host-owned),
       return tun fd in out_fd; fd ownership moves to the kernel. */
    int32_t (*open_tun)(void *user_data, const char *tag,
                        const char *tun_options_json, int32_t *out_fd);
    /* GetInterfaces: JSON array, snprintf-style. */
    int32_t (*get_interfaces)(void *user_data, char *buf, int32_t cap);
    /* ReadWIFIState: fill ssid/bssid; non-zero = unavailable. */
    int32_t (*read_wifi_state)(void *user_data, char *ssid_buf,
                               int32_t ssid_cap, char *bssid_buf,
                               int32_t bssid_cap);
    /* FindConnectionOwner: JSON object, snprintf-style, 0 = unknown. */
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
    /* level: 0 panic .. 6 trace (log/level.go). */
    void (*on_log)(void *user_data, int32_t level, const char *message);
    void (*on_clash_mode)(void *user_data, const char *mode);
    void (*on_select)(void *user_data, const char *group, const char *member);
} SbPlatformCallbacks;

const char *sbffi_version(void);
uint32_t sbffi_abi_version(void);
void sbffi_free_string(char *ptr);

int32_t sbffi_check_config(const char *config, char **err_out);
int32_t sbffi_format_config(const char *config, char **out, char **err_out);
int32_t sbffi_has_tun_inbound(const char *config, int32_t *out_has_tun,
                              char **err_out);

/* SBR ui_* config-document transforms, batches 1-2 (libbox
 * GetUIDefaultConfig/ParseUINodes/AddUIConfigNodes/
 * SetUIConfigNode/RemoveUIConfigNodes/PreserveUIConfigNodes,
 * ApplyUISubscriptionNodes/RetainUISubscriptionNodes,
 * ApplyUIProviderSubscription/RemoveUIProviderSubscription/
 * ListUIConfigProviders).
 * String results mirror StringBox.value; add returns JSON
 * {"config","added","skipped"} (UIConfigNodeUpdate), subscription
 * apply returns {"config","tags","added","skipped","warnings"}
 * (UISubscriptionNodeUpdate; tags/warnings are JSON strings). */
int32_t sbffi_ui_default_config(char **out, char **err_out);
int32_t sbffi_ui_parse_nodes(const char *content, char **out,
                             char **err_out);
int32_t sbffi_ui_add_config_nodes(const char *config, const char *nodes,
                                  int32_t default_profile, char **out,
                                  char **err_out);
int32_t sbffi_ui_set_config_node(const char *config, const char *tag,
                                 const char *node, char **out,
                                 char **err_out);
int32_t sbffi_ui_remove_config_nodes(const char *config, const char *tags,
                                     int32_t default_profile, char **out,
                                     char **err_out);
int32_t sbffi_ui_preserve_config_nodes(const char *previous,
                                       const char *edited, char **out,
                                       char **err_out);
int32_t sbffi_ui_apply_subscription_nodes(const char *config,
                                          const char *subscription,
                                          const char *previous_tags,
                                          int32_t default_profile,
                                          char **out, char **err_out);
int32_t sbffi_ui_retain_subscription_nodes(const char *config,
                                           const char *tags, char **out,
                                           char **err_out);
int32_t sbffi_ui_apply_provider_subscription(const char *config,
                                             const char *provider,
                                             const char *groups, char **out,
                                             char **err_out);
int32_t sbffi_ui_remove_provider_subscription(const char *config,
                                              const char *tag, char **out,
                                              char **err_out);
int32_t sbffi_ui_list_config_providers(const char *config, char **out,
                                       char **err_out);

SbService *sbffi_service_create(const char *config,
                                const SbPlatformCallbacks *callbacks,
                                char **err_out);
int32_t sbffi_service_start(SbService *service, char **err_out);
int32_t sbffi_service_stop(SbService *service, char **err_out);
int32_t sbffi_service_reload(SbService *service, const char *config,
                             char **err_out);
void sbffi_service_destroy(SbService *service);
int32_t sbffi_service_started_at(SbService *service, int64_t *out_started_at,
                                 char **err_out);

int32_t sbffi_select_outbound(SbService *service, const char *group,
                              const char *member, char **err_out);
int32_t sbffi_urltest(SbService *service, const char *group, char **out_json,
                      char **err_out);
int32_t sbffi_set_clash_mode(SbService *service, const char *mode,
                             char **err_out);
int32_t sbffi_clash_mode(SbService *service, char **out_json, char **err_out);
int32_t sbffi_groups(SbService *service, char **out_json, char **err_out);
int32_t sbffi_outbounds(SbService *service, char **out_json, char **err_out);
int32_t sbffi_providers(SbService *service, char **out_json, char **err_out);
int32_t sbffi_refresh_provider(SbService *service, const char *tag,
                               char **err_out);
int32_t sbffi_provider_health_check(SbService *service, const char *tag,
                                    char **out_json, char **err_out);
int32_t sbffi_rule_sets(SbService *service, char **out_json, char **err_out);
int32_t sbffi_refresh_rule_set(SbService *service, const char *tag,
                               char **err_out);
int32_t sbffi_connections(SbService *service, char **out_json, char **err_out);
int32_t sbffi_close_connection(SbService *service, const char *id,
                               char **err_out);
int32_t sbffi_close_connections(SbService *service, char **err_out);
int32_t sbffi_status(SbService *service, char **out_json, char **err_out);

int32_t sbffi_write_log(SbService *service, int32_t level,
                        const char *message, char **err_out);
int32_t sbffi_clear_logs(SbService *service, char **err_out);
int32_t sbffi_update_host_environment(SbService *service,
                                      const char *environment_json,
                                      char **err_out);
int32_t sbffi_refresh_platform_state(SbService *service, char **err_out);
/* Default-interface monitor event. interface_type: 0 wifi,
 * 1 cellular, 2 ethernet, 3 other. Name/index feed
 * route.auto_detect_interface egress binding when no
 * protect_socket callback is registered. */
int32_t sbffi_update_default_interface(SbService *service,
                                       const char *interface_name,
                                       int32_t interface_index,
                                       int32_t interface_type,
                                       int32_t is_expensive,
                                       int32_t is_constrained, char **err_out);
int32_t sbffi_send_notification(SbService *service, const char *identifier,
                                const char *type_name, int32_t type_id,
                                const char *title, const char *body,
                                const char *open_url, char **err_out);
/* SBR deep processing: MitM CA, modules, scripts. */
int32_t sbffi_mitm_generate_ca(char **out_json, char **err_out);
int32_t sbffi_needs_mitm_ca(const char *config, int32_t *out_needs,
                            char **err_out);
int32_t sbffi_service_set_mitm_ca(SbService *service, const char *cert_pem,
                                  const char *key_pem, char **err_out);
int32_t sbffi_service_set_processing_directory(SbService *service,
                                               const char *directory,
                                               char **err_out);
int32_t sbffi_processing_status(SbService *service, char **out_json,
                                char **err_out);
int32_t sbffi_modules(const char *config, char **out_json, char **err_out);
int32_t sbffi_describe_module(const char *config, const char *id,
                              char **out_json, char **err_out);
int32_t sbffi_module_panels(const char *config, char **out_json,
                            char **err_out);
int32_t sbffi_run_script_task(SbService *service, const char *kind,
                              int32_t index, char **err_out);
int32_t sbffi_notify_script_event(SbService *service, const char *event,
                                  char **err_out);
/* Always errors naming the unported libbox feature. */
int32_t sbffi_unimplemented(const char *feature, char **err_out);

#ifdef __cplusplus
}
#endif

#endif /* SINGBOX_FFI_H */
