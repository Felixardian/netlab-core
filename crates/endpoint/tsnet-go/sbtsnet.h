/* sbtsnet: Go tsnet sidecar C ABI (see README.md).
 *
 * Every function returns a malloc'd JSON string the caller
 * frees with SbTsnetFree. Failures are {"error": "..."}.
 * Handles are int64 node ids from SbTsnetStart.
 */
#ifndef SBTSNET_H
#define SBTSNET_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* {"abi":1,"sidecar":"...","ssh_server":bool,"taildrop_receive":bool} */
char *SbTsnetVersion(void);
/* Optional in ABI v1, invoked only by the CLI on SDK helper re-exec. */
char *SbTsnetSSHChild(const char *args_json);
/* config JSON -> status JSON including "handle" */
char *SbTsnetStart(const char *config_json);
char *SbTsnetStatus(int64_t handle);
char *SbTsnetRebind(int64_t handle);
/* {"network":"tcp|udp","address":"host:port","timeout_ms":N}
 * -> {"loopback":"127.0.0.1:port","token":"hex"} */
char *SbTsnetDial(int64_t handle, const char *request_json);
/* {"network":"tcp|udp|tcp-fallback","address":":port",
 *  "callback":"127.0.0.1:port","token":"hex"}
 * -> {"listener_id":N,"address":"..."} (+ "loopback" for udp) */
char *SbTsnetListen(int64_t handle, const char *request_json);
char *SbTsnetCloseListener(int64_t handle, int64_t listener_id);
/* {"query_b64":"...","timeout_ms":N} -> {"response_b64":"..."} */
char *SbTsnetDNS(int64_t handle, const char *request_json);
/* {"domain":"node.ts.net"} -> {"cert_pem":"...","key_pem":"..."} */
char *SbTsnetCert(int64_t handle, const char *request_json);
/* {"suspended":true|false} -> {"ok":true} */
char *SbTsnetSetSuspended(int64_t handle, const char *request_json);
char *SbTsnetClose(int64_t handle);
/* Optional in ABI v1 (missing symbol = feature unavailable,
 * reported explicitly by the host): netmap peers/node keys,
 * SSH client session and taildrop send over framed host
 * callback connections (see api.go). */
char *SbTsnetPeers(int64_t handle);
char *SbTsnetSSH(int64_t handle, const char *request_json);
char *SbTsnetTaildropSend(int64_t handle, const char *request_json);
void SbTsnetFree(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* SBTSNET_H */
