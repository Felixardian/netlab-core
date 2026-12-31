package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"sync"
	"unsafe"
)

//export SbTsnetSSHChild
func SbTsnetSSHChild(raw *C.char) *C.char {
	var args []string
	if raw == nil || json.Unmarshal([]byte(C.GoString(raw)), &args) != nil {
		return replyJSON(nil, fmt.Errorf("invalid SSH helper request"))
	}
	return replyJSON(true, runSSHChild(args))
}

// ABI version; the Rust host refuses a library whose version
// does not match exactly.
const abiVersion = 1

var (
	registryMu sync.Mutex
	registry   = make(map[int64]*node)
	nextHandle int64
)

func marshalJSON(value any) ([]byte, error) {
	return json.Marshal(value)
}

// replyJSON renders a success value or {"error": ...} as a
// malloc'd C string freed by SbTsnetFree.
func replyJSON(value any, err error) *C.char {
	if err != nil {
		value = map[string]any{"error": err.Error()}
	}
	raw, marshalErr := json.Marshal(value)
	if marshalErr != nil {
		raw = []byte(fmt.Sprintf(`{"error":%q}`, marshalErr.Error()))
	}
	return C.CString(string(raw))
}

func lookup(handle int64) (*node, error) {
	registryMu.Lock()
	defer registryMu.Unlock()
	n, ok := registry[handle]
	if !ok {
		return nil, fmt.Errorf("unknown tailscale handle: %d", handle)
	}
	return n, nil
}

func decodeRequest[T any](raw *C.char) (T, error) {
	var request T
	if raw == nil {
		return request, fmt.Errorf("missing JSON request")
	}
	if err := json.Unmarshal([]byte(C.GoString(raw)), &request); err != nil {
		return request, fmt.Errorf("invalid JSON request: %w", err)
	}
	return request, nil
}

//export SbTsnetVersion
func SbTsnetVersion() *C.char {
	return replyJSON(map[string]any{
		"abi":              abiVersion,
		"ssh_server":       checkSSH() == nil,
		"taildrop_receive": canReceive(),
		"sidecar":          "sing-box tsnet sidecar",
	}, nil)
}

//export SbTsnetStart
func SbTsnetStart(configJSON *C.char) *C.char {
	config, err := decodeRequest[startConfig](configJSON)
	if err != nil {
		return replyJSON(nil, err)
	}
	n, err := startNode(config)
	if err != nil {
		return replyJSON(nil, err)
	}
	registryMu.Lock()
	nextHandle++
	handle := nextHandle
	registry[handle] = n
	registryMu.Unlock()
	return replyJSON(n.status(handle), nil)
}

//export SbTsnetStatus
func SbTsnetStatus(handle int64) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	return replyJSON(n.status(handle), nil)
}

//export SbTsnetDial
func SbTsnetDial(handle int64, requestJSON *C.char) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	request, err := decodeRequest[dialRequest](requestJSON)
	if err != nil {
		return replyJSON(nil, err)
	}
	reply, err := n.dial(request)
	return replyJSON(reply, err)
}

//export SbTsnetListen
func SbTsnetListen(handle int64, requestJSON *C.char) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	request, err := decodeRequest[listenRequest](requestJSON)
	if err != nil {
		return replyJSON(nil, err)
	}
	reply, err := n.listen(request)
	return replyJSON(reply, err)
}

//export SbTsnetCloseListener
func SbTsnetCloseListener(handle int64, listenerID int64) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	if err := n.closeListener(listenerID); err != nil {
		return replyJSON(nil, err)
	}
	return replyJSON(map[string]any{"ok": true}, nil)
}

//export SbTsnetDNS
func SbTsnetDNS(handle int64, requestJSON *C.char) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	request, err := decodeRequest[dnsRequest](requestJSON)
	if err != nil {
		return replyJSON(nil, err)
	}
	reply, err := n.dnsExchange(request)
	return replyJSON(reply, err)
}

//export SbTsnetCert
func SbTsnetCert(handle int64, requestJSON *C.char) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	request, err := decodeRequest[certRequest](requestJSON)
	if err != nil {
		return replyJSON(nil, err)
	}
	reply, err := n.cert(request)
	return replyJSON(reply, err)
}

//export SbTsnetSetSuspended
func SbTsnetSetSuspended(handle int64, requestJSON *C.char) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	request, err := decodeRequest[suspendRequest](requestJSON)
	if err != nil {
		return replyJSON(nil, err)
	}
	if err := n.setSuspended(request.Suspended); err != nil {
		return replyJSON(nil, err)
	}
	return replyJSON(map[string]any{"ok": true}, nil)
}

//export SbTsnetRebind
func SbTsnetRebind(handle int64) *C.char {
	n, err := lookup(handle)
	if err == nil {
		err = n.interfaceUpdated()
	}
	return replyJSON(map[string]bool{"ok": err == nil}, err)
}

//export SbTsnetClose
func SbTsnetClose(handle int64) *C.char {
	registryMu.Lock()
	n, ok := registry[handle]
	if ok {
		delete(registry, handle)
	}
	registryMu.Unlock()
	if !ok {
		return replyJSON(nil, fmt.Errorf("unknown tailscale handle: %d", handle))
	}
	n.close()
	return replyJSON(map[string]any{"ok": true}, nil)
}

//export SbTsnetPeers
func SbTsnetPeers(handle int64) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	return replyJSON(n.peers(), nil)
}

//export SbTsnetSSH
func SbTsnetSSH(handle int64, requestJSON *C.char) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	request, err := decodeRequest[sshRequest](requestJSON)
	if err != nil {
		return replyJSON(nil, err)
	}
	if err := n.startSSH(request); err != nil {
		return replyJSON(nil, err)
	}
	return replyJSON(map[string]any{"ok": true}, nil)
}

//export SbTsnetTaildropSend
func SbTsnetTaildropSend(handle int64, requestJSON *C.char) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return replyJSON(nil, err)
	}
	request, err := decodeRequest[taildropSendRequest](requestJSON)
	if err != nil {
		return replyJSON(nil, err)
	}
	if err := n.startTaildropSend(request); err != nil {
		return replyJSON(nil, err)
	}
	return replyJSON(map[string]any{"ok": true}, nil)
}

//export SbTsnetFree
func SbTsnetFree(ptr *C.char) {
	C.free(unsafe.Pointer(ptr))
}

func main() {}
