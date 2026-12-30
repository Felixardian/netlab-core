// Command mock is a stdlib-only stand-in for the tsnet
// sidecar implementing the same C ABI with direct host
// dial/listen instead of a tailnet. It exists so the Rust
// host (dynamic loading, loopback proxying, framed UDP,
// callback forwarding, DNS/cert plumbing) can be tested
// end to end without a real tailnet or auth key. It is
// never shipped as the real sidecar.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const abiVersion = 1

type mockNode struct {
	mu        sync.Mutex
	state     string
	rebinds   int
	authURL   string
	exitNode  string
	listeners map[int64]func()
	nextID    int64
}

var (
	registryMu sync.Mutex
	registry   = make(map[int64]*mockNode)
	nextHandle int64
)

func reply(value any, err error) *C.char {
	if err != nil {
		value = map[string]any{"error": err.Error()}
	}
	raw, _ := json.Marshal(value)
	return C.CString(string(raw))
}

func lookup(handle int64) (*mockNode, error) {
	registryMu.Lock()
	defer registryMu.Unlock()
	n, ok := registry[handle]
	if !ok {
		return nil, fmt.Errorf("unknown tailscale handle: %d", handle)
	}
	return n, nil
}

func decode[T any](raw *C.char) (T, error) {
	var v T
	if raw == nil {
		return v, fmt.Errorf("missing JSON request")
	}
	err := json.Unmarshal([]byte(C.GoString(raw)), &v)
	return v, err
}

func newToken() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func proxyBoth(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tcp, ok := dst.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	<-done
	<-done
	a.Close()
	b.Close()
}

func readLine(conn net.Conn) (string, error) {
	var line []byte
	var one [1]byte
	for len(line) < 4096 {
		n, err := conn.Read(one[:])
		if n == 1 {
			if one[0] == '\n' {
				return string(line), nil
			}
			line = append(line, one[0])
		}
		if err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("line too long")
}

type frameHeader struct {
	Addr  string `json:"a"`
	Token string `json:"t"`
}

func udpProxy(tailnet net.PacketConn, loopback *net.UDPConn, token string, done <-chan struct{}) {
	var mu sync.Mutex
	var hostAddr *net.UDPAddr
	go func() {
		<-done
		tailnet.Close()
		loopback.Close()
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := tailnet.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			dst := hostAddr
			mu.Unlock()
			if dst == nil {
				continue
			}
			header, _ := json.Marshal(frameHeader{Addr: src.String(), Token: token})
			frame := make([]byte, 2+len(header)+n)
			binary.BigEndian.PutUint16(frame, uint16(len(header)))
			copy(frame[2:], header)
			copy(frame[2+len(header):], buf[:n])
			_, _ = loopback.WriteToUDP(frame, dst)
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, src, err := loopback.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 2 {
			continue
		}
		headerLen := int(binary.BigEndian.Uint16(buf))
		if n < 2+headerLen {
			continue
		}
		var header frameHeader
		if json.Unmarshal(buf[2:2+headerLen], &header) != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(header.Token), []byte(token)) != 1 {
			continue
		}
		dst, err := net.ResolveUDPAddr("udp", header.Addr)
		if err != nil {
			continue
		}
		mu.Lock()
		hostAddr = src
		mu.Unlock()
		_, _ = tailnet.WriteTo(buf[2+headerLen:n], dst)
	}
}

//export SbTsnetRebind
func SbTsnetRebind(handle int64) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return reply(nil, err)
	}
	n.mu.Lock()
	n.rebinds++
	n.mu.Unlock()
	return reply(map[string]bool{"ok": true}, nil)
}

func (n *mockNode) status(handle int64) map[string]any {
	n.mu.Lock()
	defer n.mu.Unlock()
	name := "mock.ts.net"
	if n.rebinds > 0 {
		name = fmt.Sprintf("rebound-%d.invalid", n.rebinds)
	}
	return map[string]any{
		"handle":            handle,
		"state":             n.state,
		"auth_url":          n.authURL,
		"ips":               []string{"127.0.0.1"},
		"dns_name":          name,
		"magic_dns_suffix":  "ts.net",
		"cert_domains":      []string{"mock.ts.net"},
		"dns_resolvers":     []string{},
		"search_domains":    []string{"ts.net"},
		"dns_routes":        map[string][]string{},
		"exit_node_applied": true,
	}
}

//export SbTsnetVersion
func SbTsnetVersion() *C.char {
	return reply(map[string]any{"abi": abiVersion, "sidecar": "mock"}, nil)
}

//export SbTsnetStart
func SbTsnetStart(configJSON *C.char) *C.char {
	config, err := decode[map[string]any](configJSON)
	if err != nil {
		return reply(nil, err)
	}
	n := &mockNode{state: "Running", listeners: make(map[int64]func())}
	if exitNode, ok := config["exit_node"].(string); ok {
		n.exitNode = exitNode
	}
	if config["auth_key"] == "bad" {
		n.state = "NeedsLogin"
		n.authURL = "https://example.com/auth"
	}
	registryMu.Lock()
	nextHandle++
	handle := nextHandle
	registry[handle] = n
	registryMu.Unlock()
	return reply(n.status(handle), nil)
}

//export SbTsnetStatus
func SbTsnetStatus(handle int64) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return reply(nil, err)
	}
	return reply(n.status(handle), nil)
}

//export SbTsnetDial
func SbTsnetDial(handle int64, requestJSON *C.char) *C.char {
	node, err := lookup(handle)
	if err != nil {
		return reply(nil, err)
	}
	request, err := decode[struct {
		Network   string `json:"network"`
		Address   string `json:"address"`
		TimeoutMS int64  `json:"timeout_ms"`
		ExitNode  string `json:"exit_node,omitempty"`
	}](requestJSON)
	if err != nil {
		return reply(nil, err)
	}
	// Mirror the real sidecar: a parameterized-reference
	// exit_node selection only proceeds when it names the
	// configured exit node.
	if request.ExitNode != "" && request.ExitNode != node.exitNode {
		if node.exitNode == "" {
			return reply(nil, fmt.Errorf("exit_node %q selection via parameterized reference is not supported by the tsnet sidecar (no per-dial exit node in tsnet); set exit_node on the tailscale endpoint instead", request.ExitNode))
		}
		return reply(nil, fmt.Errorf("exit_node %q selection via parameterized reference is not supported by the tsnet sidecar (endpoint exit_node is %q; no per-dial exit node in tsnet)", request.ExitNode, node.exitNode))
	}
	timeout := time.Duration(request.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	switch request.Network {
	case "tcp":
		remote, err := net.DialTimeout("tcp", request.Address, timeout)
		if err != nil {
			return reply(nil, err)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			remote.Close()
			return reply(nil, err)
		}
		token := newToken()
		go func() {
			defer listener.Close()
			defer remote.Close()
			_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				line, err := readLine(conn)
				if err != nil || strings.TrimSpace(line) != token {
					conn.Close()
					continue
				}
				proxyBoth(conn, remote)
				return
			}
		}()
		return reply(map[string]any{"loopback": listener.Addr().String(), "token": token}, nil)
	case "udp":
		packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return reply(nil, err)
		}
		loopback, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			packetConn.Close()
			return reply(nil, err)
		}
		token := newToken()
		done := make(chan struct{})
		go udpProxy(packetConn, loopback, token, done)
		return reply(map[string]any{"loopback": loopback.LocalAddr().String(), "token": token}, nil)
	default:
		return reply(nil, fmt.Errorf("unknown dial network: %q", request.Network))
	}
}

//export SbTsnetListen
func SbTsnetListen(handle int64, requestJSON *C.char) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return reply(nil, err)
	}
	request, err := decode[struct {
		Network  string `json:"network"`
		Address  string `json:"address"`
		Callback string `json:"callback"`
		Token    string `json:"token"`
	}](requestJSON)
	if err != nil {
		return reply(nil, err)
	}
	register := func(closeFn func()) int64 {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.nextID++
		n.listeners[n.nextID] = closeFn
		return n.nextID
	}
	switch request.Network {
	case "tcp":
		listener, err := net.Listen("tcp", request.Address)
		if err != nil {
			return reply(nil, err)
		}
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					callback, err := net.DialTimeout("tcp", request.Callback, 10*time.Second)
					if err != nil {
						return
					}
					header, _ := json.Marshal(map[string]string{
						"token": request.Token,
						"src":   conn.RemoteAddr().String(),
						"dst":   conn.LocalAddr().String(),
					})
					if _, err := callback.Write(append(header, '\n')); err != nil {
						callback.Close()
						return
					}
					proxyBoth(callback, conn)
				}(conn)
			}
		}()
		id := register(func() { listener.Close() })
		return reply(map[string]any{"listener_id": id, "address": listener.Addr().String()}, nil)
	case "tcp-fallback":
		// The mock has no tailnet flows to intercept; the
		// registration itself is the observable behavior.
		id := register(func() {})
		return reply(map[string]any{"listener_id": id, "address": "tcp-fallback"}, nil)
	case "udp":
		packetConn, err := net.ListenPacket("udp", request.Address)
		if err != nil {
			return reply(nil, err)
		}
		loopback, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			packetConn.Close()
			return reply(nil, err)
		}
		done := make(chan struct{})
		go udpProxy(packetConn, loopback, request.Token, done)
		id := register(func() { close(done) })
		return reply(map[string]any{
			"listener_id": id,
			"address":     packetConn.LocalAddr().String(),
			"loopback":    loopback.LocalAddr().String(),
		}, nil)
	default:
		return reply(nil, fmt.Errorf("unknown listen network: %q", request.Network))
	}
}

//export SbTsnetCloseListener
func SbTsnetCloseListener(handle int64, listenerID int64) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return reply(nil, err)
	}
	n.mu.Lock()
	closeFn, ok := n.listeners[listenerID]
	delete(n.listeners, listenerID)
	n.mu.Unlock()
	if !ok {
		return reply(nil, fmt.Errorf("unknown listener_id: %d", listenerID))
	}
	closeFn()
	return reply(map[string]any{"ok": true}, nil)
}

//export SbTsnetDNS
func SbTsnetDNS(handle int64, requestJSON *C.char) *C.char {
	if _, err := lookup(handle); err != nil {
		return reply(nil, err)
	}
	request, err := decode[struct {
		QueryB64 string `json:"query_b64"`
	}](requestJSON)
	if err != nil {
		return reply(nil, err)
	}
	query, err := base64.StdEncoding.DecodeString(request.QueryB64)
	if err != nil || len(query) < 12 {
		return reply(nil, fmt.Errorf("invalid query"))
	}
	// Synthesize one A answer (100.64.0.99) for the question.
	response := append([]byte{}, query...)
	response[2] = 0x81
	response[3] = 0x80
	binary.BigEndian.PutUint16(response[6:], 1)
	answer := []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 100, 64, 0, 99}
	response = append(response, answer...)
	return reply(map[string]any{
		"response_b64": base64.StdEncoding.EncodeToString(response),
	}, nil)
}

//export SbTsnetCert
func SbTsnetCert(handle int64, requestJSON *C.char) *C.char {
	if _, err := lookup(handle); err != nil {
		return reply(nil, err)
	}
	request, err := decode[struct {
		Domain string `json:"domain"`
	}](requestJSON)
	if err != nil {
		return reply(nil, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return reply(nil, err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: request.Domain},
		DNSNames:     []string{request.Domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return reply(nil, err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return reply(nil, err)
	}
	return reply(map[string]any{
		"cert_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"key_pem":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE " + "KEY", Bytes: keyDER})),
	}, nil)
}

//export SbTsnetSetSuspended
func SbTsnetSetSuspended(handle int64, requestJSON *C.char) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return reply(nil, err)
	}
	request, err := decode[struct {
		Suspended bool `json:"suspended"`
	}](requestJSON)
	if err != nil {
		return reply(nil, err)
	}
	n.mu.Lock()
	if request.Suspended {
		n.state = "Stopped"
	} else {
		n.state = "Running"
	}
	n.mu.Unlock()
	return reply(map[string]any{"ok": true}, nil)
}

//export SbTsnetClose
func SbTsnetClose(handle int64) *C.char {
	registryMu.Lock()
	_, ok := registry[handle]
	delete(registry, handle)
	registryMu.Unlock()
	if !ok {
		return reply(nil, fmt.Errorf("unknown tailscale handle: %d", handle))
	}
	return reply(map[string]any{"ok": true}, nil)
}

// ---- API-surface extensions (peers / ssh / taildrop) ----
//
// Fixed node keys so host tests can assert DERP admission:
// self is 0x11*32; the one peer ("mock-peer") node key is
// X25519([7;32]) so DERP admission tests can hold the
// matching private key.

func mockPeer(stableID, keyHex, dnsName string) map[string]any {
	return map[string]any{
		"stable_id": stableID, "node_key": keyHex,
		"hostname": stableID, "dns_name": dnsName, "os": "linux",
		"user_id": 1, "ips": []string{"100.64.0.2"}, "online": true,
		"exit_node": false, "exit_node_option": false,
		"peer_api_urls": []string{"http://100.64.0.2:8080"},
		"ssh_host_keys": []string{}, "taildrop_target": 1,
		"can_receive_files": true,
	}
}

//export SbTsnetPeers
func SbTsnetPeers(handle int64) *C.char {
	n, err := lookup(handle)
	if err != nil {
		return reply(nil, err)
	}
	n.mu.Lock()
	state := n.state
	n.mu.Unlock()
	return reply(map[string]any{
		"state":           state,
		"can_share_files": true,
		"self":            mockPeer("mock-self", strings.Repeat("11", 32), "mock.ts.net"),
		"peers": []map[string]any{
			mockPeer("mock-peer", "13be4feaeaf204c7fd3358fc9c00721881d174278128227ec674f37f7fe97b6d", "peer.ts.net"),
		},
	}, nil)
}

type mockFrames struct {
	conn   net.Conn
	reader *bufio.Reader
	mu     sync.Mutex
}

func dialMockCallback(callback, token string) (*mockFrames, error) {
	conn, err := net.DialTimeout("tcp", callback, 10*time.Second)
	if err != nil {
		return nil, err
	}
	header, _ := json.Marshal(map[string]any{"token": token})
	if _, err := conn.Write(append(header, '\n')); err != nil {
		conn.Close()
		return nil, err
	}
	return &mockFrames{conn: conn, reader: bufio.NewReader(conn)}, nil
}

func (f *mockFrames) send(frame map[string]any) error {
	raw, _ := json.Marshal(frame)
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err := f.conn.Write(append(raw, '\n'))
	return err
}

func (f *mockFrames) recv() (map[string]any, error) {
	line, err := f.reader.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var frame map[string]any
	if err := json.Unmarshal(line, &frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func mockFrameData(frame map[string]any) []byte {
	encoded, _ := frame["data_b64"].(string)
	data, _ := base64.StdEncoding.DecodeString(encoded)
	return data
}

// Mock SSH: banner + ready, echo input as output, "exit"
// input ends the session with exit_code 0; a peer_address
// containing "unreachable" fails setup in-band.
//
//export SbTsnetSSH
func SbTsnetSSH(handle int64, requestJSON *C.char) *C.char {
	if _, err := lookup(handle); err != nil {
		return reply(nil, err)
	}
	request, err := decode[struct {
		PeerAddress string `json:"peer_address"`
		Callback    string `json:"callback"`
		Token       string `json:"token"`
	}](requestJSON)
	if err != nil {
		return reply(nil, err)
	}
	go func() {
		frames, err := dialMockCallback(request.Callback, request.Token)
		if err != nil {
			return
		}
		defer frames.conn.Close()
		if strings.Contains(request.PeerAddress, "unreachable") {
			_ = frames.send(map[string]any{"type": "error", "message": "dial peer: mock unreachable"})
			return
		}
		_ = frames.send(map[string]any{"type": "banner", "message": "mock banner"})
		_ = frames.send(map[string]any{"type": "ready"})
		for {
			frame, err := frames.recv()
			if err != nil {
				return
			}
			switch frame["type"] {
			case "input":
				data := mockFrameData(frame)
				if strings.Contains(string(data), "exit") {
					_ = frames.send(map[string]any{
						"type": "exit", "exit_code": 0, "signal": "", "error_message": "",
					})
					return
				}
				_ = frames.send(map[string]any{
					"type":     "output",
					"data_b64": base64.StdEncoding.EncodeToString(data),
				})
			case "resize":
				// Accepted, no output.
			}
		}
	}()
	return reply(map[string]any{"ok": true}, nil)
}

// Mock taildrop send: sink chunks, report progress, verify
// the declared size on done; unknown peer fails in-band.
//
//export SbTsnetTaildropSend
func SbTsnetTaildropSend(handle int64, requestJSON *C.char) *C.char {
	if _, err := lookup(handle); err != nil {
		return reply(nil, err)
	}
	request, err := decode[struct {
		PeerStableID string `json:"peer_stable_id"`
		Name         string `json:"name"`
		Size         int64  `json:"size"`
		Callback     string `json:"callback"`
		Token        string `json:"token"`
	}](requestJSON)
	if err != nil {
		return reply(nil, err)
	}
	go func() {
		frames, err := dialMockCallback(request.Callback, request.Token)
		if err != nil {
			return
		}
		defer frames.conn.Close()
		if request.PeerStableID != "mock-peer" {
			_ = frames.send(map[string]any{
				"type":    "error",
				"message": fmt.Sprintf("taildrop: peer not found: %s", request.PeerStableID),
			})
			return
		}
		_ = frames.send(map[string]any{"type": "progress", "sent_bytes": int64(0)})
		var received int64
		for {
			frame, err := frames.recv()
			if err != nil {
				return
			}
			switch frame["type"] {
			case "chunk":
				received += int64(len(mockFrameData(frame)))
				_ = frames.send(map[string]any{"type": "progress", "sent_bytes": received})
			case "done":
				if request.Size >= 0 && received != request.Size {
					_ = frames.send(map[string]any{
						"type":    "error",
						"message": fmt.Sprintf("taildrop: send %s: size mismatch %d != %d", request.Name, received, request.Size),
					})
					return
				}
				_ = frames.send(map[string]any{"type": "done"})
				return
			}
		}
	}()
	return reply(map[string]any{"ok": true}, nil)
}

//export SbTsnetFree
func SbTsnetFree(ptr *C.char) {
	C.free(unsafe.Pointer(ptr))
}

func main() {}
