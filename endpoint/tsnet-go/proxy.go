package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

func newToken() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// crypto/rand failure is fatal for token security;
		// there is no safe fallback.
		panic(err)
	}
	return hex.EncodeToString(raw[:])
}

// proxyBoth copies in both directions with half-close
// propagation and returns when both directions are done.
func proxyBoth(a, b net.Conn) {
	var once sync.Once
	closeBoth := func() {
		a.Close()
		b.Close()
	}
	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tcp, ok := dst.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		} else {
			once.Do(closeBoth)
		}
		done <- struct{}{}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	<-done
	<-done
	closeBoth()
}

// acceptOneToken waits for the host to connect to a loopback
// listener and present "<token>\n", then proxies to remote.
// The listener is closed after the first valid connection or
// on timeout; invalid token attempts are dropped and the
// wait continues until the deadline.
func acceptOneToken(listener net.Listener, token string, remote net.Conn) {
	defer listener.Close()
	defer remote.Close()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if tcp, ok := listener.(*net.TCPListener); ok {
			_ = tcp.SetDeadline(deadline)
		}
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		line, err := readLineBytewise(conn, 128)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(line)), []byte(token)) != 1 {
			conn.Close()
			if time.Now().After(deadline) {
				return
			}
			continue
		}
		proxyBoth(conn, remote)
		return
	}
}

// readLineBytewise reads one '\n'-terminated line without
// buffering past it, so pipelined payload is never swallowed.
func readLineBytewise(conn net.Conn, limit int) (string, error) {
	var line []byte
	var one [1]byte
	for len(line) < limit {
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

// callbackHeader is the JSON line written to the host
// callback listener before payload on forwarded flows.
type callbackHeader struct {
	Token   string `json:"token"`
	Src     string `json:"src,omitempty"`
	Dst     string `json:"dst,omitempty"`
	Network string `json:"network,omitempty"`
	Address string `json:"address,omitempty"`
}

// forwardToCallback dials the host callback, writes the
// header line, and proxies the accepted tailnet flow.
func forwardToCallback(callback string, header callbackHeader, remote net.Conn) {
	defer remote.Close()
	conn, err := net.DialTimeout("tcp", callback, 10*time.Second)
	if err != nil {
		return
	}
	line, err := json.Marshal(header)
	if err != nil {
		conn.Close()
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(append(line, '\n')); err != nil {
		conn.Close()
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})
	proxyBoth(conn, remote)
}

// Framed UDP datagram: [uint16 BE header length][JSON header]
// [payload]. The header carries the peer address and the
// per-socket token.
type frameHeader struct {
	Addr  string `json:"a"`
	Token string `json:"t"`
}

func encodeFrame(addr, token string, payload []byte) ([]byte, error) {
	header, err := json.Marshal(frameHeader{Addr: addr, Token: token})
	if err != nil {
		return nil, err
	}
	if len(header) > 0xffff {
		return nil, fmt.Errorf("frame header too large")
	}
	frame := make([]byte, 2+len(header)+len(payload))
	binary.BigEndian.PutUint16(frame, uint16(len(header)))
	copy(frame[2:], header)
	copy(frame[2+len(header):], payload)
	return frame, nil
}

func decodeFrame(frame []byte) (frameHeader, []byte, error) {
	var header frameHeader
	if len(frame) < 2 {
		return header, nil, fmt.Errorf("frame too short")
	}
	headerLen := int(binary.BigEndian.Uint16(frame))
	if len(frame) < 2+headerLen {
		return header, nil, fmt.Errorf("frame header truncated")
	}
	if err := json.Unmarshal(frame[2:2+headerLen], &header); err != nil {
		return header, nil, fmt.Errorf("frame header: %w", err)
	}
	return header, frame[2+headerLen:], nil
}

func tokenOK(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// udpProxy bridges a tailnet PacketConn and a loopback UDP
// socket using framed datagrams. Host datagrams arrive from
// hostAddr (learned from the first valid frame when nil, for
// listen sockets; fixed for dial sockets where the host
// connects to us first). It runs until either side errors or
// done is closed.
func udpProxy(tailnet net.PacketConn, loopback *net.UDPConn, token string, done <-chan struct{}) {
	var mu sync.Mutex
	var hostAddr *net.UDPAddr
	go func() {
		<-done
		tailnet.Close()
		loopback.Close()
	}()
	// Tailnet -> host.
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
			frame, err := encodeFrame(src.String(), token, buf[:n])
			if err != nil {
				continue
			}
			_, _ = loopback.WriteToUDP(frame, dst)
		}
	}()
	// Host -> tailnet.
	buf := make([]byte, 65535)
	for {
		n, src, err := loopback.ReadFromUDP(buf)
		if err != nil {
			return
		}
		header, payload, err := decodeFrame(buf[:n])
		if err != nil || !tokenOK(header.Token, token) {
			continue
		}
		dst, err := net.ResolveUDPAddr("udp", header.Addr)
		if err != nil {
			continue
		}
		mu.Lock()
		hostAddr = src
		mu.Unlock()
		_, _ = tailnet.WriteTo(payload, dst)
	}
}
