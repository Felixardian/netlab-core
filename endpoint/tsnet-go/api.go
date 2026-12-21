package main

// API-surface extensions for the daemon StartedService
// tailscale methods (official: daemon/started_service.proto
// StartTailscaleSSHSession / SendTaildropFiles,
// daemon/started_service_tailscale_ssh.go,
// daemon/started_service_taildrop.go +
// protocol/tailscale/taildrop_send.go) and DERP
// verify_client_endpoint admission (official:
// service/derp/service.go Start -> derp.Admission.Sources,
// sing-tailscale derp/admission.go HasNodeKey).
//
// These exports are optional in ABI v1: a sidecar built
// without them still loads, and the Rust host reports the
// missing symbol explicitly per feature instead of failing
// endpoint start.
//
// SSH and taildrop-send sessions run over a host callback
// loopback connection: the sidecar dials the callback,
// writes one JSON header line {"token":...}, then both
// sides exchange newline-delimited JSON frames:
//
//	ssh sidecar->host: banner{message} ready
//	  output{data_b64} exit{exit_code,signal,error_message}
//	  error{message}
//	ssh host->sidecar: input{data_b64}
//	  resize{columns,rows,width_pixels,height_pixels}
//	taildrop sidecar->host: progress{sent_bytes} done
//	  error{message}
//	taildrop host->sidecar: chunk{data_b64} done
//
// Closing the callback connection aborts the session.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg/nodecap"
)

// ---- peers / node keys ----

type peerReply struct {
	StableID       string   `json:"stable_id"`
	NodeKey        string   `json:"node_key"` // hex, 32 bytes
	HostName       string   `json:"hostname,omitempty"`
	DNSName        string   `json:"dns_name,omitempty"`
	OS             string   `json:"os,omitempty"`
	UserID         int64    `json:"user_id"`
	IPs            []string `json:"ips"`
	Online         bool     `json:"online"`
	ExitNode       bool     `json:"exit_node"`
	ExitNodeOption bool     `json:"exit_node_option"`
	PeerAPIURLs    []string `json:"peer_api_urls"`
	SSHHostKeys    []string `json:"ssh_host_keys"`
	// TaildropTarget is ipnstate.TaildropTargetStatus
	// (0 unknown, 1 available, ...); CanReceiveFiles mirrors
	// the official target eligibility.
	TaildropTarget  int    `json:"taildrop_target"`
	NoFileSharing   string `json:"no_file_sharing_reason,omitempty"`
	CanReceiveFiles bool   `json:"can_receive_files"`
}

type peersReply struct {
	State         string      `json:"state"`
	CanShareFiles bool        `json:"can_share_files"`
	Self          *peerReply  `json:"self,omitempty"`
	Peers         []peerReply `json:"peers"`
}

func peerToReply(peer *ipnstate.PeerStatus) peerReply {
	rawKey := peer.PublicKey.Raw32()
	reply := peerReply{
		StableID:        string(peer.ID),
		NodeKey:         hex.EncodeToString(rawKey[:]),
		HostName:        peer.HostName,
		DNSName:         strings.TrimSuffix(peer.DNSName, "."),
		OS:              peer.OS,
		UserID:          int64(peer.UserID),
		IPs:             []string{},
		Online:          peer.Online,
		ExitNode:        peer.ExitNode,
		ExitNodeOption:  peer.ExitNodeOption,
		PeerAPIURLs:     append([]string{}, peer.PeerAPIURL...),
		SSHHostKeys:     append([]string{}, peer.SSH_HostKeys...),
		TaildropTarget:  int(peer.TaildropTarget),
		NoFileSharing:   peer.NoFileSharingReason,
		CanReceiveFiles: peer.TaildropTarget == ipnstate.TaildropTargetAvailable,
	}
	for _, ip := range peer.TailscaleIPs {
		reply.IPs = append(reply.IPs, ip.String())
	}
	if reply.PeerAPIURLs == nil {
		reply.PeerAPIURLs = []string{}
	}
	if reply.SSHHostKeys == nil {
		reply.SSHHostKeys = []string{}
	}
	return reply
}

// peers reports the netmap view (self + peers) used for DERP
// admission node keys and taildrop target resolution. A
// status failure (not logged in yet) reports the last known
// backend state with no peers instead of an error, so
// admission fails closed like official HasNodeKey on an
// empty netmap.
func (n *node) peers() peersReply {
	reply := peersReply{State: n.state(), Peers: []peerReply{}}
	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	status, err := n.client.Status(ctx)
	if err != nil {
		return reply
	}
	reply.State = status.BackendState
	if status.Self != nil {
		self := peerToReply(status.Self)
		reply.Self = &self
		_, reply.CanShareFiles = status.Self.CapMap[nodecap.FileSharing]
	}
	for _, peer := range status.Peer {
		reply.Peers = append(reply.Peers, peerToReply(peer))
	}
	sort.Slice(reply.Peers, func(i, j int) bool {
		return reply.Peers[i].StableID < reply.Peers[j].StableID
	})
	return reply
}

// ---- framed callback connection ----

type frameConn struct {
	conn   net.Conn
	reader *bufio.Reader
	mu     sync.Mutex
}

func dialCallback(callback, token string) (*frameConn, error) {
	conn, err := net.DialTimeout("tcp", callback, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial host callback: %w", err)
	}
	header, err := marshalJSON(callbackHeader{Token: token})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write(append(header, '\n')); err != nil {
		conn.Close()
		return nil, err
	}
	return &frameConn{conn: conn, reader: bufio.NewReader(conn)}, nil
}

func (f *frameConn) send(frame map[string]any) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err = f.conn.Write(append(raw, '\n'))
	return err
}

func (f *frameConn) recv() (map[string]any, error) {
	line, err := f.reader.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var frame map[string]any
	if err := json.Unmarshal(line, &frame); err != nil {
		return nil, fmt.Errorf("host frame: %w", err)
	}
	return frame, nil
}

func (f *frameConn) close() { f.conn.Close() }

func frameData(frame map[string]any) []byte {
	encoded, _ := frame["data_b64"].(string)
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil
	}
	return data
}

func frameInt(frame map[string]any, key string) int {
	value, _ := frame[key].(float64)
	return int(value)
}

// ---- SSH client session ----

type sshRequest struct {
	PeerAddress  string   `json:"peer_address"`
	Username     string   `json:"username"`
	TerminalType string   `json:"terminal_type"`
	Columns      int32    `json:"columns"`
	Rows         int32    `json:"rows"`
	WidthPixels  int32    `json:"width_pixels"`
	HeightPixels int32    `json:"height_pixels"`
	HostKeys     []string `json:"host_keys"`
	ForwardAgent bool     `json:"forward_agent"`
	Callback     string   `json:"callback"`
	Token        string   `json:"token"`
}

func (r *sshRequest) validate() error {
	if r.PeerAddress == "" {
		return fmt.Errorf("missing peer_address")
	}
	if r.Callback == "" || r.Token == "" {
		return fmt.Errorf("ssh requires callback and token")
	}
	return nil
}

// startSSH spawns the session goroutine; setup failures are
// reported as an in-band error frame, matching the official
// daemon finishWithError (TailscaleSSHError + OK status).
// Agent forwarding is not forwarded: the official daemon
// only forwards when the platform handler provides an agent
// (handler != nil); this host provides none, so the flag is
// accepted and ignored exactly like that case.
func (n *node) startSSH(request sshRequest) error {
	if err := request.validate(); err != nil {
		return err
	}
	go n.sshSession(request)
	return nil
}

func (n *node) sshSession(request sshRequest) {
	frames, err := dialCallback(request.Callback, request.Token)
	if err != nil {
		return
	}
	defer frames.close()
	fail := func(message string) {
		_ = frames.send(map[string]any{"type": "error", "message": message})
	}

	hostKeys := make([]ssh.PublicKey, 0, len(request.HostKeys))
	for _, line := range request.HostKeys {
		key, _, _, _, parseErr := ssh.ParseAuthorizedKey([]byte(line))
		if parseErr != nil {
			fail(fmt.Sprintf("parse host key: %v", parseErr))
			return
		}
		hostKeys = append(hostKeys, key)
	}

	peerAddress := request.PeerAddress
	if _, _, err := net.SplitHostPort(peerAddress); err != nil {
		peerAddress = net.JoinHostPort(peerAddress, "22")
	}
	dialCtx, cancelDial := context.WithTimeout(n.ctx, 30*time.Second)
	peerConn, err := n.server.Dial(dialCtx, "tcp", peerAddress)
	cancelDial()
	if err != nil {
		fail(fmt.Sprintf("dial peer: %v", err))
		return
	}
	defer peerConn.Close()

	var lastBanner string
	config := &ssh.ClientConfig{
		User: request.Username,
		Auth: nil,
		BannerCallback: func(message string) error {
			lastBanner = message
			return frames.send(map[string]any{"type": "banner", "message": message})
		},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			serverKey := key.Marshal()
			for _, hostKey := range hostKeys {
				if bytes.Equal(serverKey, hostKey.Marshal()) {
					return nil
				}
			}
			return fmt.Errorf("untrusted host key: %s", key.Type())
		},
		Timeout: 30 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(peerConn, peerAddress, config)
	if err != nil {
		if banner := strings.TrimSpace(lastBanner); banner != "" {
			fail(banner)
		} else {
			fail(fmt.Sprintf("ssh handshake: %v", err))
		}
		return
	}
	sshClient := ssh.NewClient(sshConn, chans, reqs)
	defer sshClient.Close()

	session, err := sshClient.NewSession()
	if err != nil {
		fail(fmt.Sprintf("open ssh session: %v", err))
		return
	}
	defer session.Close()
	modes := ssh.TerminalModes{
		ssh.ECHO: 1, ssh.ECHOE: 1, ssh.ECHOK: 1, ssh.ECHOKE: 1,
		ssh.ECHOCTL: 1, ssh.ICANON: 1, ssh.ISIG: 1, ssh.IEXTEN: 1,
		ssh.ICRNL: 1, ssh.IXON: 1, ssh.IXANY: 1, ssh.IMAXBEL: 1,
		ssh.OPOST: 1, ssh.ONLCR: 1,
		ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400,
	}
	if err := session.RequestPty(request.TerminalType, int(request.Rows), int(request.Columns), modes); err != nil {
		fail(fmt.Sprintf("request pty: %v", err))
		return
	}
	type windowChange struct {
		Columns, Rows, WidthPixels, HeightPixels uint32
	}
	sendResize := func(columns, rows, width, height int) {
		_, _ = session.SendRequest("window-change", false, ssh.Marshal(&windowChange{
			Columns: uint32(columns), Rows: uint32(rows),
			WidthPixels: uint32(width), HeightPixels: uint32(height),
		}))
	}
	if request.WidthPixels > 0 || request.HeightPixels > 0 {
		sendResize(int(request.Columns), int(request.Rows),
			int(request.WidthPixels), int(request.HeightPixels))
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		fail(fmt.Sprintf("stdin pipe: %v", err))
		return
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		fail(fmt.Sprintf("stdout pipe: %v", err))
		return
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		fail(fmt.Sprintf("stderr pipe: %v", err))
		return
	}
	if err := session.Shell(); err != nil {
		fail(fmt.Sprintf("start shell: %v", err))
		return
	}
	if err := frames.send(map[string]any{"type": "ready"}); err != nil {
		return
	}

	done := make(chan struct{})
	var doneOnce sync.Once
	finish := func() { doneOnce.Do(func() { close(done) }) }
	go func() {
		<-done
		peerConn.Close()
		frames.close()
	}()
	// Host input/resize pump; EOF closes stdin (official
	// client half-close), other errors abort the session.
	go func() {
		for {
			frame, err := frames.recv()
			if err != nil {
				if err == io.EOF {
					stdin.Close()
				} else {
					finish()
				}
				return
			}
			switch frame["type"] {
			case "input":
				if data := frameData(frame); len(data) > 0 {
					if _, err := stdin.Write(data); err != nil {
						finish()
						return
					}
				}
			case "resize":
				sendResize(frameInt(frame, "columns"), frameInt(frame, "rows"),
					frameInt(frame, "width_pixels"), frameInt(frame, "height_pixels"))
			}
		}
	}()
	pump := func(reader io.Reader) {
		buffer := make([]byte, 32*1024)
		for {
			read, err := reader.Read(buffer)
			if read > 0 {
				sendErr := frames.send(map[string]any{
					"type":     "output",
					"data_b64": base64.StdEncoding.EncodeToString(buffer[:read]),
				})
				if sendErr != nil {
					finish()
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go pump(stdout)
	go pump(stderr)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if _, _, err := sshConn.SendRequest("keepalive@openssh.com", true, nil); err != nil {
					finish()
					return
				}
			}
		}
	}()

	waitErr := session.Wait()
	exit := map[string]any{"type": "exit", "exit_code": 0, "signal": "", "error_message": ""}
	switch typed := waitErr.(type) {
	case nil:
	case *ssh.ExitError:
		exit["exit_code"] = typed.ExitStatus()
		exit["signal"] = typed.Signal()
	default:
		exit["error_message"] = typed.Error()
	}
	_ = frames.send(exit)
	finish()
}

// ---- taildrop send ----

type taildropSendRequest struct {
	PeerStableID string `json:"peer_stable_id"`
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	Callback     string `json:"callback"`
	Token        string `json:"token"`
}

func (r *taildropSendRequest) validate() error {
	if r.PeerStableID == "" {
		return fmt.Errorf("missing peer_stable_id")
	}
	if r.Callback == "" || r.Token == "" {
		return fmt.Errorf("taildrop send requires callback and token")
	}
	return nil
}

// validateTaildropName mirrors protocol/tailscale
// validateTaildropFileName (partial/deleted suffixes are
// sing-box inbox bookkeeping names).
func validateTaildropName(name string) error {
	if !utf8.ValidString(name) || name == "." || name == "" ||
		len(name) > 255 || strings.ContainsRune(name, 0) ||
		filepath.Base(name) != name || !filepath.IsLocal(name) ||
		strings.HasSuffix(name, ".partial") ||
		strings.HasSuffix(name, ".deleted") {
		return fmt.Errorf("invalid taildrop file name: %q", name)
	}
	return nil
}

func (n *node) startTaildropSend(request taildropSendRequest) error {
	if err := request.validate(); err != nil {
		return err
	}
	go n.taildropSend(request)
	return nil
}

// taildropSend streams one file to the peer's peerapi
// /v0/put/<name> (protocol/tailscale/taildrop_send.go).
// Deviation: no resume probe (GET block checksums); the
// upload always starts at offset 0. Resume is an
// optimization only, the wire result is identical.
func (n *node) taildropSend(request taildropSendRequest) {
	frames, err := dialCallback(request.Callback, request.Token)
	if err != nil {
		return
	}
	defer frames.close()
	fail := func(message string) {
		_ = frames.send(map[string]any{"type": "error", "message": message})
	}

	if err := validateTaildropName(request.Name); err != nil {
		fail(err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
	status, err := n.client.Status(ctx)
	cancel()
	if err != nil || status.BackendState != "Running" || status.Self == nil {
		fail("taildrop: not connected to the tailnet")
		return
	}
	if _, ok := status.Self.CapMap[nodecap.FileSharing]; !ok {
		fail("taildrop: file sharing not enabled by Tailscale admin")
		return
	}
	var peer *ipnstate.PeerStatus
	for _, candidate := range status.Peer {
		if string(candidate.ID) == request.PeerStableID {
			peer = candidate
			break
		}
	}
	if peer == nil {
		fail(fmt.Sprintf("taildrop: peer not found: %s", request.PeerStableID))
		return
	}
	if peer.OS == "tvOS" {
		fail("taildrop: peer cannot receive files")
		return
	}
	// Cross-user targets need the file-sharing-target peer
	// capability (official PeerHasCap pre-check); peer caps
	// are not exposed through the local status API, so the
	// peerapi server enforces it and rejects the PUT.
	_ = status.Self.UserID
	if len(peer.PeerAPIURL) == 0 {
		fail("taildrop: peer does not support peer API")
		return
	}
	fileURL := strings.TrimSuffix(peer.PeerAPIURL[0], "/") + "/v0/put/" + url.PathEscape(request.Name)

	// Body reader fed by host chunk frames; a host abort
	// (EOF before done) fails the PUT.
	bodyReader, bodyWriter := io.Pipe()
	go func() {
		for {
			frame, err := frames.recv()
			if err != nil {
				bodyWriter.CloseWithError(fmt.Errorf("taildrop send aborted by client"))
				return
			}
			switch frame["type"] {
			case "chunk":
				if _, err := bodyWriter.Write(frameData(frame)); err != nil {
					return
				}
			case "done":
				bodyWriter.Close()
				return
			}
		}
	}()
	var sent int64
	progressReader := &progressReader{reader: bodyReader, progress: func(total int64) {
		sent = total
		_ = frames.send(map[string]any{"type": "progress", "sent_bytes": total})
	}}
	httpRequest, err := http.NewRequestWithContext(n.ctx, http.MethodPut, fileURL, progressReader)
	if err != nil {
		fail(err.Error())
		return
	}
	if request.Size >= 0 {
		httpRequest.ContentLength = request.Size
	}
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return n.server.Dial(ctx, network, address)
			},
		},
	}
	defer httpClient.CloseIdleConnections()
	_ = frames.send(map[string]any{"type": "progress", "sent_bytes": int64(0)})
	response, err := httpClient.Do(httpRequest)
	if err != nil {
		fail(fmt.Sprintf("taildrop: send %s: %v", request.Name, err))
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		messageBytes, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		fail(fmt.Sprintf("taildrop: send %s: peer responded %s: %s",
			request.Name, response.Status, strings.TrimSpace(string(messageBytes))))
		return
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = sent
	_ = frames.send(map[string]any{"type": "done"})
}

type progressReader struct {
	reader   io.Reader
	sent     int64
	progress func(sentBytes int64)
}

func (r *progressReader) Read(buffer []byte) (int, error) {
	read, err := r.reader.Read(buffer)
	if read > 0 {
		r.sent += int64(read)
		r.progress(r.sent)
	}
	return read, err
}
