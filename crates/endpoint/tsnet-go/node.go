package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tsnet"
)

type listenerEntry struct {
	close func()
}

type node struct {
	config startConfig
	server *tsnet.Server
	client *local.Client
	ctx    context.Context
	cancel context.CancelFunc

	mu              sync.Mutex
	authURL         string
	backendState    string
	prefsErr        string
	exitNodeApplied bool
	listeners       map[int64]*listenerEntry
	nextListenerID  int64
	closed          bool
	inbox           *os.Root
	inboxWG         sync.WaitGroup
	inboxError      bool
}

func startNode(config startConfig) (*node, error) {
	if err := config.validate(); err != nil {
		return nil, err
	}
	n := &node{config: config, listeners: make(map[int64]*listenerEntry)}
	n.ctx, n.cancel = context.WithCancel(context.Background())
	server := &tsnet.Server{
		Dir:           config.StateDirectory,
		Hostname:      config.Hostname,
		Ephemeral:     config.Ephemeral,
		AuthKey:       config.AuthKey,
		ControlURL:    config.ControlURL,
		AdvertiseTags: config.AdvertiseTags,
		Port:          config.ListenPort,
		// Backend logs are verbose; user-facing lines (auth
		// URL, status) are captured for SbTsnetStatus.
		Logf: func(string, ...any) {},
		UserLogf: func(format string, args ...any) {
			n.noteUserLog(fmt.Sprintf(format, args...))
		},
	}
	if config.SystemDialCallback != "" {
		server.SystemDial = n.systemDial
	}
	// Set up local resources before any control-plane traffic.
	if err := prepareStore(server); err != nil {
		n.cancel()
		return nil, err
	}
	if config.TaildropDirectory != "" {
		root, err := openInbox(config.TaildropDirectory)
		if err != nil {
			n.cancel()
			return nil, err
		}
		n.inbox = root
	}
	started := false
	defer func() {
		if !started && n.inbox != nil {
			n.inbox.Close()
		}
	}()
	n.server = server
	if err := server.Start(); err != nil {
		n.cancel()
		return nil, fmt.Errorf("tsnet start: %w", err)
	}
	client, err := server.LocalClient()
	if err != nil {
		n.cancel()
		_ = server.Close()
		return nil, fmt.Errorf("tsnet local client: %w", err)
	}
	n.client = client
	if config.SSHServer {
		// Synchronous admission before exposing this endpoint to the router.
		ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
		defer cancel()
		if err := enableSSH(ctx, client); err != nil {
			n.cancel()
			_ = server.Close()
			return nil, err
		}
	}
	started = true
	if n.inbox != nil {
		n.inboxWG.Add(1)
		go n.receiveLoop()
	}
	// Prefs (routes/exit node/relay) apply through the local
	// API; before login completes EditPrefs may fail, so keep
	// retrying in the background and surface the last error
	// in status instead of failing start (official endpoint
	// start likewise does not block on authentication).
	go n.applyPrefsLoop()
	go n.watchBus()
	return n, nil
}

func (n *node) noteUserLog(line string) {
	for _, field := range strings.Fields(line) {
		if strings.HasPrefix(field, "https://") || strings.HasPrefix(field, "http://") {
			n.mu.Lock()
			n.authURL = field
			n.mu.Unlock()
		}
	}
}

// systemDial is tsnet's control-plane dialer hook: the host
// dials onward through its detour/domain resolver. DERP and
// WireGuard peer traffic do not pass through here (upstream
// tsnet limitation, stated in the README).
func (n *node) systemDial(ctx context.Context, network, address string) (net.Conn, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", n.config.SystemDialCallback)
	if err != nil {
		return nil, err
	}
	header := callbackHeader{
		Token:   n.config.SystemDialToken,
		Network: network,
		Address: address,
	}
	line, err := marshalJSON(header)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	return conn, nil
}

func (n *node) applyPrefsLoop() {
	deadline := time.Now().Add(10 * time.Minute)
	for {
		err := n.applyPrefs()
		n.mu.Lock()
		if err == nil {
			n.prefsErr = ""
		} else {
			n.prefsErr = err.Error()
		}
		applied := n.exitNodeApplied
		n.mu.Unlock()
		if err == nil && (n.config.ExitNode == "" || applied) {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (n *node) applyPrefs() error {
	ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
	defer cancel()
	prefs := &ipn.MaskedPrefs{
		RouteAllSet:               true,
		ExitNodeAllowLANAccessSet: true,
		CorpDNSSet:                true,
		WantRunningSet:            true,
		AdvertiseRoutesSet:        true,
	}
	prefs.RunSSHSet, prefs.RunSSH = true, n.config.SSHServer
	prefs.RouteAll = n.config.AcceptRoutes
	prefs.ExitNodeAllowLANAccess = n.config.ExitNodeAllowLANAccess
	// CorpDNS on so the netmap DNS config (resolvers, split
	// routes, search domains) is populated for the DNS
	// transport; tsnet has no system resolver to hijack.
	prefs.CorpDNS = true
	prefs.WantRunning = true
	prefs.AdvertiseRoutes = n.config.advertisePrefixes()
	if n.config.AdvertiseExitNode {
		prefs.SetAdvertiseExitNode(true)
	}
	if n.config.Hostname != "" {
		prefs.Hostname = n.config.Hostname
		prefs.HostnameSet = true
	}
	if n.config.RelayServerPort != nil {
		prefs.RelayServerPort = n.config.RelayServerPort
		prefs.RelayServerPortSet = true
		prefs.RelayServerStaticEndpoints = n.config.relayEndpoints()
		prefs.RelayServerStaticEndpointsSet = true
	}
	if _, err := n.client.EditPrefs(ctx, prefs); err != nil {
		return fmt.Errorf("edit prefs: %w", err)
	}
	if n.config.ExitNode != "" {
		if err := n.applyExitNode(ctx); err != nil {
			return err
		}
	}
	return nil
}

// applyExitNode resolves exit_node (IP, stable ID, or peer
// name) against the current netmap status.
func (n *node) applyExitNode(ctx context.Context) error {
	want := n.config.ExitNode
	masked := &ipn.MaskedPrefs{}
	if addr, err := netip.ParseAddr(want); err == nil {
		masked.ExitNodeIP = addr
		masked.ExitNodeIPSet = true
	} else {
		status, err := n.client.Status(ctx)
		if err != nil {
			return fmt.Errorf("exit node lookup: %w", err)
		}
		found := false
		for _, peer := range status.Peer {
			if string(peer.ID) == want ||
				strings.TrimSuffix(peer.DNSName, ".") == want ||
				peer.HostName == want ||
				firstLabel(peer.DNSName) == want {
				masked.ExitNodeID = peer.ID
				masked.ExitNodeIDSet = true
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("exit node not found in tailnet: %q", want)
		}
	}
	if _, err := n.client.EditPrefs(ctx, masked); err != nil {
		return fmt.Errorf("set exit node: %w", err)
	}
	n.mu.Lock()
	n.exitNodeApplied = true
	n.mu.Unlock()
	return nil
}

func firstLabel(dnsName string) string {
	name := strings.TrimSuffix(dnsName, ".")
	if i := strings.IndexByte(name, '.'); i >= 0 {
		return name[:i]
	}
	return name
}

func (n *node) watchBus() {
	watcher, err := n.client.WatchIPNBus(n.ctx, ipn.NotifyInitialState)
	if err != nil {
		return
	}
	defer watcher.Close()
	for {
		notify, err := watcher.Next()
		if err != nil {
			return
		}
		n.mu.Lock()
		if notify.BrowseToURL != nil && *notify.BrowseToURL != "" {
			n.authURL = *notify.BrowseToURL
		}
		if notify.State != nil {
			n.backendState = notify.State.String()
		}
		n.mu.Unlock()
	}
}

type statusReply struct {
	Handle          int64               `json:"handle"`
	State           string              `json:"state"`
	AuthURL         string              `json:"auth_url,omitempty"`
	IPs             []string            `json:"ips"`
	DNSName         string              `json:"dns_name,omitempty"`
	MagicDNSSuffix  string              `json:"magic_dns_suffix,omitempty"`
	CertDomains     []string            `json:"cert_domains"`
	DNSResolvers    []string            `json:"dns_resolvers"`
	SearchDomains   []string            `json:"search_domains"`
	DNSRoutes       map[string][]string `json:"dns_routes"`
	ExitNodeApplied bool                `json:"exit_node_applied"`
	PrefsError      string              `json:"prefs_error,omitempty"`
	Health          []string            `json:"health,omitempty"`
}

func (n *node) status(handle int64) statusReply {
	reply := statusReply{
		Handle:        handle,
		IPs:           []string{},
		CertDomains:   []string{},
		DNSResolvers:  []string{},
		SearchDomains: []string{},
		DNSRoutes:     map[string][]string{},
	}
	n.mu.Lock()
	reply.AuthURL = n.authURL
	reply.State = n.backendState
	reply.PrefsError = n.prefsErr
	if n.inboxError {
		reply.Health = append(reply.Health, "taildrop: local delivery pending")
	}
	reply.ExitNodeApplied = n.exitNodeApplied
	n.mu.Unlock()

	ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
	defer cancel()
	if status, err := n.client.Status(ctx); err == nil {
		reply.State = status.BackendState
		if status.AuthURL != "" {
			reply.AuthURL = status.AuthURL
		}
		for _, ip := range status.TailscaleIPs {
			reply.IPs = append(reply.IPs, ip.String())
		}
		if status.Self != nil {
			reply.DNSName = strings.TrimSuffix(status.Self.DNSName, ".")
		}
		if status.CurrentTailnet != nil {
			reply.MagicDNSSuffix = status.CurrentTailnet.MagicDNSSuffix
		}
		reply.Health = append(reply.Health, status.Health...)
	}
	if len(reply.IPs) == 0 {
		if ip4, ip6 := n.server.TailscaleIPs(); ip4.IsValid() || ip6.IsValid() {
			if ip4.IsValid() {
				reply.IPs = append(reply.IPs, ip4.String())
			}
			if ip6.IsValid() {
				reply.IPs = append(reply.IPs, ip6.String())
			}
		}
	}
	reply.CertDomains = append(reply.CertDomains, n.server.CertDomains()...)
	if dnsConfig, err := n.client.DNSConfig(ctx); err == nil && dnsConfig != nil {
		for _, resolver := range dnsConfig.Resolvers {
			if resolver != nil && resolver.Addr != "" {
				reply.DNSResolvers = append(reply.DNSResolvers, resolver.Addr)
			}
		}
		reply.SearchDomains = append(reply.SearchDomains, dnsConfig.Domains...)
		for suffix, resolvers := range dnsConfig.Routes {
			var addrs []string
			for _, resolver := range resolvers {
				if resolver != nil && resolver.Addr != "" {
					addrs = append(addrs, resolver.Addr)
				}
			}
			reply.DNSRoutes[strings.TrimSuffix(suffix, ".")] = addrs
		}
		if len(reply.CertDomains) == 0 {
			reply.CertDomains = append(reply.CertDomains, dnsConfig.CertDomains...)
		}
	}
	return reply
}

// checkExitNode validates a parameterized-reference
// exit_node selection against the configured exit node.
// Official sing-box derives a per-exit-node dialer
// (protocol/tailscale/exit.go); tsnet exposes no per-dial
// exit node (prefs are node-global), so a selection that
// differs from the configured exit node is an explicit
// error, never a silent direct dial.
func (n *node) checkExitNode(want string) error {
	if want == "" {
		return nil
	}
	configured := n.config.ExitNode
	if configured == "" {
		return fmt.Errorf("exit_node %q selection via parameterized reference is not supported by the tsnet sidecar (no per-dial exit node in tsnet); set exit_node on the tailscale endpoint instead", want)
	}
	if want == configured {
		return n.exitNodeReady(want)
	}
	ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
	defer cancel()
	status, err := n.client.Status(ctx)
	if err != nil {
		return fmt.Errorf("exit node lookup: %w", err)
	}
	resolve := func(name string) (string, bool) {
		for _, peer := range status.Peer {
			if string(peer.ID) == name ||
				strings.TrimSuffix(peer.DNSName, ".") == name ||
				peer.HostName == name ||
				firstLabel(peer.DNSName) == name {
				return string(peer.ID), true
			}
			if addr, err := netip.ParseAddr(name); err == nil {
				for _, ip := range peer.TailscaleIPs {
					if ip == addr {
						return string(peer.ID), true
					}
				}
			}
		}
		return "", false
	}
	wantID, found := resolve(want)
	if !found {
		return fmt.Errorf("exit node not found in tailnet: %q", want)
	}
	configuredID, found := resolve(configured)
	if !found || wantID != configuredID {
		return fmt.Errorf("exit_node %q selection via parameterized reference is not supported by the tsnet sidecar (endpoint exit_node is %q; no per-dial exit node in tsnet)", want, configured)
	}
	return n.exitNodeReady(want)
}

func (n *node) exitNodeReady(want string) error {
	n.mu.Lock()
	applied := n.exitNodeApplied
	n.mu.Unlock()
	if !applied {
		return fmt.Errorf("tailscale exit node %q is not applied yet (authentication may be pending)", want)
	}
	return nil
}

func (n *node) dial(request dialRequest) (map[string]any, error) {
	if err := n.checkExitNode(request.ExitNode); err != nil {
		return nil, err
	}
	timeout := time.Duration(request.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	switch request.Network {
	case "tcp":
		ctx, cancel := context.WithTimeout(n.ctx, timeout)
		defer cancel()
		remote, err := n.server.Dial(ctx, "tcp", request.Address)
		if err != nil {
			return nil, fmt.Errorf("dial tcp %s: %w", request.Address, err)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			remote.Close()
			return nil, err
		}
		token := newToken()
		go acceptOneToken(listener, token, remote)
		return map[string]any{
			"loopback": listener.Addr().String(),
			"token":    token,
		}, nil
	case "udp":
		packetConn, err := n.listenPacketFor(request.Address, timeout)
		if err != nil {
			return nil, err
		}
		loopback, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			packetConn.Close()
			return nil, err
		}
		token := newToken()
		done := make(chan struct{})
		go func() {
			<-n.ctx.Done()
			close(done)
		}()
		go udpProxy(packetConn, loopback, token, done)
		return map[string]any{
			"loopback": loopback.LocalAddr().String(),
			"token":    token,
		}, nil
	default:
		return nil, fmt.Errorf("unknown dial network: %q", request.Network)
	}
}

// listenPacketFor opens a tailnet UDP packet conn bound to
// the node's own address of the destination's family (tsnet
// ListenPacket requires a concrete node IP).
func (n *node) listenPacketFor(destination string, timeout time.Duration) (net.PacketConn, error) {
	want6 := false
	if host, _, err := net.SplitHostPort(destination); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			want6 = true
		}
	}
	deadline := time.Now().Add(timeout)
	for {
		ip4, ip6 := n.server.TailscaleIPs()
		local := ip4
		network := "udp4"
		if want6 {
			local = ip6
			network = "udp6"
		}
		if local.IsValid() {
			return n.server.ListenPacket(network, netip.AddrPortFrom(local, 0).String())
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("tailscale node has no %s address yet (state: %s); authentication may be pending", network, n.state())
		}
		select {
		case <-n.ctx.Done():
			return nil, fmt.Errorf("tailscale node closed")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (n *node) state() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.backendState == "" {
		return "unknown"
	}
	return n.backendState
}

func (n *node) listen(request listenRequest) (map[string]any, error) {
	if err := request.validate(); err != nil {
		return nil, err
	}
	entry := &listenerEntry{}
	address := request.Address
	switch request.Network {
	case "tcp":
		listener, err := n.server.Listen("tcp", request.Address)
		if err != nil {
			return nil, fmt.Errorf("listen tcp %s: %w", request.Address, err)
		}
		address = listener.Addr().String()
		entry.close = func() { listener.Close() }
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				header := callbackHeader{
					Token: request.Token,
					Src:   conn.RemoteAddr().String(),
					Dst:   conn.LocalAddr().String(),
				}
				go forwardToCallback(request.Callback, header, conn)
			}
		}()
	case "tcp-fallback":
		// All inbound TCP flows without a more specific
		// listener forward to the host router, matching the
		// official endpoint device handler.
		unregister := n.server.RegisterFallbackTCPHandler(
			func(src, dst netip.AddrPort) (func(net.Conn), bool) {
				return func(conn net.Conn) {
					header := callbackHeader{
						Token: request.Token,
						Src:   src.String(),
						Dst:   dst.String(),
					}
					forwardToCallback(request.Callback, header, conn)
				}, true
			})
		entry.close = unregister
		address = "tcp-fallback"
	case "udp":
		local, err := n.udpListenAddr(request.Address)
		if err != nil {
			return nil, err
		}
		packetConn, err := n.server.ListenPacket("udp", local)
		if err != nil {
			return nil, fmt.Errorf("listen udp %s: %w", request.Address, err)
		}
		address = packetConn.LocalAddr().String()
		loopback, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			packetConn.Close()
			return nil, err
		}
		done := make(chan struct{})
		entry.close = func() { close(done) }
		go udpProxy(packetConn, loopback, request.Token, done)
		n.mu.Lock()
		id := n.nextListenerID + 1
		n.nextListenerID = id
		n.listeners[id] = entry
		n.mu.Unlock()
		return map[string]any{
			"listener_id": id,
			"address":     address,
			"loopback":    loopback.LocalAddr().String(),
		}, nil
	}
	n.mu.Lock()
	id := n.nextListenerID + 1
	n.nextListenerID = id
	n.listeners[id] = entry
	n.mu.Unlock()
	return map[string]any{
		"listener_id": id,
		"address":     address,
	}, nil
}

// udpListenAddr substitutes the node's own IP for an empty /
// unspecified listen host (tsnet ListenPacket requirement).
func (n *node) udpListenAddr(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", address, err)
	}
	if host != "" {
		if addr, err := netip.ParseAddr(host); err == nil && !addr.IsUnspecified() {
			return address, nil
		}
	}
	ip4, ip6 := n.server.TailscaleIPs()
	local := ip4
	if host != "" {
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			local = ip6
		}
	}
	if !local.IsValid() && ip6.IsValid() {
		local = ip6
	}
	if !local.IsValid() {
		return "", fmt.Errorf("tailscale node has no address yet (state: %s); authentication may be pending", n.state())
	}
	portNum, err := net.LookupPort("udp", port)
	if err != nil {
		return "", fmt.Errorf("invalid listen port %q", port)
	}
	return netip.AddrPortFrom(local, uint16(portNum)).String(), nil
}

func (n *node) closeListener(id int64) error {
	n.mu.Lock()
	entry, ok := n.listeners[id]
	if ok {
		delete(n.listeners, id)
	}
	n.mu.Unlock()
	if !ok {
		return fmt.Errorf("unknown listener_id: %d", id)
	}
	entry.close()
	return nil
}

// dnsExchange forwards one raw DNS query to the MagicDNS
// resolver (100.100.100.100 / fd7a:115c:a1e0::53) over the
// tailnet.
func (n *node) dnsExchange(request dnsRequest) (map[string]any, error) {
	query, err := base64.StdEncoding.DecodeString(request.QueryB64)
	if err != nil {
		return nil, fmt.Errorf("query_b64: %w", err)
	}
	timeout := time.Duration(request.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	var lastErr error
	for _, server := range []string{"100.100.100.100:53", "[fd7a:115c:a1e0::53]:53"} {
		ctx, cancel := context.WithTimeout(n.ctx, timeout)
		conn, err := n.server.Dial(ctx, "udp", server)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(query); err != nil {
			conn.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, 65535)
		read, err := conn.Read(buf)
		conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return map[string]any{
			"response_b64": base64.StdEncoding.EncodeToString(buf[:read]),
		}, nil
	}
	return nil, fmt.Errorf("magicdns exchange: %w", lastErr)
}

func (n *node) cert(request certRequest) (map[string]any, error) {
	if request.Domain == "" {
		return nil, fmt.Errorf("missing domain")
	}
	ctx, cancel := context.WithTimeout(n.ctx, time.Minute)
	defer cancel()
	certPEM, keyPEM, err := n.client.CertPair(ctx, request.Domain)
	if err != nil {
		return nil, fmt.Errorf("cert pair for %s: %w", request.Domain, err)
	}
	return map[string]any{
		"cert_pem": string(certPEM),
		"key_pem":  string(keyPEM),
	}, nil
}

func (n *node) setSuspended(suspended bool) error {
	ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
	defer cancel()
	masked := &ipn.MaskedPrefs{WantRunningSet: true}
	masked.WantRunning = !suspended
	if _, err := n.client.EditPrefs(ctx, masked); err != nil {
		return fmt.Errorf("set suspended=%v: %w", suspended, err)
	}
	return nil
}

// interfaceUpdated follows protocol/tailscale/endpoint.go. Serialize with
// close. Sys is specific to the tsnet version pinned in this module.
func (n *node) interfaceUpdated() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.server == nil || n.server.Sys() == nil {
		return fmt.Errorf("tailscale node is not started")
	}
	conn, ok := n.server.Sys().MagicSock.GetOK()
	if !ok || conn == nil {
		return fmt.Errorf("tailscale magicsock unavailable")
	}
	conn.Rebind()
	conn.ReSTUN("interface-update")
	return nil
}

func (n *node) close() {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.closed = true
	listeners := n.listeners
	n.listeners = make(map[int64]*listenerEntry)
	n.mu.Unlock()
	for _, entry := range listeners {
		entry.close()
	}
	n.cancel()
	n.inboxWG.Wait()
	if n.inbox != nil {
		_ = n.inbox.Close()
	}
	_ = n.server.Close()
}
