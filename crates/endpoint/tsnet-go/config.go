// Command sbtsnet is the Go tsnet sidecar for the Rust
// sing-box kernel's tailscale endpoint. It is built as a
// c-shared library and loaded on demand by the Rust host
// (crates/endpoint/src/tailscale.rs); the kernel binary itself stays
// pure Rust and never links Go.
//
// ABI: every export takes JSON (char*) and/or an int64 handle
// and returns a malloc'd JSON string the caller frees with
// SbTsnetFree. Failures are {"error": "..."}; there are no
// panics across the boundary. Data plane connections are
// proxied over loopback TCP/UDP sockets guarded by a random
// per-connection token, so the Rust side only ever deals with
// ordinary sockets:
//
//   - dial tcp:  sidecar dials the tailnet, returns a loopback
//     listener address + token; the host connects and writes
//     "<token>\n" before payload.
//   - dial udp / listen udp: framed datagrams on a loopback UDP
//     socket, [uint16 header len][JSON {"a":addr,"t":token}]
//     [payload] in both directions.
//   - listen tcp / tcp-fallback: sidecar dials the host's
//     callback listener per accepted flow and writes one JSON
//     header line {"token","src","dst"} before payload.
//   - system dial (control-plane dialer detour): sidecar dials
//     the host callback with header {"token","network",
//     "address"} and the host dials onward.
package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// startConfig is the JSON form of option/tailscale.go
// TailscaleEndpointOptions as mapped by the Rust host, plus
// the host callback for the control-plane system dialer.
type startConfig struct {
	SSHServer              bool     `json:"ssh_server"`
	TaildropDirectory      string   `json:"taildrop_directory"`
	StateDirectory         string   `json:"state_directory"`
	AuthKey                string   `json:"auth_key"`
	ControlURL             string   `json:"control_url"`
	Hostname               string   `json:"hostname"`
	Ephemeral              bool     `json:"ephemeral"`
	AcceptRoutes           bool     `json:"accept_routes"`
	ExitNode               string   `json:"exit_node"`
	ExitNodeAllowLANAccess bool     `json:"exit_node_allow_lan_access"`
	AdvertiseRoutes        []string `json:"advertise_routes"`
	AdvertiseExitNode      bool     `json:"advertise_exit_node"`
	AdvertiseTags          []string `json:"advertise_tags"`
	// Beta.5 DERP fields (option/tailscale.go). The Rust
	// host rejects them before start; they are carried in
	// the protocol so a direct caller gets the same
	// explicit error instead of a silent ignore: upstream
	// tsnet has no home-DERP, custom DERP map,
	// control-DERP suppression, or DERP/WireGuard dialer
	// hook (SystemDial is control-plane only).
	DERPRegion                 int           `json:"derp_region"`
	DERPServers                []derpServer  `json:"derp_servers"`
	DisableControlDERPServers  bool          `json:"disable_control_derp_servers"`
	DERPDialer                 *nestedDialer `json:"derp_dialer"`
	WireGuardDialer            *nestedDialer `json:"wireguard_dialer"`
	ListenPort                 uint16        `json:"listen_port"`
	RelayServerPort            *uint16       `json:"relay_server_port"`
	RelayServerStaticEndpoints []string      `json:"relay_server_static_endpoints"`

	// SystemDialCallback, when set, is the host loopback
	// listener that dials control-plane connections onward
	// (detour / domain_resolver); SystemDialToken guards it.
	SystemDialCallback string `json:"system_dial_callback"`
	SystemDialToken    string `json:"system_dial_token"`
}

// derpServer is option/tailscale.go DERPServerOptions
// (generic server/server_port/stun_port/tls shape).
type derpServer struct {
	Server     string         `json:"server"`
	ServerPort uint16         `json:"server_port"`
	STUNPort   uint16         `json:"stun_port"`
	TLS        map[string]any `json:"tls"`
}

// nestedDialer is a nested option/outbound.go
// DialerOptions object; only presence/non-emptiness is
// inspected here (the host owns the full validation).
type nestedDialer struct {
	Detour string `json:"detour"`
	Fields map[string]any
}

func (d *nestedDialer) UnmarshalJSON(raw []byte) error {
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	d.Fields = fields
	if detour, ok := fields["detour"].(string); ok {
		d.Detour = detour
	}
	return nil
}

func (d *nestedDialer) nonEmpty() bool {
	return d != nil && len(d.Fields) > 0
}

func (c *startConfig) validate() error {
	var problems []string
	if c.SSHServer {
		if err := checkSSH(); err != nil {
			problems = append(problems, err.Error())
		}
	}
	// Official conflict rules first (protocol/tailscale/
	// endpoint.go NewEndpoint), then the explicit tsnet
	// capability rejection; mirrors the Rust host.
	if c.DERPRegion != 0 {
		if len(c.DERPServers) > 0 {
			problems = append(problems, "`derp_region` conflicts with `derp_servers`")
		}
		if c.DisableControlDERPServers {
			problems = append(problems, "`derp_region` conflicts with `disable_control_derp_servers`")
		}
	}
	if c.DERPDialer != nil && len(c.DERPServers) == 0 {
		if c.DisableControlDERPServers {
			problems = append(problems, "`derp_dialer` requires `derp_servers` when `disable_control_derp_servers` is enabled")
		}
		if c.DERPDialer.Detour != "" && c.DERPRegion == 0 {
			problems = append(problems, "`derp_dialer.detour` requires `derp_region` or `derp_servers`")
		}
	}
	if c.WireGuardDialer != nil && c.WireGuardDialer.Detour != "" {
		if c.ListenPort != 0 {
			problems = append(problems, "`wireguard_dialer.detour` conflicts with `listen_port`")
		}
		if c.RelayServerPort != nil {
			problems = append(problems, "`wireguard_dialer.detour` conflicts with `relay_server_port`")
		}
	}
	for _, server := range c.DERPServers {
		if server.Server == "" {
			problems = append(problems, "missing `server` in `derp_servers`")
		}
	}
	if c.DERPRegion != 0 {
		problems = append(problems, "derp_region is unimplemented (tsnet cannot select a home DERP region)")
	}
	if len(c.DERPServers) > 0 {
		problems = append(problems, "derp_servers is unimplemented (tsnet cannot install a custom DERP region)")
	}
	if c.DisableControlDERPServers {
		problems = append(problems, "disable_control_derp_servers is unimplemented (tsnet cannot suppress the control DERP map)")
	}
	if c.DERPDialer.nonEmpty() {
		problems = append(problems, "derp_dialer is unimplemented (tsnet dials DERP traffic directly)")
	}
	if c.WireGuardDialer.nonEmpty() {
		problems = append(problems, "wireguard_dialer is unimplemented (tsnet dials WireGuard peer traffic directly)")
	}
	if c.ControlURL != "" {
		u, err := url.Parse(c.ControlURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			problems = append(problems, fmt.Sprintf("invalid control_url: %q", c.ControlURL))
		}
	}
	for _, route := range c.AdvertiseRoutes {
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			problems = append(problems, fmt.Sprintf("invalid advertise_routes prefix: %q", route))
			continue
		}
		if prefix.Bits() == 0 {
			problems = append(problems, "`advertise_routes` cannot be default, use `advertise_exit_node` instead")
		}
	}
	if c.AdvertiseExitNode && c.ExitNode != "" {
		problems = append(problems, "cannot advertise an exit node and use an exit node at the same time")
	}
	for _, tag := range c.AdvertiseTags {
		if !strings.HasPrefix(tag, "tag:") || len(tag) == len("tag:") {
			problems = append(problems, fmt.Sprintf("invalid advertise_tags entry (must be tag:<name>): %q", tag))
		}
	}
	for _, endpoint := range c.RelayServerStaticEndpoints {
		if _, err := netip.ParseAddrPort(endpoint); err != nil {
			problems = append(problems, fmt.Sprintf("invalid relay_server_static_endpoints address: %q", endpoint))
		}
	}
	if len(c.RelayServerStaticEndpoints) > 0 && c.RelayServerPort == nil {
		problems = append(problems, "`relay_server_static_endpoints` requires `relay_server_port`")
	}
	if c.SystemDialCallback != "" && c.SystemDialToken == "" {
		problems = append(problems, "system_dial_callback requires system_dial_token")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

func (c *startConfig) advertisePrefixes() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, route := range c.AdvertiseRoutes {
		if prefix, err := netip.ParsePrefix(route); err == nil {
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	return prefixes
}

func (c *startConfig) relayEndpoints() []netip.AddrPort {
	var endpoints []netip.AddrPort
	for _, endpoint := range c.RelayServerStaticEndpoints {
		if addrPort, err := netip.ParseAddrPort(endpoint); err == nil {
			endpoints = append(endpoints, addrPort)
		}
	}
	return endpoints
}

type dialRequest struct {
	Network   string `json:"network"` // tcp | udp
	Address   string `json:"address"` // host:port (udp: default destination)
	TimeoutMS int64  `json:"timeout_ms"`
	// ExitNode is the parameterized-reference selection
	// ({"tag": ..., "exit_node": ...}); tsnet has no
	// per-dial exit node, so the dial only proceeds when
	// it names the endpoint's configured exit node.
	ExitNode string `json:"exit_node,omitempty"`
}

type listenRequest struct {
	Network  string `json:"network"` // tcp | udp | tcp-fallback
	Address  string `json:"address"` // listen address (tcp/udp)
	Callback string `json:"callback"`
	Token    string `json:"token"`
}

func (r *listenRequest) validate() error {
	switch r.Network {
	case "tcp", "udp", "tcp-fallback":
	default:
		return fmt.Errorf("unknown listen network: %q", r.Network)
	}
	if r.Callback == "" || r.Token == "" {
		return fmt.Errorf("listen requires callback and token")
	}
	if r.Network != "tcp-fallback" && r.Address == "" {
		return fmt.Errorf("listen %s requires address", r.Network)
	}
	return nil
}

type dnsRequest struct {
	QueryB64  string `json:"query_b64"`
	TimeoutMS int64  `json:"timeout_ms"`
}

type certRequest struct {
	Domain string `json:"domain"`
}

type suspendRequest struct {
	Suspended bool `json:"suspended"`
}
