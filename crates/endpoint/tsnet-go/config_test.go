package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestConfigValidate(t *testing.T) {
	valid := startConfig{
		ControlURL:      "https://control.example.com",
		AdvertiseRoutes: []string{"10.0.0.0/8"},
		AdvertiseTags:   []string{"tag:server"},
	}
	if err := valid.validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	port := uint16(41641)
	relay := startConfig{
		RelayServerPort:            &port,
		RelayServerStaticEndpoints: []string{"203.0.113.7:41641"},
	}
	if err := relay.validate(); err != nil {
		t.Fatalf("relay config rejected: %v", err)
	}
	cases := []struct {
		config startConfig
		want   string
	}{
		{startConfig{ControlURL: "ftp://x"}, "control_url"},
		{startConfig{AdvertiseRoutes: []string{"0.0.0.0/0"}}, "advertise_exit_node"},
		{startConfig{AdvertiseRoutes: []string{"nope"}}, "advertise_routes"},
		{startConfig{AdvertiseExitNode: true, ExitNode: "peer"}, "at the same time"},
		{startConfig{AdvertiseTags: []string{"server"}}, "tag:"},
		{startConfig{RelayServerStaticEndpoints: []string{"203.0.113.7:1"}}, "requires `relay_server_port`"},
		{startConfig{RelayServerPort: &port, RelayServerStaticEndpoints: []string{"bad"}}, "relay_server_static_endpoints"},
		{startConfig{SystemDialCallback: "127.0.0.1:1"}, "system_dial_token"},
		{startConfig{DERPRegion: 5, DERPServers: []derpServer{{Server: "derp.example.com"}}}, "`derp_region` conflicts with `derp_servers`"},
		{startConfig{DERPRegion: 5}, "derp_region is unimplemented"},
		{startConfig{DERPServers: []derpServer{{}}}, "missing `server` in `derp_servers`"},
		{startConfig{DisableControlDERPServers: true}, "disable_control_derp_servers is unimplemented"},
		{startConfig{DERPDialer: &nestedDialer{Detour: "proxy", Fields: map[string]any{"detour": "proxy"}}}, "`derp_dialer.detour` requires"},
		{startConfig{ListenPort: 41641, WireGuardDialer: &nestedDialer{Detour: "proxy", Fields: map[string]any{"detour": "proxy"}}}, "`wireguard_dialer.detour` conflicts with `listen_port`"},
	}
	for _, tc := range cases {
		err := tc.config.validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("config %+v: want error containing %q, got %v", tc.config, tc.want, err)
		}
	}
	// All problems are listed at once.
	multi := startConfig{ControlURL: "x", AdvertiseTags: []string{"bad"}}
	err := multi.validate()
	if err == nil || !strings.Contains(err.Error(), "control_url") || !strings.Contains(err.Error(), "tag:") {
		t.Errorf("multi-problem config: got %v", err)
	}
}

func TestFrameRoundTrip(t *testing.T) {
	frame, err := encodeFrame("100.64.0.2:53", "tok", []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	header, payload, err := decodeFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if header.Addr != "100.64.0.2:53" || header.Token != "tok" || string(payload) != "payload" {
		t.Fatalf("round trip mismatch: %+v %q", header, payload)
	}
	if _, _, err := decodeFrame([]byte{0}); err == nil {
		t.Fatal("short frame accepted")
	}
	if _, _, err := decodeFrame([]byte{0, 10, '{'}); err == nil {
		t.Fatal("truncated frame accepted")
	}
	if tokenOK("tok", "tok2") || !tokenOK("tok", "tok") {
		t.Fatal("token comparison broken")
	}
}

func TestListenValidate(t *testing.T) {
	if err := (&listenRequest{Network: "tcp-fallback", Callback: "127.0.0.1:1", Token: "t"}).validate(); err != nil {
		t.Fatal(err)
	}
	for _, req := range []listenRequest{
		{Network: "sctp", Callback: "x", Token: "t"},
		{Network: "tcp", Address: ":80"},
		{Network: "udp", Callback: "x", Token: "t"},
	} {
		if err := req.validate(); err == nil {
			t.Errorf("request %+v accepted", req)
		}
	}
}

func TestNestedDialerDecode(t *testing.T) {
	var config startConfig
	raw := []byte(`{"derp_dialer":{"detour":{"tag":"proxy","peer":"p1"}},"wireguard_dialer":{}}`)
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	if !config.DERPDialer.nonEmpty() {
		t.Fatal("derp_dialer object form lost")
	}
	if config.WireGuardDialer.nonEmpty() {
		t.Fatal("empty wireguard_dialer must be a no-op")
	}
	if err := config.validate(); err == nil || !strings.Contains(err.Error(), "derp_dialer is unimplemented") {
		t.Fatalf("want derp_dialer rejection, got %v", err)
	}
}
