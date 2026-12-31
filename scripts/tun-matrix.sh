#!/usr/bin/env bash
# Real-device TUN matrix (Linux): runs the built sing-box binary
# against a real /dev/net/tun interface inside a throwaway
# user+network namespace, so auto_route policy routing, fwmark
# anti-loop, strict_route, DNS hijack, IPv6 and stop cleanup are
# exercised on the real kernel data plane without touching the
# host routing table.
#
# Topology inside the namespace:
#   app traffic --official sing-tun policy rules 9000-9010-->
#     table 2022 default dev sbtun0 --> userspace stack -->
#     direct outbound (iif=lo, non-tun source, falls through
#     to main table: the official anti-loop) --> veth upstream
#     10.99.0.2 / fd99::2 (echo servers)
# If the anti-loop rule ordering breaks, direct egress
# re-enters the tun and the TCP/UDP cases time out instead of
# echoing: that is the auto_route self-swallow failure this
# matrix exists to catch.
#
# Usage: scripts/tun-matrix.sh [path-to-sing-box-binary]
# Requires: unshare (userns+netns), iproute2, python3, ping.
# On a real VM/host run as root the same script works; the
# namespace keeps every route/rule change disposable either way.
set -u

BIN="${1:-target/debug/sing-box}"
case "$BIN" in
  /*) ;;
  *) BIN="$(pwd)/$BIN" ;;
esac

if [ "${SB_TUN_MATRIX_NS:-}" != "1" ]; then
  if [ ! -x "$BIN" ]; then
    echo "FAIL: binary not executable: $BIN (build it first)" >&2
    exit 2
  fi
  # Re-exec inside a fresh network namespace: plain netns when
  # privileged (CI sudo / real root), user+netns otherwise.
  if unshare -n true 2>/dev/null; then
    SB_TUN_MATRIX_NS=1 exec unshare -n "$0" "$BIN"
  fi
  SB_TUN_MATRIX_NS=1 exec unshare -Urn "$0" "$BIN"
fi

WORK="$(mktemp -d /tmp/sb-tun-matrix.XXXXXX)"
PASS=0
FAIL=0
SKIP=0
FAILED_CASES=""

cleanup_all() {
  [ -n "${SB_PID:-}" ] && kill "$SB_PID" 2>/dev/null
  [ -n "${ECHO_PID:-}" ] && kill "$ECHO_PID" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup_all EXIT

ok()   { PASS=$((PASS + 1)); echo "ok   - $1"; }
bad()  { FAIL=$((FAIL + 1)); FAILED_CASES="$FAILED_CASES $1"; echo "FAIL - $1"; }
check() { # check <name> <command...>
  local name="$1"; shift
  if "$@" >"$WORK/last.out" 2>&1; then ok "$name"; else bad "$name"; sed 's/^/       /' "$WORK/last.out" | head -40; return 1; fi
}
# Data-plane probes need connect()/sendto() to non-loopback
# addresses. Some sandboxes intercept those with EPERM even
# inside a private netns; detect that up front and skip (loudly)
# instead of reporting false kernel failures. CI runners and
# real VMs do not intercept, so the full matrix runs there.
DATA_PLANE=1
check_data() {
  local name="$1"; shift
  if [ "$DATA_PLANE" != "1" ]; then
    SKIP=$((SKIP + 1)); echo "skip - $name (sandbox blocks non-loopback connect)"
    return
  fi
  check "$name" "$@"
}

# ---- upstream echo servers (TCP+UDP, v4+v6) on the veth peer ----
cat > "$WORK/echo.py" <<'PY'
import socket, threading, sys
def tcp(addr, fam):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(addr); s.listen(16)
    while True:
        c, _ = s.accept()
        def h(c=c):
            try:
                while True:
                    d = c.recv(65536)
                    if not d: break
                    c.sendall(d)
            except OSError: pass
            c.close()
        threading.Thread(target=h, daemon=True).start()
def udp(addr, fam):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.bind(addr)
    while True:
        d, a = s.recvfrom(65536)
        s.sendto(d, a)
for fam, ip in [(socket.AF_INET, "10.99.0.2"), (socket.AF_INET6, "fd99::2")]:
    threading.Thread(target=tcp, args=((ip, 18080), fam), daemon=True).start()
    threading.Thread(target=udp, args=((ip, 18081), fam), daemon=True).start()
    threading.Thread(target=udp, args=((ip, 18082), fam), daemon=True).start()
print("echo ready", flush=True)
threading.Event().wait()
PY

# ---- client probe helper ----
cat > "$WORK/probe.py" <<'PY'
import socket, struct, sys
mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
if mode == "tcp":
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(5)
    s.connect((host, port)); s.sendall(b"hello tun matrix")
    data = b""
    while len(data) < 16:
        chunk = s.recv(65536)
        if not chunk: break
        data += chunk
    assert data == b"hello tun matrix", data
elif mode == "udp":
    s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(5)
    s.sendto(b"udp matrix", (host, port))
    data, _ = s.recvfrom(65536)
    assert data == b"udp matrix", data
elif mode == "dns":
    # Minimal A query for host.test, expect 10.99.0.2 in answer.
    qname = b"".join(bytes([len(p)]) + p.encode() for p in "host.test".split(".")) + b"\0"
    query = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
    s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(5)
    s.sendto(query, (host, port))
    data, _ = s.recvfrom(65536)
    assert data[:2] == b"\x12\x34", data.hex()
    assert socket.inet_aton("10.99.0.2") in data, data.hex()
print("probe ok")
PY

write_config() { # write_config <auto_route> <strict_route> <exclude_json>
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "dns": {
    "servers": [{"type": "hosts", "tag": "hosts",
                 "predefined": {"host.test": ["10.99.0.2"]}}],
    "final": "hosts"
  },
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
    "mtu": 1500, "auto_route": $1, "strict_route": $2,
    "route_exclude_address": $3
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [{"port": 53, "action": "hijack-dns"}],
    "final": "direct"
  }
}
EOF
}

start_sb() {
  env ${SB_ENV:-} "$BIN" run -c "$WORK/config.json" >"$WORK/sb.log" 2>&1 &
  SB_PID=$!
  # Readiness is the "sing-box started" line, logged only after
  # every stage (incl. TUN route/rule installation) completes.
  # The interface alone appears mid-setup (link created before
  # addresses/routes/rules are installed via iproute2), so
  # returning on link-up raced the first rule/route check of
  # each case (CI: A layout failed, later checks passed ms
  # later once installation finished).
  for _ in $(seq 1 50); do
    if ip link show sbtun0 >/dev/null 2>&1 &&
       grep -q "sing-box started" "$WORK/sb.log" 2>/dev/null; then
      return 0
    fi
    kill -0 "$SB_PID" 2>/dev/null || break
    sleep 0.2
  done
  echo "sing-box did not bring up sbtun0; log:" >&2
  tail -20 "$WORK/sb.log" >&2
  return 1
}

stop_sb() {
  kill -TERM "$SB_PID" 2>/dev/null
  # Cleanup deletes every route/rule via iproute2; case C has
  # ~64 subtracted routes, so allow ample shutdown time.
  for _ in $(seq 1 300); do
    kill -0 "$SB_PID" 2>/dev/null || break
    sleep 0.2
  done
  kill -KILL "$SB_PID" 2>/dev/null
  wait "$SB_PID" 2>/dev/null
  SB_PID=""
  sleep 0.3
}

rules_clean() {
  local dirty=0
  ip rule show | grep -q fwmark && dirty=1
  command -v nft >/dev/null 2>&1 && nft list table inet sing-box >/dev/null 2>&1 && dirty=1
  [ -n "$(ip route show table 2023)" ] && dirty=1
  ip rule show | grep -Eq '^(8999|900[0-9]|9010):' && dirty=1
  ip -6 rule show | grep -Eq '^(8999|900[0-9]|9010):' && dirty=1
  [ -n "$(ip route show table 2022)" ] && dirty=1
  [ -n "$(ip -6 route show table 2022)" ] && dirty=1
  ip link show sbtun0 >/dev/null 2>&1 && dirty=1
  if command -v iptables >/dev/null 2>&1; then
    iptables -t mangle -L sing-box-prematch >/dev/null 2>&1 && dirty=1
    iptables -t nat -L sing-box-nat >/dev/null 2>&1 && dirty=1
    iptables -t nat -L sb-bridge-bridge0 >/dev/null 2>&1 && dirty=1
  fi
  if [ "$dirty" = 1 ]; then
    echo "residue: rules:"; ip rule show; ip -6 rule show
    echo "residue: table 2022:"; ip route show table 2022; ip -6 route show table 2022
    echo "residue: links:"; ip -o link show
    return 1
  fi
}

# ---- namespace topology ----
ip link set lo up
ip link add veth0 type veth peer name veth1
ip addr add 10.99.0.1/24 dev veth0
ip addr add 10.99.0.2/24 dev veth1
ip -6 addr add fd99::1/64 dev veth0 nodad
ip -6 addr add fd99::2/64 dev veth1 nodad
ip link set veth0 up
ip link set veth1 up

python3 "$WORK/echo.py" >"$WORK/echo.log" 2>&1 &
ECHO_PID=$!
sleep 0.5
if ! python3 "$WORK/probe.py" tcp 10.99.0.2 18080 >/dev/null 2>&1; then
  DATA_PLANE=0
  echo "note: data-plane preflight blocked (EPERM); control-plane + cleanup cases still run"
fi

echo "== case A: auto_route + strict_route =="
write_config true true '[]'
if start_sb; then
  check "A tun interface up with addresses" sh -c \
    'ip addr show sbtun0 | grep -q "172.19.0.1/24" && ip -6 addr show sbtun0 | grep -q "fdfe:dcba:9876::1/126"'
  check "A official rule layout 9000-9010" sh -c '
    ip rule show | grep -q "^9000:.*to 172.19.0.0/24 lookup 2022" &&
    ip rule show | grep -q "^9001:.*lookup 2022 suppress_prefixlength 0" &&
    ip rule show | grep -q "^9002:.*not from all dport 53 lookup main suppress_prefixlength 0" &&
    ip rule show | grep -q "^9003:.*not from all iif lo lookup 2022" &&
    ip rule show | grep -q "^9010:.*nop" &&
    ip -6 rule show | grep -q "^9004:.*lookup 2022" &&
    ! ip rule show | grep -q fwmark ||
    { echo "v4 rules:"; ip rule show; echo "v6 rules:"; ip -6 rule show; false; }'
  check "A strict_route both families: no unreachable" sh -c \
    '! ip rule show | grep -q unreachable && ! ip -6 rule show | grep -q unreachable'
  check "A table 2022 default v4+v6 via tun" sh -c \
    'ip route show table 2022 | grep -q "^default dev sbtun0" && ip -6 route show table 2022 | grep -q "^default dev sbtun0"'
  check_data "A TCP echo via tun (anti-loop)" \
    python3 "$WORK/probe.py" tcp 10.99.0.2 18080
  check_data "A UDP echo via tun" \
    python3 "$WORK/probe.py" udp 10.99.0.2 18081
  check_data "A ICMP echo to tun address" \
    ping -c 1 -W 3 172.19.0.1
  check_data "A DNS hijack at 172.19.0.2" \
    python3 "$WORK/probe.py" dns 172.19.0.2 53
  check_data "A DNS hijack via port-53 rule (8.8.8.8)" \
    python3 "$WORK/probe.py" dns 8.8.8.8 53
  check_data "A IPv6 TCP echo via tun" \
    python3 "$WORK/probe.py" tcp fd99::2 18080
  check_data "A IPv6 UDP echo via tun" \
    python3 "$WORK/probe.py" udp fd99::2 18081
  check_data "A IPv6 ICMP echo to tun address" \
    ping -6 -c 1 -W 3 fdfe:dcba:9876::1
  stop_sb
  check "A stop cleanup: rules/table/interface gone" rules_clean
else
  bad "A start"
fi

echo "== case B: auto_route off =="
write_config false false '[]'
if start_sb; then
  check "B no auto_route rules (9000-9010)" sh -c \
    '! ip rule show | grep -Eq "^(900[0-9]|9010):" && ! ip -6 rule show | grep -Eq "^(900[0-9]|9010):"'
  check "B v6 oif rule + ::/0 table route (official non-auto_route)" sh -c \
    'ip -6 rule show | grep -q "^8999:.*oif sbtun0 lookup 2022" && ip -6 route show table 2022 | grep -q "^default dev sbtun0"'
  check "B v4 table 2022 empty" sh -c \
    '[ -z "$(ip route show table 2022)" ]'
  check_data "B upstream still reachable via main table" \
    python3 "$WORK/probe.py" tcp 10.99.0.2 18080
  stop_sb
  check "B stop cleanup" rules_clean
else
  bad "B start"
fi

echo "== case C: auto_route + route_exclude_address =="
write_config true false '["10.99.0.2/32"]'
if start_sb; then
  check "C exclude subtracted from table routes (no default)" sh -c \
    '! ip route show table 2022 | grep -q "^default" && ip route show table 2022 | grep -q "^128.0.0.0/1 dev sbtun0"'
  check_data "C excluded upstream reachable (bypasses tun)" \
    python3 "$WORK/probe.py" tcp 10.99.0.2 18080
  check_data "C DNS hijack still active" \
    python3 "$WORK/probe.py" dns 172.19.0.2 53
  stop_sb
  check "C stop cleanup (restart residue check)" rules_clean
else
  bad "C start"
fi

echo "== case D: strict_route v4-only blocks v6 =="
cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24"], "mtu": 1500,
    "auto_route": true, "strict_route": true
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "direct"}
}
EOF
if start_sb; then
  check "D v6 unreachable, v4 not" sh -c \
    'ip -6 rule show | grep -q unreachable && ! ip rule show | grep -q unreachable'
  stop_sb
  check "D stop cleanup" rules_clean
else
  bad "D start"
fi


echo "== case E: auto_redirect (nftables tcp redirect + udp mark) + multi_queue =="
if command -v nft >/dev/null 2>&1; then
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "dns": {
    "servers": [{"type": "hosts", "tag": "hosts",
                 "predefined": {"host.test": ["10.99.0.2"]}}],
    "final": "hosts"
  },
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
    "mtu": 1500, "auto_route": true, "auto_redirect": true,
    "multi_queue": true
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [{"port": 53, "action": "hijack-dns"}],
    "final": "direct"
  }
}
EOF
  if start_sb; then
    check "E nft table inet sing-box with redirect+mark chains" sh -c \
      'nft list table inet sing-box | grep -q redirect && nft list table inet sing-box | grep -qE "meta mark (& 0x[0-9a-f]+ == )?0x00002024"' || tail -20 "$WORK/sb.log"
    check "E fwmark policy rule to tun table" sh -c \
      'ip rule show | grep -q "fwmark 0x2023 lookup 2022"'
    check_data "E TCP echo via auto_redirect" \
      python3 "$WORK/probe.py" tcp 10.99.0.2 18080
    check_data "E UDP echo via auto_redirect" \
      python3 "$WORK/probe.py" udp 10.99.0.2 18081
    if ! check_data "E DNS hijack via auto_redirect (8.8.8.8)" \
      python3 "$WORK/probe.py" dns 8.8.8.8 53; then
      echo "--- E DNS debug: nft table ---"; nft list table inet sing-box 2>&1 | head -30
      echo "--- E DNS debug: ip rule ---"; ip rule show; ip route show table 2023
      echo "--- E DNS debug: rp_filter/route/ss ---"
      sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.lo.rp_filter net.ipv4.conf.default.rp_filter 2>&1
      ip route get 8.8.8.8 2>&1; ip route get 8.8.8.8 mark 0x2023 2>&1
      ss -ulnp 2>&1 | head -20
      echo "--- E DNS debug: sb.log tail ---"; tail -30 "$WORK/sb.log"
    fi
    check_data "E IPv6 TCP echo via auto_redirect" \
      python3 "$WORK/probe.py" tcp fd99::2 18080
    check_data "E ICMP echo forwarded to veth peer" \
      ping -c 1 -W 3 10.99.0.2
    stop_sb
    check "E stop cleanup: nft/fwmark/rules/interface gone" rules_clean
  else
    bad "E start"
  fi
else
  SKIP=$((SKIP + 1)); echo "skip - E auto_redirect (nft not installed)"
fi

echo "== case F: tun inside named netns =="
if ip netns add sbpeer 2>/dev/null; then
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24"], "mtu": 1500, "netns": "sbpeer"
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "direct"}
}
EOF
  "$BIN" run -c "$WORK/config.json" >"$WORK/sb.log" 2>&1 &
  SB_PID=$!
  started=0
  for _ in $(seq 1 50); do
    grep -q "sing-box started" "$WORK/sb.log" 2>/dev/null && started=1 && break
    kill -0 "$SB_PID" 2>/dev/null || break
    sleep 0.2
  done
  if [ "$started" = 1 ]; then
    check "F interface exists in sbpeer netns, not here" sh -c \
      'ip netns exec sbpeer ip link show sbtun0 >/dev/null && ip netns exec sbpeer ip addr show sbtun0 | grep -q "172.19.0.1/24" && ! ip link show sbtun0 >/dev/null 2>&1'
    stop_sb
    check "F stop cleanup: interface gone from sbpeer" sh -c \
      '! ip netns exec sbpeer ip link show sbtun0 >/dev/null 2>&1'
  else
    bad "F start"; tail -20 "$WORK/sb.log" >&2; stop_sb
  fi
  ip netns del sbpeer 2>/dev/null
else
  SKIP=$((SKIP + 1)); echo "skip - F netns (ip netns add unavailable)"
fi

echo "== case G: fragmentation (large UDP + large ping) =="
write_config true false '[]'
if start_sb; then
  cat > "$WORK/frag.py" <<'FRAGPY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
payload = b"f" * 4000
s.sendto(payload, ("10.99.0.2", 18081))
data, _ = s.recvfrom(65536)
assert data == payload, len(data)
print("frag ok")
FRAGPY
  check_data "G 4000-byte UDP echo via tun (fragmented)" \
    python3 "$WORK/frag.py"
  check_data "G large ICMP echo forwarded (2000-byte payload)" \
    ping -c 1 -W 3 -s 2000 10.99.0.2
  check_data "G ICMP echo forwarded to veth peer" \
    ping -c 1 -W 3 10.99.0.2
  check_data "G IPv6 ICMP echo forwarded to veth peer" \
    ping -6 -c 1 -W 3 fd99::2
  stop_sb
  check "G stop cleanup" rules_clean
else
  bad "G start"
fi

echo "== case H: pre-match bypass to bridge outbound (packet forwarding) =="
if command -v nft >/dev/null 2>&1; then
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
    "mtu": 1500, "auto_route": true
  }],
  "outbounds": [
    {"type": "bridge", "tag": "bridge", "interface": "veth0"},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "rules": [
      {"ip_cidr": ["10.99.0.0/24", "fd99::/64"],
       "action": "bypass", "outbound": "bridge"}
    ],
    "final": "direct"
  }
}
EOF
  if start_sb; then
    check "H bridge interface bridge0 up" sh -c \
      'ip link show bridge0 | grep -q "state UNKNOWN\|state UP"'
    check "H nft masquerade table for bridge port" sh -c \
      'nft list table inet sing-box-bridge0 | grep -q "ip saddr 192.0.2.1 masquerade"'
    check "H policy rule iif bridge0 lookup 2200" sh -c \
      'ip rule show | grep -q "^100:.*iif bridge0 lookup 2200" && ip rule show | grep -q "^101:.*to 192.0.2.1 lookup main"'
    check "H bridge table has connected upstream route" sh -c \
      'ip route show table 2200 | grep -q "10.99.0.0/24 dev veth0" || { echo "table 2200:"; ip route show table 2200; ip -6 route show table 2200; echo "veth0 routes:"; ip -j route show dev veth0; echo "sb.log:"; tail -20 '"$WORK"'/sb.log; false; }'
    check_data "H TCP echo via bridge packet forwarding" \
      python3 "$WORK/probe.py" tcp 10.99.0.2 18080
    check_data "H UDP echo via bridge packet forwarding" \
      python3 "$WORK/probe.py" udp 10.99.0.2 18081
    check_data "H ICMP echo via bridge packet forwarding" \
      ping -c 1 -W 3 10.99.0.2
    check_data "H IPv6 TCP echo via bridge packet forwarding" \
      python3 "$WORK/probe.py" tcp fd99::2 18080
    stop_sb
    check "H stop cleanup: bridge interface/nft/rules/table gone" sh -c \
      '! ip link show bridge0 >/dev/null 2>&1 && ! nft list table inet sing-box-bridge0 >/dev/null 2>&1 && ! ip rule show | grep -q "iif bridge0" && [ -z "$(ip route show table 2200)" ]'
    check "H stop cleanup: tun residue" rules_clean
  else
    bad "H start"
    tail -30 "$WORK/sb.log" >&2
  fi
else
  SKIP=$((SKIP + 1)); echo "skip - H bridge pre-match (nft not installed)"
fi

echo "== case I: accepted UDP dispatcher session + multicast drop + WG bbr =="
cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
    "mtu": 1500, "auto_route": true,
    "udp_mapping": "endpoint_independent",
    "udp_filtering": "address_and_port_dependent"
  }],
  "endpoints": [{
    "type": "wireguard", "tag": "wg-bbr",
    "tcp_congestion_control": "bbr",
    "address": ["10.66.0.2/24"],
    "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "peers": [{
      "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "allowed_ips": ["10.66.0.0/24"]
    }]
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "direct"}
}
EOF
if start_sb; then
  check "I wireguard endpoint with tcp_congestion_control=bbr started" sh -c \
    '! grep -qi "tcp_congestion_control=bbr" '"$WORK"'/sb.log'
  cat > "$WORK/udp2.py" <<'UDP2PY'
import socket
# One client socket, two destinations: endpoint-independent
# dispatcher session reuse, replies unmapped/filtered back.
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(b"one", ("10.99.0.2", 18081))
data, src = s.recvfrom(65536)
assert data == b"one" and src == ("10.99.0.2", 18081), (data, src)
s.sendto(b"two", ("10.99.0.2", 18082))
data, src = s.recvfrom(65536)
assert data == b"two" and src == ("10.99.0.2", 18082), (data, src)
print("udp2 ok")
UDP2PY
  check_data "I accepted UDP one socket two destinations" \
    python3 "$WORK/udp2.py"
  cat > "$WORK/mcast.py" <<'MCASTPY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5)
s.sendto(b"mdns", ("224.0.0.251", 5353))
try:
    data, src = s.recvfrom(65536)
    raise SystemExit(f"unexpected multicast reply {data!r} from {src}")
except socket.timeout:
    print("multicast dropped ok")
MCASTPY
  check_data "I multicast UDP dropped (no ForwardMulticast)" \
    python3 "$WORK/mcast.py"
  check_data "I ICMP echo forwarded to veth peer" \
    ping -c 1 -W 3 10.99.0.2
  stop_sb
  check "I stop cleanup" rules_clean
else
  bad "I start"
  tail -30 "$WORK/sb.log" >&2
fi


echo "== case J: packet IO batch/GSO/GRO + multi-queue engines (batch 4) =="
# mtu 1500 < 49152 enables IFF_VNET_HDR + TUNSETOFFLOAD
# (protocol/tun/inbound.go enableGSO); multi_queue opens one
# queue fd per CPU and the stack runs an engine per queue.
cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
    "mtu": 1500, "auto_route": true, "multi_queue": true
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "direct"}
}
EOF
if start_sb; then
  check "J stack log reports queue count + profile" sh -c \
    'grep -Eq "tcp engine: own, [0-9]+ queue\(s\), profile (Full|Compact)" '"$WORK"'/sb.log'
  check "J tun device exposes queue(s)" sh -c \
    'ip -d link show sbtun0 | grep -Eq "numrxqueues [0-9]+"'
  cat > "$WORK/bulk.py" <<'BULKPY'
import socket, threading
# 4 parallel flows x 1MiB echo: exercises ingress burst
# reads, GSO aggregate split, GRO coalesce on egress and
# per-queue engine flow hashing.
errors = []
def flow(n):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(20)
        s.connect(("10.99.0.2", 18080))
        payload = bytes([n]) * (1024 * 1024)
        def send():
            s.sendall(payload)
            s.shutdown(socket.SHUT_WR)
        t = threading.Thread(target=send); t.start()
        data = b""
        while len(data) < len(payload):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
        t.join()
        assert data == payload, (n, len(data))
        s.close()
    except Exception as e:
        errors.append((n, repr(e)))
threads = [threading.Thread(target=flow, args=(n,)) for n in range(4)]
for t in threads: t.start()
for t in threads: t.join()
assert not errors, errors
# UDP segment run: 50 pipelined 1200-byte datagrams.
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(10)
for i in range(50):
    s.sendto(bytes([i]) * 1200, ("10.99.0.2", 18081))
got = 0
while got < 50:
    data, _ = s.recvfrom(65536)
    assert len(data) == 1200, len(data)
    got += 1
print("bulk ok")
BULKPY
  check_data "J 4x1MiB TCP bulk + 50x1200B UDP via GSO/multi-queue" \
    python3 "$WORK/bulk.py"
  check_data "J IPv6 TCP echo via GSO/multi-queue" \
    python3 "$WORK/probe.py" tcp fd99::2 18080
  stop_sb
  check "J stop cleanup" rules_clean
else
  bad "J start"
  tail -30 "$WORK/sb.log" >&2
fi

# Cases K/L/M: stack options (batch 5). system/mixed NAT
# accepted TCP to a kernel listener on the tun address
# (next address as NAT source); gvisor runs the own engine
# with gVisor buffer sizes. All must carry TCP/UDP/ICMP/DNS
# and IPv6 TCP through auto_route.
for stack_case in "K system" "L mixed" "M gvisor"; do
  set -- $stack_case
  letter=$1; stack=$2
  echo "== case $letter: stack=$stack =="
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "dns": {
    "servers": [{"type": "hosts", "tag": "hosts",
                 "predefined": {"host.test": ["10.99.0.2"]}}],
    "final": "hosts"
  },
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
    "mtu": 1500, "auto_route": true, "stack": "$stack"
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "direct"}
}
EOF
  if start_sb; then
    check "$letter stack log reports $stack" sh -c \
      'grep -q "stack: '"$stack"'," '"$WORK"'/sb.log'
    check_data "$letter TCP echo via stack=$stack" \
      python3 "$WORK/probe.py" tcp 10.99.0.2 18080
    check_data "$letter UDP echo via stack=$stack" \
      python3 "$WORK/probe.py" udp 10.99.0.2 18081
    check_data "$letter ICMP echo to veth peer via stack=$stack" \
      ping -c 1 -W 3 10.99.0.2
    check_data "$letter DNS hijack via stack=$stack" \
      python3 "$WORK/probe.py" dns 172.19.0.2 53
    check_data "$letter IPv6 TCP echo via stack=$stack" \
      python3 "$WORK/probe.py" tcp fd99::2 18080
    check_data "$letter IPv6 UDP echo via stack=$stack" \
      python3 "$WORK/probe.py" udp fd99::2 18081
    stop_sb
    check "$letter stop cleanup" rules_clean
  else
    bad "$letter start"
    tail -30 "$WORK/sb.log" >&2
  fi
done


# ---- batch 6: auto_redirect nfqueue/sets/iptables/docker/DNS ----
# Peer namespace with a non-local destination (10.98.0.2):
# fib-local destinations skip pre-match entirely, so true
# kernel bypass / redirect verdicts need a routed peer.
PEER=0
if ip netns add sbpeer2 2>/dev/null; then
  ip link add veth2 type veth peer name veth3
  ip addr add 10.98.0.1/24 dev veth2
  ip link set veth2 up
  ip link set veth3 netns sbpeer2
  ip netns exec sbpeer2 ip addr add 10.98.0.2/24 dev veth3
  ip netns exec sbpeer2 ip addr add 10.98.0.3/24 dev veth3
  ip netns exec sbpeer2 ip link set lo up
  ip netns exec sbpeer2 ip link set veth3 up
  ip netns exec sbpeer2 ip route add default via 10.98.0.1
  cat > "$WORK/peer_echo.py" <<'PEERPY'
import socket, threading
def tcp():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.98.0.2", 18080)); s.listen(16)
    while True:
        c, _ = s.accept()
        def h(c=c):
            try:
                while True:
                    d = c.recv(65536)
                    if not d: break
                    c.sendall(d)
            except OSError: pass
            c.close()
        threading.Thread(target=h, daemon=True).start()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.98.0.2", 18081))
    while True:
        d, a = s.recvfrom(65536)
        s.sendto(d, a)
threading.Thread(target=tcp, daemon=True).start()
threading.Thread(target=udp, daemon=True).start()
threading.Event().wait()
PEERPY
  ip netns exec sbpeer2 python3 "$WORK/peer_echo.py" >"$WORK/peer.log" 2>&1 &
  PEER_PID=$!
  sleep 0.5
  PEER=1
fi

cat > "$WORK/drop_probe.py" <<'DROPPY'
import socket, sys
# Connect must time out (drop verdict), not refuse/succeed.
s = socket.socket(); s.settimeout(2.5)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    raise SystemExit("connect unexpectedly succeeded")
except socket.timeout:
    print("drop ok")
except ConnectionRefusedError:
    raise SystemExit("connect refused, expected drop timeout")
DROPPY

if [ "$PEER" = 1 ] && command -v nft >/dev/null 2>&1; then
  echo "== case N: nfqueue pre-match true bypass + drop verdict =="
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "dns": {"servers": [{"type": "hosts", "tag": "hosts",
           "predefined": {"host.test": ["10.99.0.2"]}}], "final": "hosts"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
    "mtu": 1500, "auto_route": true, "auto_redirect": true
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rules": [
      {"port": 53, "action": "hijack-dns"},
      {"ip_cidr": ["10.98.0.3/32"], "action": "reject", "method": "drop"},
      {"ip_cidr": ["10.98.0.0/24"], "action": "bypass"}
    ],
    "final": "direct"
  }
}
EOF
  # final direct would also reach the peer; make bypass the
  # only path by rejecting everything else at the stack:
  # (bypass verdict is kernel-side, stack never sees it)
  python3 - "$WORK/config.json" <<'PYEOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
cfg["route"]["rules"].append({"action": "reject"})
cfg["route"]["final"] = "direct"
json.dump(cfg, open(sys.argv[1], "w"))
PYEOF
  if start_sb; then
    check "N nft prematch queue rules (tcp/udp/icmp)" sh -c \
      'nft list table inet sing-box | grep -Eq "queue (num 100|flags bypass to 100)" && nft list chain inet sing-box output_prematch | grep -q queue'
    check_data "N TCP echo to peer via kernel bypass (stack rejects rest)" \
      python3 "$WORK/probe.py" tcp 10.98.0.2 18080
    check_data "N UDP echo to peer via kernel bypass" \
      python3 "$WORK/probe.py" udp 10.98.0.2 18081
    check_data "N drop verdict times out (10.98.0.3)" \
      python3 "$WORK/drop_probe.py" 10.98.0.3 18080
    check_data "N DNS hijack DNAT (8.8.8.8)" \
      python3 "$WORK/probe.py" dns 8.8.8.8 53
    stop_sb
    check "N stop cleanup" rules_clean
  else
    bad "N start"; tail -30 "$WORK/sb.log" >&2
  fi

  echo "== case O: auto_redirect disable_mark_mode (nfqueue forwarded TCP only) =="
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "dns": {"servers": [{"type": "hosts", "tag": "hosts",
           "predefined": {"host.test": ["10.99.0.2"]}}], "final": "hosts"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24", "fdfe:dcba:9876::1/126"],
    "mtu": 1500, "auto_route": true, "auto_redirect": true,
    "auto_redirect_disable_mark_mode": true
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"rules": [{"port": 53, "action": "hijack-dns"}], "final": "direct"}
}
EOF
  if start_sb; then
    check "O no output_prematch/mark chains, prerouting queue only" sh -c \
      '! nft list table inet sing-box | grep -q output_prematch && ! nft list table inet sing-box | grep -q prerouting_mark && nft list chain inet sing-box prerouting_prematch | grep -Eq "queue (num 100|flags bypass to 100)"'
    check_data "O TCP echo to peer via output NAT redirect" \
      python3 "$WORK/probe.py" tcp 10.98.0.2 18080
    check_data "O UDP echo to peer via tun stack" \
      python3 "$WORK/probe.py" udp 10.98.0.2 18081
    check_data "O DNS hijack DNAT (8.8.8.8)" \
      python3 "$WORK/probe.py" dns 8.8.8.8 53
    stop_sb
    check "O stop cleanup" rules_clean
  else
    bad "O start"; tail -30 "$WORK/sb.log" >&2
  fi

  echo "== case P: route_address_set static + auto_redirect live set update =="
  cat > "$WORK/route-set.json" <<'EOF'
{"version": 3, "rules": [{"ip_cidr": ["10.98.0.0/24"]}]}
EOF
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24"], "mtu": 1500, "auto_route": true,
    "route_address_set": ["route-set"]
  }],
  "outbounds": [{"type": "direct", "tag": "direct", "bind_interface": "veth2"}],
  "route": {
    "rule_set": [{"type": "local", "tag": "route-set", "path": "$WORK/route-set.json"}],
    "final": "direct"
  }
}
EOF
  if start_sb; then
    check "P1 table 2022 only set prefix, no default" sh -c \
      'ip route show table 2022 | grep -q "^10.98.0.0/24 dev sbtun0" && ! ip route show table 2022 | grep -q "^default"'
    check_data "P1 TCP echo to peer in set prefix" \
      python3 "$WORK/probe.py" tcp 10.98.0.2 18080
    stop_sb
    check "P1 stop cleanup" rules_clean
  else
    bad "P1 start"; tail -30 "$WORK/sb.log" >&2
  fi
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24"], "mtu": 1500, "auto_route": true,
    "auto_redirect": true, "route_address_set": ["route-set"]
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {
    "rule_set": [{"type": "local", "tag": "route-set", "path": "$WORK/route-set.json"}],
    "final": "direct"
  }
}
EOF
  if start_sb; then
    check "P2 nft named set has initial prefix" sh -c \
      'nft list set inet sing-box inet4_route_address_set | grep -q "10.98.0.0/24"'
    check_data "P2 TCP echo to peer (set-gated redirect)" \
      python3 "$WORK/probe.py" tcp 10.98.0.2 18080
    sleep 1.2
    cat > "$WORK/route-set.json" <<'EOF'
{"version": 3, "rules": [{"ip_cidr": ["10.97.0.0/24"]}]}
EOF
    check "P2 live set update after rule-set file change" sh -c '
      for _ in $(seq 1 40); do
        nft list set inet sing-box inet4_route_address_set 2>/dev/null | grep -q "10.97.0.0/24" && exit 0
        sleep 0.25
      done
      nft list set inet sing-box inet4_route_address_set; exit 1'
    stop_sb
    check "P2 stop cleanup" rules_clean
  else
    bad "P2 start"; tail -30 "$WORK/sb.log" >&2
  fi

  echo "== case R: Docker DOCKER-USER + bridge-ingress return =="
  iptables -t filter -N DOCKER-USER 2>/dev/null
  iptables -t filter -A DOCKER-USER -j DROP 2>/dev/null
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24"], "mtu": 1500,
    "auto_route": true, "auto_redirect": true
  }],
  "outbounds": [
    {"type": "bridge", "tag": "bridge", "interface": "veth0"},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "rules": [{"ip_cidr": ["10.99.0.0/24"], "action": "bypass", "outbound": "bridge"}],
    "final": "direct"
  }
}
EOF
  if start_sb; then
    check "R DOCKER-USER accept rules with sing-box comments" sh -c \
      'iptables -t filter -S DOCKER-USER | grep -q "sing-box: Docker compatibility output to tun" && iptables -t filter -S DOCKER-USER | grep -q "sing-box: Docker compatibility input from tun"'
    check "R bridge-ingress return in prematch" sh -c \
      'nft list chain inet sing-box prerouting_prematch | grep -q "iifname \"bridge0\" return"'
    check_data "R TCP echo to peer via auto_redirect+bridge config" \
      python3 "$WORK/probe.py" tcp 10.98.0.2 18080
    stop_sb
    check "R DOCKER-USER sing-box rules removed on stop" sh -c \
      '! iptables -t filter -S DOCKER-USER | grep -q "sing-box: Docker"'
    check "R stop cleanup" rules_clean
  else
    bad "R start"; tail -30 "$WORK/sb.log" >&2
  fi
  iptables -t filter -F DOCKER-USER 2>/dev/null
  iptables -t filter -X DOCKER-USER 2>/dev/null

  echo "== case S: DNS native (no DNAT) vs hijack =="
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "dns": {"servers": [{"type": "hosts", "tag": "hosts",
           "predefined": {"host.test": ["10.99.0.2"]}}], "final": "hosts"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24"], "mtu": 1500,
    "auto_route": true, "auto_redirect": true, "dns_mode": "native"
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "direct"}
}
EOF
  if start_sb; then
    check "S native: no DNS DNAT rule in nft table" sh -c \
      '! nft list table inet sing-box | grep -Eq "dnat ip6? to"'
    check_data "S DNS query to tun DNS address answered" \
      python3 "$WORK/probe.py" dns 172.19.0.2 53
    check_data "S TCP echo to peer still works" \
      python3 "$WORK/probe.py" tcp 10.98.0.2 18080
    stop_sb
    check "S stop cleanup" rules_clean
  else
    bad "S start"; tail -30 "$WORK/sb.log" >&2
  fi

  echo "== case T: loopback/mptcp/mac/uid/interface nft matching =="
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24"], "mtu": 1500,
    "auto_route": true, "auto_redirect": true,
    "loopback_address": ["127.0.0.1"],
    "exclude_mptcp": true,
    "exclude_interface": ["veth9"],
    "exclude_uid_range": ["60000:60010"],
    "exclude_mac_address": ["02:00:00:00:00:99"]
  }],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"final": "direct"}
}
EOF
  if start_sb; then
    check "T nft loopback set + skuid + ether + multipath return" sh -c '
      nft list table inet sing-box > /tmp/sb-t-nft.txt
      grep -q "inet4_loopback_address_set" /tmp/sb-t-nft.txt &&
      grep -q "meta skuid" /tmp/sb-t-nft.txt &&
      grep -q "ether saddr" /tmp/sb-t-nft.txt &&
      grep -q "tcp option mptcp exists return" /tmp/sb-t-nft.txt &&
      grep -q "veth9" /tmp/sb-t-nft.txt ||
      { cat /tmp/sb-t-nft.txt; false; }'
    check_data "T TCP echo to peer with excludes configured" \
      python3 "$WORK/probe.py" tcp 10.98.0.2 18080
    stop_sb
    check "T stop cleanup" rules_clean
  else
    bad "T start"; tail -30 "$WORK/sb.log" >&2
  fi
else
  SKIP=$((SKIP + 1)); echo "skip - N/O/P/R/S/T batch6 nft cases (peer netns or nft unavailable)"
fi

if [ "$PEER" = 1 ] && command -v iptables >/dev/null 2>&1; then
  echo "== case Q: iptables fallback (DISABLE_NFTABLES) auto_redirect + bridge =="
  cat > "$WORK/config.json" <<EOF
{
  "log": {"level": "info"},
  "dns": {"servers": [{"type": "hosts", "tag": "hosts",
           "predefined": {"host.test": ["10.99.0.2"]}}], "final": "hosts"},
  "inbounds": [{
    "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
    "address": ["172.19.0.1/24"], "mtu": 1500,
    "auto_route": true, "auto_redirect": true,
    "exclude_uid_range": ["60000:60010"]
  }],
  "outbounds": [
    {"type": "bridge", "tag": "bridge", "interface": "veth0"},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "rules": [
      {"port": 53, "action": "hijack-dns"},
      {"ip_cidr": ["10.99.0.0/24"], "action": "bypass", "outbound": "bridge"}
    ],
    "final": "direct"
  }
}
EOF
  SB_ENV="DISABLE_NFTABLES=1"
  if start_sb; then
    check "Q iptables prematch/nat chains, no nft table" sh -c \
      'iptables -t mangle -L sing-box-prematch >/dev/null && iptables -t nat -L sing-box-nat >/dev/null && ! nft list table inet sing-box >/dev/null 2>&1'
    check "Q bridge iptables masquerade chain" sh -c \
      'iptables -t nat -S sb-bridge-bridge0 | grep -qi masquerade'
    check_data "Q TCP echo to peer via iptables auto_redirect" \
      python3 "$WORK/probe.py" tcp 10.98.0.2 18080
    check_data "Q UDP echo to peer via iptables auto_redirect" \
      python3 "$WORK/probe.py" udp 10.98.0.2 18081
    check_data "Q DNS hijack via iptables (8.8.8.8)" \
      python3 "$WORK/probe.py" dns 8.8.8.8 53
    stop_sb
    check "Q stop cleanup (iptables chains gone)" rules_clean
  else
    bad "Q start"; tail -30 "$WORK/sb.log" >&2
  fi
  SB_ENV=""
else
  SKIP=$((SKIP + 1)); echo "skip - Q iptables fallback (peer netns or iptables unavailable)"
fi

if [ "$PEER" = 1 ]; then
  [ -n "${PEER_PID:-}" ] && kill "$PEER_PID" 2>/dev/null
  ip netns del sbpeer2 2>/dev/null
fi

echo
echo "tun-matrix: $PASS passed, $FAIL failed, $SKIP skipped${FAILED_CASES:+ (failed:$FAILED_CASES)}"
[ "$FAIL" -eq 0 ]
