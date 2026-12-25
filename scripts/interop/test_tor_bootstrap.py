#!/usr/bin/env python3
"""Fixture tests for tor_bootstrap SOCKS5 parsing: replies
for every ATYP are consumed exactly (payload bytes after
the reply stay unread), fragmented delivery works, and
error replies / early EOF raise. No network beyond a
socketpair."""
import socket
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import tor_bootstrap as tb


class SocksReplyTest(unittest.TestCase):
    def pair_with(self, payload, fragment=False):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        if fragment:
            for byte in payload:
                right.sendall(bytes([byte]))
        else:
            right.sendall(payload)
        return left

    def test_ipv4_bound_addr_exact(self):
        sock = self.pair_with(
            b"\x05\x00\x00\x01\x7f\x00\x00\x01\x1f\x90HTTP/1.0")
        self.assertEqual(tb.read_socks_reply(sock), 0)
        self.assertEqual(sock.recv(8), b"HTTP/1.0")

    def test_domain_bound_addr_exact(self):
        host = b"example.com"
        sock = self.pair_with(
            b"\x05\x00\x00\x03" + bytes([len(host)]) + host
            + b"\x00\x50HTTP/1.0")
        self.assertEqual(tb.read_socks_reply(sock), 0)
        self.assertEqual(sock.recv(8), b"HTTP/1.0")

    def test_ipv6_bound_addr_exact(self):
        sock = self.pair_with(
            b"\x05\x00\x00\x04" + bytes(15) + b"\x01\x00\x50HTTP")
        self.assertEqual(tb.read_socks_reply(sock), 0)
        self.assertEqual(sock.recv(4), b"HTTP")

    def test_fragmented_reply(self):
        sock = self.pair_with(
            b"\x05\x00\x00\x01\x01\x02\x03\x04\x00\x50OK",
            fragment=True)
        self.assertEqual(tb.read_socks_reply(sock), 0)
        self.assertEqual(sock.recv(2), b"OK")

    def test_error_reply_code_returned(self):
        sock = self.pair_with(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        self.assertEqual(tb.read_socks_reply(sock), 5)

    def test_unknown_atyp_raises(self):
        sock = self.pair_with(b"\x05\x00\x00\x09")
        with self.assertRaises(RuntimeError):
            tb.read_socks_reply(sock)

    def test_early_eof_raises(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        right.sendall(b"\x05\x00\x00")
        right.close()
        with self.assertRaises(RuntimeError):
            tb.read_socks_reply(left)

    def test_greeting_roundtrip(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        right.sendall(b"\x05\x00")
        tb.socks_greeting(left)
        self.assertEqual(right.recv(3), b"\x05\x01\x00")

    def test_greeting_rejected(self):
        sock = self.pair_with(b"\x05\xff")
        with self.assertRaises(RuntimeError):
            tb.socks_greeting(sock)


if __name__ == "__main__":
    unittest.main()
