# Copyright (C) 2026 Artur Dzottsoev
# SPDX-License-Identifier: AGPL-3.0-only
"""Unit tests for protocol framing, mux accounting and config loading."""
import base64
import os
import socket
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import relay


class ProtocolTests(unittest.TestCase):
    def test_version_is_available_without_server_config(self):
        import subprocess
        result = subprocess.run([sys.executable, relay.__file__, "--version"],
                                capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.strip(), "ABRelay " + relay.__version__)

    def test_proxy_authorization(self):
        cfg = relay.Config(role="alice", proxy_username="user", proxy_password="pass")
        self.assertTrue(relay.proxy_authorized(cfg, {"proxy-authorization": "Basic dXNlcjpwYXNz"}))
        self.assertFalse(relay.proxy_authorized(cfg, {"proxy-authorization": "Basic dXNlcjpiYWQ="}))
        self.assertFalse(relay.proxy_authorized(cfg, {}))

    def test_frame_round_trip(self):
        for sid, kind, payload in [(1, relay.DATA, b"hi"), (0, relay.PING, b""), (999, relay.OPEN, b"connect host:443")]:
            f = relay.frame(sid, kind, payload)
            s2, k2, p2 = relay.unframe(f)
            self.assertEqual((s2, k2, p2), (sid, kind, payload))

    def test_frame_layout_type_first(self):
        """Type byte comes first, then stream id — different from sibling projects."""
        f = relay.frame(1, relay.DATA, b"x")
        self.assertEqual(f[0], relay.DATA)
        self.assertEqual(f[1:5], b"\x00\x00\x00\x01")
        self.assertEqual(f[5:], b"x")

    def test_destination_rejects_private(self):
        with self.assertRaises(PermissionError):
            relay.resolve_destination("127.0.0.1", 80)
        with self.assertRaises(PermissionError):
            relay.resolve_destination("10.0.0.1", 80)

    def test_destination_allowlist_re_allows(self):
        out = relay.resolve_destination("127.0.0.1", 80, ["127.0.0.0/8"])
        self.assertEqual(out, [("127.0.0.1", 80)])

    def test_parse_host_port(self):
        self.assertEqual(relay.parse_host_port("example.com:443"), ("example.com", 443))
        self.assertEqual(relay.parse_host_port("example.com"), ("example.com", 443))
        self.assertEqual(relay.parse_host_port("[::1]:8443"), ("::1", 8443))

    def test_ws_accept(self):
        self.assertEqual(
            relay.ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        )

    def test_config_loads_password_from_env(self):
        import tempfile, json
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"role": "alice", "proxy_username": "u", "proxy_password_env": "ABRELAY_TEST_PW"}, f)
            path = f.name
        old = os.environ.get("ABRELAY_TEST_PW")
        os.environ["ABRELAY_TEST_PW"] = "secret"
        try:
            cfg = relay.Config.load(path)
            self.assertEqual(cfg.proxy_password, "secret")
        finally:
            os.unlink(path)
            if old is None:
                os.environ.pop("ABRELAY_TEST_PW", None)
            else:
                os.environ["ABRELAY_TEST_PW"] = old

    def test_mux_enforces_stream_byte_limit(self):
        left, right = socket.socketpair()
        try:
            limits = relay.Limits(max_stream_bytes=4)
            mux = relay.Mux(left, limits)
            stream, peer = socket.socketpair()
            self.addCleanup(peer.close)
            mux.register(1, stream)
            with self.assertRaises(relay.StreamLimitError):
                mux.send(1, relay.DATA, b"12345")
            mux.finish(1)
            mux.close()
        finally:
            right.close()

    def test_default_limits_allow_streams_past_64_mib(self):
        left, right = socket.socketpair()
        stream, stream_peer = socket.socketpair()
        try:
            mux = relay.Mux(left, relay.Limits())
            mux.register(1, stream)
            mux.account(1, 64 * 1024 * 1024)
            mux.account(1, 1024 * 1024)
            self.assertIsNotNone(mux.get_stream(1))
            mux.close()
        finally:
            right.close()
            stream_peer.close()

    def test_websocket_mask_matches_rfc6455(self):
        key = b"\x01\x80\xff\x37"
        for n in (0, 1, 2, 3, 4, 5, 7, 8, 125, 126, 65535, 65536, 32 * 1024 + 3):
            payload = os.urandom(n)
            expected = bytes(b ^ key[i % 4] for i, b in enumerate(payload))
            self.assertEqual(relay.ws_mask(payload, key), expected)
            self.assertEqual(relay.ws_mask(expected, key), payload)

    def test_mux_drain_closes_streams(self):
        left, right = socket.socketpair()
        try:
            mux = relay.Mux(left, relay.Limits())
            s, s_peer = socket.socketpair()
            try:
                mux.register(1, s)
                t = threading.Thread(target=mux.drain, args=(0.5,), daemon=True)
                t.start()
                t.join(timeout=2)
                self.assertFalse(mux.streams)
            finally:
                s_peer.close()
        finally:
            right.close()

    def test_websocket_mask_round_trip(self):
        a, b = socket.socketpair()
        try:
            payload = b"hello world"
            relay.ws_send(a, payload, opcode=2, mask=True)
            op, received = relay.ws_recv(b, 1024)
            self.assertEqual(op, 2)
            self.assertEqual(received, payload)
        finally:
            a.close()
            b.close()

    def test_websocket_extended_length(self):
        """16-bit extended length field (payload > 125 bytes)."""
        a, b = socket.socketpair()
        result = {}
        try:
            payload = b"x" * 500  # well within socketpair buffer; exercises 126-byte length
            def recv():
                result["out"] = relay.ws_recv(b, 10000)
            t = threading.Thread(target=recv, daemon=True)
            t.start()
            relay.ws_send(a, payload, opcode=2, mask=True)
            t.join(timeout=5)
            self.assertFalse(t.is_alive(), "ws_recv timed out")
            op, received = result["out"]
            self.assertEqual(op, 2)
            self.assertEqual(len(received), 500)
        finally:
            a.close()
            b.close()

    def test_recv_exceeds_limit_raises(self):
        """ws_recv raises ValueError when frame exceeds max_bytes."""
        a, b = socket.socketpair()
        try:
            relay.ws_send(a, b"x" * 100, opcode=2, mask=True)
            with self.assertRaises(ValueError):
                relay.ws_recv(b, 10)  # limit=10, payload=100 → reject
        finally:
            a.close()
            b.close()


if __name__ == "__main__":
    unittest.main()
