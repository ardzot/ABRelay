# Copyright (C) 2026 Artur Dzottsoev
# SPDX-License-Identifier: AGPL-3.0-only
"""Alice nginx_fallback, Bob backoff reset, Bob tls=false and ws_host."""
import base64
import os
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import relay

AUTH = "Proxy-Authorization: Basic " + base64.b64encode(b"user:pass").decode() + "\r\n"
FAKE_REPLY = b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


class FakeWebServer:
    """Records what it receives and answers like nginx would."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.address = "127.0.0.1:%d" % self.sock.getsockname()[1]
        self.received = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                data = b""
                try:
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                except OSError:
                    pass
                self.received.append(data)
                conn.sendall(FAKE_REPLY)

    def close(self):
        self.sock.close()


class NginxFallbackTests(unittest.TestCase):
    def setUp(self):
        self.web = FakeWebServer()
        cfg = relay.Config(role="alice", tls=False, control_listen="127.0.0.1:0",
                           proxy_username="user", proxy_password="pass",
                           nginx_fallback=self.web.address,
                           limits=relay.Limits(handshake_timeout=1, io_timeout=1))
        self.alice = object.__new__(relay.Alice)
        self.alice.cfg = cfg
        self.alice.tls_context = None
        self.alice.clients = set()
        self.alice.clients_lock = threading.Lock()

    def tearDown(self):
        self.web.close()

    def _run(self, request: bytes, control_port: bool = False) -> bytes:
        left, right = socket.socketpair()
        worker = threading.Thread(target=self.alice._accept, args=(left, ("test", 0), control_port))
        worker.start()
        right.sendall(request)
        right.shutdown(socket.SHUT_WR)
        right.settimeout(5)
        out = b""
        try:
            while True:
                chunk = right.recv(4096)
                if not chunk:
                    break
                out += chunk
        except OSError:
            pass
        worker.join(5)
        right.close()
        return out

    def test_probes_get_web_server_answer(self):
        for probe in (b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n",
                      b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n",
                      b"\x16\x03\x01garbage"):
            self.assertEqual(self._run(probe), FAKE_REPLY, probe)
        self.assertEqual(self.web.received[0].split(b"\r\n")[0], b"GET /nope HTTP/1.1")

    def test_wrong_password_goes_to_web_server(self):
        bad = "Proxy-Authorization: Basic " + base64.b64encode(b"user:bad").decode() + "\r\n"
        req = ("CONNECT example.com:443 HTTP/1.1\r\n" + bad + "\r\n").encode()
        self.assertEqual(self._run(req), FAKE_REPLY)

    def test_authorised_connect_bypasses_web_server(self):
        req = ("CONNECT example.com:443 HTTP/1.1\r\n" + AUTH + "\r\n").encode()
        with mock.patch.object(self.alice, "_proxy_http") as proxy:
            self._run(req)
        proxy.assert_called_once()
        self.assertEqual(self.web.received, [])

    def test_socks5_handled_by_relay_not_web_server(self):
        with mock.patch.object(self.alice, "_proxy_socks") as socks:
            self._run(b"\x05\x01\x02")
        socks.assert_called_once()
        self.assertEqual(self.web.received, [])

    def test_socks5_goes_to_web_server_when_connect_only(self):
        self.alice.cfg.connect_only = True
        self.assertEqual(self._run(b"\x05\x01\x00"), FAKE_REPLY)

    def test_old_allow_socks5_key_maps_to_connect_only(self):
        for allow, expected in (("false", True), ("true", False)):
            with tempfile.NamedTemporaryFile("w", suffix=".json") as fh:
                fh.write('{"role":"bob","alice":"x:1","allow_socks5":%s}' % allow)
                fh.flush()
                self.assertEqual(relay.Config.load(fh.name).connect_only, expected)

    def test_control_port_never_falls_back(self):
        self._run(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", control_port=True)
        self.assertEqual(self.web.received, [])


class BobTests(unittest.TestCase):
    def _host_sent(self, **kw):
        bob = relay.Bob(relay.Config(role="bob", alice="127.0.0.1:8443", tls=False, **kw))
        seen = []

        def handshake(sock, host, path):
            seen.append(host)
            raise OSError("stop")

        with mock.patch.object(bob, "_connect", return_value=mock.Mock(spec=socket.socket)), \
             mock.patch.object(relay, "ws_client_handshake", side_effect=handshake):
            with self.assertRaises(OSError):
                bob._session()
        return seen[0]

    def test_ws_host_precedence(self):
        self.assertEqual(self._host_sent(ws_host="a.example", server_name="b.example"), "a.example")
        self.assertEqual(self._host_sent(server_name="b.example"), "b.example")
        self.assertEqual(self._host_sent(), "127.0.0.1")

    def test_backoff_resets_after_handshake(self):
        bob = relay.Bob(relay.Config(role="bob", alice="127.0.0.1:8443", tls=False))
        bob.backoff = 32.0
        with mock.patch.object(bob, "_connect", return_value=mock.Mock(spec=socket.socket)), \
             mock.patch.object(relay, "ws_client_handshake"), \
             mock.patch.object(relay, "Mux", side_effect=OSError("stop")):
            with self.assertRaises(OSError):
                bob._session()
        self.assertEqual(bob.backoff, 1.0)

    def test_tls_false_is_plain_tcp(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        try:
            bob = relay.Bob(relay.Config(role="bob", alice="127.0.0.1:%d" % server.getsockname()[1], tls=False))
            sock = bob._connect()
            self.assertNotIsInstance(sock, relay.ssl.SSLSocket)
            sock.close()
        finally:
            server.close()

    def test_bob_tls_false_needs_no_control_listen(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as fh:
            fh.write('{"_comment":"x","role":"bob","alice":"127.0.0.1:8443","tls":false,"ws_host":"a.example"}')
            fh.flush()
            self.assertFalse(relay.Config.load(fh.name).tls)
        with tempfile.NamedTemporaryFile("w", suffix=".json") as fh:
            fh.write('{"role":"alice","tls":false}')
            fh.flush()
            with self.assertRaises(ValueError):
                relay.Config.load(fh.name)


if __name__ == "__main__":
    unittest.main()
