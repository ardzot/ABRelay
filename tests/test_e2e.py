# Copyright (C) 2026 Artur Dzottsoev
# SPDX-License-Identifier: AGPL-3.0-only
"""End-to-end tests: Alice + Bob in-process, HTTPS CONNECT through the tunnel."""
import base64
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import relay  # noqa: E402

USER, PASSWORD = "test-user", "test-password"
AUTH_HEADER = "Proxy-Authorization: Basic %s\r\n" % base64.b64encode(
    ("%s:%s" % (USER, PASSWORD)).encode()
).decode()


class OriginHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/bulk":
            size = 3 * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Length", str(size))
            self.end_headers()
            try:
                for _ in range(size // 65536):
                    self.wfile.write(b"x" * 65536)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        body = b"origin-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def recv_all(sock: socket.socket) -> bytes:
    chunks = []
    while True:
        try:
            chunk = sock.recv(4096)
        except (ConnectionError, ssl.SSLError):
            break
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


class E2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certs = tempfile.mkdtemp(prefix="abrelay-certs-")
        subprocess.check_call(
            [os.path.join(ROOT, "scripts", "make-test-certs.sh"), cls.certs],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.certs, ignore_errors=True)

    def cert(self, name: str) -> str:
        return os.path.join(self.certs, name)

    def setUp(self):
        self.origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
        threading.Thread(target=self.origin.serve_forever, daemon=True).start()
        alice_cfg = relay.Config(
            role="alice",
            listen="127.0.0.1:0",
            ws_path="/test/ws",
            ca_file=self.cert("ca.crt"),
            cert_file=self.cert("alice.crt"),
            key_file=self.cert("alice.key"),
            proxy_auth_required=True,
            proxy_username=USER,
            proxy_password=PASSWORD,
        )
        self.alice = relay.Alice(alice_cfg)
        self.port = self.alice.server.getsockname()[1]
        threading.Thread(target=self.alice.serve, daemon=True).start()
        bob_cfg = relay.Config(
            role="bob",
            alice="127.0.0.1:%d" % self.port,
            ws_path="/test/ws",
            ca_file=self.cert("ca.crt"),
            cert_file=self.cert("bob.crt"),
            key_file=self.cert("bob.key"),
            server_name="alice.local",
            destination_allowlist=["127.0.0.0/8"],
        )
        self.bob = relay.Bob(bob_cfg)
        threading.Thread(target=self.bob.run, daemon=True).start()
        for _ in range(200):
            if self.alice.mux is not None:
                break
            time.sleep(0.02)
        self.assertIsNotNone(self.alice.mux, "Bob never connected")

    def tearDown(self):
        self.bob.shutdown()
        self.alice.shutdown()
        self.origin.shutdown()
        self.origin.server_close()

    def client(self, cert_name: str = "") -> ssl.SSLSocket:
        ctx = ssl.create_default_context(cafile=self.cert("ca.crt"))
        if cert_name:
            ctx.load_cert_chain(self.cert(cert_name + ".crt"), self.cert(cert_name + ".key"))
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        return ctx.wrap_socket(raw, server_hostname="alice.local")

    def test_replacing_tls_channel_retires_old_reader(self):
        self.bob.shutdown()
        previous = None
        current = None
        try:
            for _ in range(int(os.environ.get("ABRELAY_TEST_REPLACEMENTS", "3")) + 1):
                old = self.alice.mux
                current = self.client("bob")
                relay.ws_client_handshake(current, "alice.local", "/test/ws")
                deadline = time.monotonic() + 2
                while self.alice.mux is old and time.monotonic() < deadline:
                    time.sleep(.005)
                self.assertIsNot(self.alice.mux, old)
                self.assertTrue(old.reader_done.wait(2))
                self.assertTrue(old.retired.wait(2))
                self.assertEqual(old.sock.fileno(), -1)
                if previous:
                    previous.close()
                previous = current
                relay.ws_send(current, b"check", opcode=9, mask=True)
                self.assertEqual(relay.ws_recv(current, 1024), (10, b"check"))
        finally:
            if current:
                current.close()
            if previous:
                previous.close()

    def test_connect_tunnel(self):
        target = "127.0.0.1:%d" % self.origin.server_port
        with self.client() as sock:
            sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n" % (target, target, AUTH_HEADER)).encode())
            status = relay.recv_until(sock, b"\r\n\r\n", limit=4096)
            self.assertTrue(status.startswith(b"HTTP/1.1 200"), status)
            sock.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % target).encode())
            self.assertIn(b"origin-ok", recv_all(sock))

    def test_bulk_transfer_drains_before_close(self):
        target = "127.0.0.1:%d" % self.origin.server_port
        with self.client() as sock:
            sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n" % (target, target, AUTH_HEADER)).encode())
            self.assertTrue(relay.recv_until(sock, b"\r\n\r\n", limit=4096).startswith(b"HTTP/1.1 200"))
            sock.sendall(("GET /bulk HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % target).encode())
            sock.settimeout(10)
            data = recv_all(sock)
            header, body = data.split(b"\r\n\r\n", 1)
            self.assertIn(b"200", header.split(b"\r\n", 1)[0])
            self.assertEqual(len(body), 3 * 1024 * 1024)
            self.assertEqual(body, b"x" * (3 * 1024 * 1024))

    def test_connect_no_credentials_silent_close(self):
        target = "127.0.0.1:%d" % self.origin.server_port
        with self.client() as sock:
            sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode())
            self.assertEqual(recv_all(sock), b"")

    def test_connect_no_credentials_legacy_407(self):
        """When legacy_proxy_auth=True, missing credentials return 407."""
        alice_cfg = relay.Config(
            role="alice",
            listen="127.0.0.1:0",
            ws_path="/test/ws",
            ca_file=self.cert("ca.crt"),
            cert_file=self.cert("alice.crt"),
            key_file=self.cert("alice.key"),
            proxy_auth_required=True,
            proxy_username=USER,
            proxy_password=PASSWORD,
            legacy_proxy_auth=True,
        )
        alice2 = relay.Alice(alice_cfg)
        port2 = alice2.server.getsockname()[1]
        threading.Thread(target=alice2.serve, daemon=True).start()
        try:
            ctx = ssl.create_default_context(cafile=self.cert("ca.crt"))
            with socket.create_connection(("127.0.0.1", port2), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname="alice.local") as sock:
                    target = "example.com:443"
                    sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (target, target)).encode())
                    resp = recv_all(sock)
                    self.assertTrue(resp.startswith(b"HTTP/1.1 407"), resp[:80])
        finally:
            alice2.shutdown()

    def test_full_url_http_proxy_rejected(self):
        # Without credentials an absolute-URI request stays a plain "Not Found"
        # page (no proxy signals); with credentials it is proxied via http mode.
        target = "127.0.0.1:%d" % self.origin.server_port
        with self.client() as sock:
            sock.sendall(("GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (target, target)).encode())
            body = recv_all(sock)
            self.assertTrue(body.startswith(b"HTTP/1.1 404"), body[:80])
            self.assertNotIn(b"origin-ok", body)
        with self.client() as sock:
            sock.sendall(("GET http://%s/ HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n" % (target, target, AUTH_HEADER)).encode())
            body = recv_all(sock)
            self.assertIn(b"origin-ok", body)

    def _socks_auth(self, sock, user, password):
        sock.sendall(b"\x05\x01\x02")
        self.assertEqual(relay.recv_exact(sock, 2), b"\x05\x02")
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        return relay.recv_exact(sock, 2)

    def test_socks5_tunnel(self):
        """SOCKS5 with username/password works by default."""
        with self.client() as sock:
            self.assertEqual(self._socks_auth(sock, USER.encode(), PASSWORD.encode()), b"\x01\x00")
            host = b"127.0.0.1"
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host
                         + self.origin.server_port.to_bytes(2, "big"))
            self.assertEqual(relay.recv_exact(sock, 10)[:2], b"\x05\x00")
            sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            self.assertIn(b"origin-ok", recv_all(sock))

    def test_socks5_wrong_password(self):
        with self.client() as sock:
            self.assertEqual(self._socks_auth(sock, USER.encode(), b"bad"), b"\x01\x01")
            self.assertEqual(recv_all(sock), b"")

    def test_socks5_no_auth_offer_refused(self):
        with self.client() as sock:
            sock.sendall(b"\x05\x01\x00")
            self.assertEqual(relay.recv_exact(sock, 2), b"\x05\xff")

    def test_socks5_silent_close_when_connect_only(self):
        """connect_only: SOCKS5 greeting is closed without any reply."""
        self.alice.cfg.connect_only = True
        with self.client() as sock:
            sock.sendall(b"\x05\x01\x02")
            self.assertEqual(recv_all(sock), b"")

    def test_non_bob_cert_rejected(self):
        """A client cert whose CN does not equal 'bob' gets 403 on the control path."""
        req = (
            "GET /test/ws HTTP/1.1\r\nHost: alice.local\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        with self.client("eve") as sock:  # CN=eve, has clientAuth, CN != bob
            sock.sendall(req.encode())
            self.assertTrue(recv_all(sock).startswith(b"HTTP/1.1 403"))

    def test_404_on_unknown_path(self):
        with self.client() as sock:
            sock.sendall(b"GET /nonexistent HTTP/1.1\r\nHost: alice.local\r\nConnection: close\r\n\r\n")
            resp = recv_all(sock)
            self.assertTrue(resp.startswith(b"HTTP/1.1 404"), resp[:80])


if __name__ == "__main__":
    unittest.main()
