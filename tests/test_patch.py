"""Regression tests for channel retirement and bounded stream writes."""
import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import relay


class PatchTests(unittest.TestCase):
    def pair(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        b.settimeout(2)
        return a, b

    def channel(self, **kw):
        mux = relay.Mux(self.pair()[0], relay.Limits(**kw))
        self.addCleanup(mux.close)
        return mux

    def test_retire_blocked_reader(self):
        for _ in range(100):
            sock, peer = self.pair()
            mux = relay.Mux(sock, relay.Limits())
            def read():
                with self.assertRaises((OSError, ValueError)):
                    mux.read_frame()
            reader = threading.Thread(target=read, daemon=True)
            reader.start()
            peer.sendall(b"\x82")
            deadline = time.monotonic() + 1
            while not mux.read_lock.locked() and time.monotonic() < deadline:
                time.sleep(.001)
            self.assertTrue(mux.read_lock.locked())
            mux.close()
            reader.join(1)
            self.assertFalse(reader.is_alive())
            self.assertEqual(sock.fileno(), -1)
            peer.close()

    def test_bad_credentials_do_not_open_tcp_connection(self):
        bob = relay.Bob(relay.Config(role="bob", alice="localhost:443"))
        with mock.patch.object(relay.ssl, "create_default_context") as context, \
                mock.patch.object(socket, "create_connection") as connect:
            context.return_value.load_cert_chain.side_effect = OSError("bad certificate")
            with self.assertRaises(OSError):
                bob._connect()
            connect.assert_not_called()

    def test_tls_wrap_failure_closes_raw_socket(self):
        bob = relay.Bob(relay.Config(role="bob", alice="localhost:443"))
        raw, peer = self.pair()
        with mock.patch.object(relay.ssl, "create_default_context") as context, \
                mock.patch.object(socket, "create_connection", return_value=raw):
            context.return_value.wrap_socket.side_effect = relay.ssl.SSLError("handshake")
            with self.assertRaises(relay.ssl.SSLError):
                bob._connect()
        self.assertEqual(raw.fileno(), -1)
        self.assertEqual(peer.recv(1), b"")

    def test_new_stream_uses_channel_selected_inside_lock(self):
        from contextlib import contextmanager
        alice = relay.Alice.__new__(relay.Alice)
        old, new = self.channel(), self.channel()
        alice.mux, alice.next_stream = old, 1

        @contextmanager
        def switch_on_entry():
            alice.mux = new
            old.close()
            yield

        alice.stream_lock = switch_on_entry()
        client, _ = self.pair()
        mux, sid = alice._new_stream("localhost:443", "connect", client)
        self.assertIs(mux, new)
        self.assertIs(mux.get_stream(sid), client)

    def test_upgrade_failure_closes_transport(self):
        sock, peer = self.pair()
        bob = relay.Bob(relay.Config(role="bob", alice="localhost:443"))
        with mock.patch.object(bob, "_connect", return_value=sock), \
                mock.patch.object(relay, "ws_client_handshake", side_effect=ConnectionError):
            with self.assertRaises(ConnectionError):
                bob._session()
        self.assertEqual(sock.fileno(), -1)
        self.assertEqual(peer.recv(1), b"")

    def test_budget_counts_inflight_and_releases_only_rejected_stream(self):
        mux = self.channel(queue_budget=256 * 1024)
        for sid in (1, 3):
            sock, _ = self.pair()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            mux.register(sid, sock)
            mux.receive(sid, bytes(120000))
        self.assertEqual(mux.queued_bytes, 240000)
        mux.receive(3, bytes(32000))
        self.assertIsNone(mux.get_stream(3))
        self.assertIsNotNone(mux.get_stream(1))
        self.assertEqual(mux.queued_bytes, 120000)
        mux.finish(1)
        self.assertEqual(mux.queued_bytes, 0)

    def test_write_timeout_releases_budget_while_control_busy(self):
        mux = self.channel(io_timeout=.1)
        sock, _ = self.pair()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        mux.register(1, sock)
        with mux.lock:
            mux.receive(1, bytes(200000))
            deadline = time.monotonic() + 2
            while mux.get_stream(1) and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertIsNone(mux.get_stream(1))
            self.assertEqual(mux.queued_bytes, 0)
        self.assertFalse(mux.closed.is_set())

    def test_invalid_budget(self):
        for kw in (dict(queue_budget=0), dict(queue_frames=0)):
            with self.assertRaises(ValueError):
                relay.Limits(**kw)

    def test_close_during_connect_and_capacity(self):
        mux = self.channel(max_streams=1)
        bob = relay.Bob(relay.Config(role="bob", alice="localhost:443"))
        remote, _ = self.pair()
        started, release = threading.Event(), threading.Event()

        def connect(*args, **kwargs):
            started.set()
            release.wait(2)
            return remote

        with mock.patch.object(relay, "resolve_destination", return_value=[("localhost", 443)]), \
                mock.patch.object(socket, "create_connection", side_effect=connect) as dial, \
                mock.patch.object(mux, "send") as send:
            bob._spawn_stream(mux, 1, b"connect localhost:443")
            self.assertTrue(started.wait(1))
            bob._spawn_stream(mux, 3, b"connect localhost:443")
            send.assert_called_once_with(3, relay.OPENED, b"ERR stream limit reached")
            mux.finish_after_drain(1)
            release.set()
            for _ in range(200):
                if not mux.opening:
                    break
                time.sleep(.01)
            self.assertFalse(mux.opening)
            self.assertEqual(dial.call_count, 1)
            self.assertEqual(remote.fileno(), -1)
            self.assertFalse(mux.streams)
            self.assertFalse(mux.errors)

    def test_client_disappears_during_connect_reply(self):
        for failure in (None, TimeoutError()):
            mux = self.channel()
            client, _ = self.pair()
            mux.register(1, client)
            alice = object.__new__(relay.Alice)
            alice.cfg = relay.Config(role="alice", proxy_auth_required=False)
            alice._new_stream = mock.Mock(return_value=(mux, 1))
            with mock.patch.object(mux, "wait_open", side_effect=failure), \
                    mock.patch.object(mux, "send") as send, \
                    mock.patch.object(socket.socket, "sendall", side_effect=BrokenPipeError):
                with self.assertRaises(BrokenPipeError):
                    alice._proxy_connect(client, "localhost:443", {})
                send.assert_called_once_with(1, relay.CLOSE)
            self.assertFalse(mux.streams)
            self.assertFalse(mux.ready)
            self.assertFalse(mux.errors)

    def test_old_writer_cannot_finish_replacement(self):
        mux = self.channel()
        old, _ = self.pair()
        current, _ = self.pair()
        mux.register(1, old)
        mux.finish(1)
        mux.register(1, current)
        self.assertFalse(mux.finish(1, expected=old))
        self.assertIs(mux.get_stream(1), current)
        self.assertFalse(mux.errors)
