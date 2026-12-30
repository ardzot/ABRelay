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
