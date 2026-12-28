"""Flow-control regressions for the public relay frame layout."""
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import relay


def limits(**values):
    base = dict(io_timeout=2, stream_pause_high=256 * 1024,
                stream_pause_low=64 * 1024, stream_stall_bytes=4 * 1024 * 1024)
    base.update(values)
    return relay.Limits(**base)


class FlowTests(unittest.TestCase):
    def test_flow_limits_are_validated(self):
        with self.assertRaises(ValueError):
            relay.Limits(stream_pause_low=512 * 1024)
        with self.assertRaises(ValueError):
            relay.Limits(stream_stall_bytes=128 * 1024)
        self.assertLess(relay.Limits().stream_pause_high,
                        relay.Limits().stream_stall_bytes)

    @staticmethod
    def frames(sock, sid, until):
        sock.settimeout(2)
        result = []
        while until not in result:
            _, packet = relay.ws_recv(sock, 1 << 20)
            stream_id, kind, _ = relay.unframe(packet)
            if stream_id == sid:
                result.append(kind)
        return result

    def test_codes_and_layout_stay_public(self):
        self.assertEqual(relay.frame(42, relay.PAUSE), b"\x50\x00\x00\x00\x2a")
        self.assertEqual(relay.frame(42, relay.RESUME), b"\x60\x00\x00\x00\x2a")
        self.assertEqual(relay.unframe(relay.frame(42, relay.DATA, b"x")),
                         (42, relay.DATA, b"x"))

    def test_pauses_then_resumes_slow_stream(self):
        left, right = socket.socketpair()
        stream, peer = socket.socketpair()
        mux = relay.Mux(left, limits(stream_stall_bytes=8 * 1024 * 1024))
        try:
            mux.register(1, stream)
            for _ in range(16):
                mux.receive(1, b"x" * 65536)
            self.assertIsNotNone(mux.get_stream(1))
            self.assertIn(relay.PAUSE, self.frames(right, 1, relay.PAUSE))
            peer.settimeout(2)
            received = 0
            while received < 16 * 65536:
                received += len(peer.recv(262144))
            self.assertEqual(received, 16 * 65536)
            self.assertIn(relay.RESUME, self.frames(right, 1, relay.RESUME))
            self.assertIsNotNone(mux.get_stream(1))
        finally:
            mux.close(); peer.close(); right.close()

    def test_stalled_stream_isolated(self):
        left, right = socket.socketpair()
        slow, slow_peer = socket.socketpair()
        fast, fast_peer = socket.socketpair()
        mux = relay.Mux(left, limits())
        try:
            mux.register(1, slow)
            mux.register(3, fast)
            t0 = time.monotonic()
            for _ in range(200):
                mux.receive(1, b"x" * 65536)
                if mux.get_stream(1) is None:
                    break
            self.assertIsNone(mux.get_stream(1))
            self.assertLess(time.monotonic() - t0, 0.5)
            self.assertIn(relay.CLOSE, self.frames(right, 1, relay.CLOSE))
            mux.receive(3, b"still alive")
            fast_peer.settimeout(1)
            self.assertEqual(fast_peer.recv(64), b"still alive")
        finally:
            mux.close(); slow_peer.close(); fast_peer.close(); right.close()

    def test_paused_sender_released_on_resume_and_close(self):
        left, right = socket.socketpair()
        first, first_peer = socket.socketpair()
        second, second_peer = socket.socketpair()
        mux = relay.Mux(left, limits())
        try:
            mux.register(1, first)
            mux.set_tx_paused(1, True)
            done = threading.Event()
            threading.Thread(target=lambda: (mux.send(1, relay.DATA, b"ok"), done.set()), daemon=True).start()
            self.assertFalse(done.wait(0.1))
            mux.send(1, relay.CLOSE)
            self.assertIn(relay.CLOSE, self.frames(right, 1, relay.CLOSE))
            mux.set_tx_paused(1, False)
            self.assertTrue(done.wait(2))
            self.assertIn(relay.DATA, self.frames(right, 1, relay.DATA))
            mux.register(3, second)
            mux.set_tx_paused(3, True)
            stopped = threading.Event()
            errors = []
            def blocked():
                try:
                    mux.send(3, relay.DATA, b"blocked")
                except ConnectionError as exc:
                    errors.append(exc)
                finally:
                    stopped.set()
            threading.Thread(target=blocked, daemon=True).start()
            self.assertFalse(stopped.wait(0.1))
            mux.finish(3)
            self.assertTrue(stopped.wait(2))
            self.assertEqual(len(errors), 1)
        finally:
            mux.close(); first_peer.close(); second_peer.close(); right.close()

    def test_close_drains_queued_data(self):
        left, right = socket.socketpair()
        stream, peer = socket.socketpair()
        mux = relay.Mux(left, limits())
        try:
            mux.register(1, stream)
            mux.receive(1, b"hello")
            mux.receive(1, b" world")
            mux.finish_after_drain(1)
            peer.settimeout(2)
            received = bytearray()
            while True:
                chunk = peer.recv(1024)
                if not chunk:
                    break
                received.extend(chunk)
            self.assertEqual(bytes(received), b"hello world")
        finally:
            mux.close(); peer.close(); right.close()


if __name__ == "__main__":
    unittest.main()
