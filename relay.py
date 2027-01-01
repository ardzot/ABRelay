#!/usr/bin/env python3
# Copyright (C) 2026 Artur Dzottsoev
# SPDX-License-Identifier: AGPL-3.0-only
"""ABRelay: a reverse-tunnel relay in one file, Python standard library only.

Alice is the public entry point. She listens on one TLS port (standalone) or
two plain-TCP ports behind a TLS frontend (nginx-stream variant):

  Standalone (tls=true):
    Alice terminates TLS, checks Bob's mTLS client certificate (CN match),
    and routes WebSocket upgrades on the configured path to the control channel.

  nginx-stream variant (tls=false):
    nginx terminates TLS on :443, verifies Bob's client certificate, and routes
    connections by CN:
      CN=<bob_cn>  -> Alice control_listen  (plain TCP, trusted, control only)
      everything   -> Alice listen          (plain TCP, public, proxy + site)

  Proxy protocols on the public port: HTTPS CONNECT and SOCKS5, both with
  username/password. "connect_only": true serves CONNECT only.
    Setting tls=false without control_listen is an error — the public port must
    never accept the control channel unauthenticated.

Usage:
  python3 relay.py alice --config /etc/abrelay/alice.json
  python3 relay.py bob   --config /etc/abrelay/bob.json
"""
from __future__ import annotations

import base64
import dataclasses
import faulthandler
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import pathlib
import queue
import random
import signal
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

LOG = logging.getLogger("abrelay")
__version__ = "0.2.0"

# ---------------------------------------------------------------------------
# Frame type codes.
# These values differ from other relay implementations intentionally so that
# a parser written for a different codebase will not silently misinterpret
# frames from this one.
# ---------------------------------------------------------------------------
OPEN   = 0x10
DATA   = 0x20
CLOSE  = 0x30
OPENED = 0x40
PAUSE  = 0x50
RESUME = 0x60
PING   = 0x90
PONG   = 0x91
PAD    = 0xFE

MAX_HEADER = 64 * 1024


@dataclasses.dataclass
class Limits:
    max_threads: int = 256
    max_streams: int = 128
    max_frame_bytes: int = 256 * 1024
    # Per stream, both directions combined. A stream that reaches the limit is
    # closed, so a low value cuts large downloads, uploads and video
    # mid-transfer; 1 TiB is effectively unlimited.
    max_stream_bytes: int = 1 << 40
    # A slow destination pauses only its own stream. The cap bounds queued
    # data if a peer keeps sending after PAUSE (including older peers).
    stream_pause_high: int = 384 * 1024
    stream_pause_low: int = 96 * 1024
    stream_stall_bytes: int = 8 * 1024 * 1024
    idle_timeout: float = 300.0
    heartbeat_min: float = 15.0
    heartbeat_max: float = 30.0
    padding_min: int = 64
    padding_max: int = 256
    connect_timeout: float = 10.0
    shutdown_timeout: float = 5.0
    # Timeout for the TLS/HTTP handshake before the first relay frame.
    handshake_timeout: float = 15.0
    # A stalled stream write times out; it never blocks the control reader.
    io_timeout: float = 20.0
    # Read/write timeout on the control channel WebSocket itself.
    control_timeout: float = 30.0
    # Watchdog: if no frame arrives within this long (at least 3×heartbeat_max),
    # the control channel and all streams are closed.
    watchdog_timeout: float = 90.0
    # After watchdog closes the channel, the reader must exit within this many
    # seconds or the process exits so systemd can restart it.
    reader_exit_timeout: float = 5.0
    queue_budget: int = 64 * 1024 * 1024
    queue_frames: int = 4096

    def __post_init__(self) -> None:
        if min(self.max_threads, self.max_streams, self.max_stream_bytes) < 1:
            raise ValueError("stream and byte limits must be positive")
        if self.queue_budget < self.max_frame_bytes or self.queue_frames < 1:
            raise ValueError("invalid queue limits")
        if self.max_frame_bytes < 1024:
            raise ValueError("max_frame_bytes must be at least 1024")
        if not 0 < self.stream_pause_low < self.stream_pause_high < self.stream_stall_bytes:
            raise ValueError("invalid stream flow-control limits")
        if not 0 <= self.padding_min <= self.padding_max <= self.max_frame_bytes - 5:
            raise ValueError("invalid padding bounds")
        if not 0 < self.heartbeat_min <= self.heartbeat_max:
            raise ValueError("invalid heartbeat bounds")
        if min(self.idle_timeout, self.connect_timeout, self.shutdown_timeout,
               self.handshake_timeout, self.io_timeout, self.control_timeout,
               self.watchdog_timeout, self.reader_exit_timeout) <= 0:
            raise ValueError("invalid timeout")


@dataclasses.dataclass
class Config:
    role: str
    # Alice fields
    listen: str = "0.0.0.0:443"
    ws_path: str = "/ws"
    ca_file: str = ""
    cert_file: str = ""
    key_file: str = ""
    server_name: str = ""
    # TLS mode: set to false when a TLS-terminating proxy (e.g. nginx stream)
    # sits in front of Alice. nginx handles TLS and mTLS; Alice accepts plain TCP.
    # Requires control_listen: the two-port split prevents the public port from
    # accepting an unauthenticated control channel.
    tls: bool = True
    # Second listen address for the control channel when tls=false.
    # nginx routes connections with a valid Bob cert here; all others go to listen.
    # Must be a loopback address. Only valid when tls=false.
    control_listen: str = ""
    # Auth
    proxy_auth_required: bool = True
    proxy_username: str = ""
    proxy_password: str = ""
    proxy_password_env: str = ""
    # Behaviour flags
    # Alice accepts both HTTPS CONNECT and SOCKS5 (with username/password) by
    # default. connect_only=true turns SOCKS5 off: only CONNECT is served, and a
    # SOCKS greeting is silently closed or, with nginx_fallback, sent to the site.
    connect_only: bool = False
    legacy_proxy_auth: bool = False  # send 407 on bad creds instead of silent close
    # Hand everything that is not an authorised CONNECT or a SOCKS5 greeting
    # (probes, scanners, browsers, wrong passwords, garbage) to a real local web server, e.g.
    # "127.0.0.1:8080". Probers then see that server's genuine answers.
    nginx_fallback: str = ""
    # Bob fields
    alice: str = ""
    # Host header for Bob's WebSocket upgrade. Empty = server_name, then the
    # host part of "alice". Useful when "alice" points at a local TLS shim.
    ws_host: str = ""
    # Outbound ACL
    destination_allowlist: List[str] = dataclasses.field(default_factory=list)
    # Static site
    static_root: str = ""
    # Misc
    bob_cn: str = "bob"            # CN that must exactly match Bob's client certificate
    limits: Limits = dataclasses.field(default_factory=Limits)

    @classmethod
    def load(cls, path: str) -> "Config":
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        # Keys starting with "_" are comments in the example configs.
        raw = {k: v for k, v in raw.items() if not k.startswith("_")}
        # Older configs: "allow_socks5": false meant CONNECT only.
        if "allow_socks5" in raw:
            allow = raw.pop("allow_socks5")
            raw.setdefault("connect_only", not allow)
        lim = Limits(**raw.pop("limits", {}))
        env = raw.get("proxy_password_env", "")
        if env:
            raw["proxy_password"] = os.environ.get(env, "")
        cfg = cls(limits=lim, **raw)
        # On Bob tls=false means "plain TCP to a local TLS shim"; only Alice
        # needs the second (control) port.
        if cfg.role == "alice" and not cfg.tls and not cfg.control_listen:
            raise ValueError("tls=false requires control_listen")
        if cfg.control_listen and cfg.tls:
            raise ValueError("control_listen is only for tls=false (behind a TLS frontend)")
        return cfg


# ---------------------------------------------------------------------------
# Credentials helpers
# ---------------------------------------------------------------------------

def _configured_proxy_credentials(cfg: Config) -> bool:
    return bool(cfg.proxy_username and cfg.proxy_password)


def _basic_authorization(value: str) -> Optional[Tuple[str, str]]:
    scheme, _, token = value.partition(" ")
    if scheme.lower() != "basic" or not token:
        return None
    try:
        decoded = base64.b64decode(token.strip(), validate=True).decode("utf-8")
        user, sep, pw = decoded.partition(":")
    except (ValueError, UnicodeDecodeError):
        return None
    return (user, pw) if sep else None


def proxy_authorized(cfg: Config, headers: Dict[str, str]) -> bool:
    if not cfg.proxy_auth_required:
        return True
    if not _configured_proxy_credentials(cfg):
        return False
    supplied = _basic_authorization(headers.get("proxy-authorization", ""))
    return bool(
        supplied
        and hmac.compare_digest(supplied[0].encode(), cfg.proxy_username.encode())
        and hmac.compare_digest(supplied[1].encode(), cfg.proxy_password.encode())
    )


# ---------------------------------------------------------------------------
# Destination ACL
# ---------------------------------------------------------------------------

def _parse_allowlist(entries: Iterable[str]) -> List[ipaddress._BaseNetwork]:
    return [ipaddress.ip_network(e, strict=False) for e in entries]


def _allowed_ip(ip: ipaddress._BaseAddress, networks: List[ipaddress._BaseNetwork]) -> bool:
    return any(ip in net for net in networks)


def resolve_destination(host: str, port: int, allowlist: Iterable[str] = ()) -> List[Tuple[str, int]]:
    """Resolve host and reject reserved/private address space.

    All DNS answers are checked before the first connect() call so a
    time-of-check/time-of-use race cannot smuggle a private address through.
    """
    host = host.strip().strip("[]")
    if not host or "%" in host or not 1 <= port <= 65535:
        raise ValueError("invalid destination")
    networks = _parse_allowlist(allowlist)
    try:
        literal = ipaddress.ip_address(host)
        infos: List[Tuple[int, str, int]] = [(literal.version, str(literal), port)]
    except ValueError:
        infos = []
        for family, _, _, _, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            try:
                ip = ipaddress.ip_address(sockaddr[0])
            except ValueError:
                continue
            infos.append((family, str(ip), sockaddr[1]))
    if not infos:
        raise OSError("destination did not resolve")
    unique: List[Tuple[str, int]] = []
    seen: Set[Tuple[int, str, int]] = set()
    for family, address, rport in infos:
        key = (family, address, rport)
        if key in seen:
            continue
        seen.add(key)
        ip = ipaddress.ip_address(address)
        mapped = getattr(ip, "ipv4_mapped", None) or ip
        blocked = not mapped.is_global or mapped.is_multicast
        if blocked and not _allowed_ip(ip, networks):
            raise PermissionError("destination blocked: %s" % address)
        unique.append((address, rport))
    return unique


# ---------------------------------------------------------------------------
# Misc socket / parsing helpers
# ---------------------------------------------------------------------------

def parse_host_port(value: str, default_port: int = 443) -> Tuple[str, int]:
    value = value.strip()
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise ValueError("invalid IPv6 address")
        host = value[1:end]
        rest = value[end + 1:]
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if value.count(":") == 1:
        h, p = value.rsplit(":", 1)
        return h, int(p)
    return value, default_port


def recv_until(sock: socket.socket, marker: bytes, limit: int = MAX_HEADER) -> bytes:
    data = bytearray()
    while marker not in data:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("peer closed before header")
        data.extend(chunk)
        if len(data) > limit:
            raise ValueError("header too large")
    return bytes(data)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ConnectionError("peer closed")
        out.extend(chunk)
    return bytes(out)


def close_socket(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


# ---------------------------------------------------------------------------
# WebSocket helpers
# ---------------------------------------------------------------------------

def ws_accept(key: str) -> str:
    return base64.b64encode(
        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    ).decode()


def ws_send(sock: socket.socket, payload: bytes, opcode: int = 2, mask: bool = False) -> None:
    n = len(payload)
    first = 0x80 | (opcode & 0x0F)
    if n < 126:
        header = bytes([first, (0x80 if mask else 0) | n])
    elif n < 65536:
        header = bytes([first, (0x80 if mask else 0) | 126]) + struct.pack("!H", n)
    else:
        header = bytes([first, (0x80 if mask else 0) | 127]) + struct.pack("!Q", n)
    if mask:
        key_bytes = os.urandom(4)
        payload = ws_mask(payload, key_bytes)
        header += key_bytes
    sock.sendall(header + payload)


def ws_mask(payload: bytes, key: bytes) -> bytes:
    """XOR payload with the repeating 4-byte key (RFC 6455 masking).

    One big-integer XOR instead of a per-byte Python loop: the loop pinned a
    CPU core at a few MB/s and capped every stream sharing the channel.
    """
    n = len(payload)
    if not n:
        return payload
    pad = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(pad, "big")).to_bytes(n, "big")


def ws_recv(sock: socket.socket, max_bytes: int,
            keep_waiting: Optional[Callable[[], bool]] = None) -> Tuple[int, bytes]:
    """Read one WebSocket frame.

    If keep_waiting is supplied and the socket has a timeout set, retries on
    socket.timeout as long as keep_waiting() returns True. This lets the
    control-channel reader unblock cleanly when the Mux is closed.
    """
    while True:
        try:
            head = recv_exact(sock, 2)
            break
        except socket.timeout:
            if keep_waiting is None or not keep_waiting():
                raise
    b0, b1 = head
    if not (b0 & 0x80):
        raise ValueError("fragmented websocket frames are not supported")
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    n = b1 & 0x7F
    if n == 126:
        n = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif n == 127:
        n = struct.unpack("!Q", recv_exact(sock, 8))[0]
    if n > max_bytes:
        raise ValueError("websocket frame exceeds limit")
    mask_key = recv_exact(sock, 4) if masked else b""
    payload = recv_exact(sock, n)
    if masked:
        payload = ws_mask(payload, mask_key)
    return opcode, payload


def ws_client_handshake(sock: socket.socket, host: str, path: str) -> None:
    key = base64.b64encode(os.urandom(16)).decode()
    # No User-Agent — do not pretend to be Chrome when TLS fingerprint is Python/OpenSSL
    request = (
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    ) % (path, host, key)
    sock.sendall(request.encode("ascii"))
    raw = recv_until(sock, b"\r\n\r\n")
    parts = raw.decode("latin1").split("\r\n")
    if " 101 " not in parts[0]:
        raise ConnectionError("websocket upgrade rejected: " + parts[0])
    headers = {
        k.lower().strip(): v.strip()
        for k, v in (line.split(":", 1) for line in parts[1:] if ":" in line)
    }
    if headers.get("sec-websocket-accept") != ws_accept(key):
        raise ConnectionError("invalid websocket accept")


# ---------------------------------------------------------------------------
# Relay frame encoding
# Frame layout: type (1 byte) | stream_id (4 bytes) | payload
# This byte order is intentionally different from similar projects.
# ---------------------------------------------------------------------------

def frame(stream_id: int, kind: int, payload: bytes = b"") -> bytes:
    return struct.pack("!BI", kind, stream_id) + payload


def unframe(data: bytes) -> Tuple[int, int, bytes]:
    if len(data) < 5:
        raise ValueError("short relay frame")
    kind, stream_id = struct.unpack("!BI", data[:5])
    return stream_id, kind, data[5:]


# ---------------------------------------------------------------------------
# Mux: thread-safe multiplexer over one WebSocket connection
# ---------------------------------------------------------------------------

# Patched to a no-op in tests that check recovery without killing the process.
_hard_exit = os._exit


def dump_threads() -> None:
    """Dump all thread stacks to stderr (via faulthandler)."""
    try:
        faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
    except Exception:
        pass


def start_watchdog(mux: "Mux", label: str) -> None:
    """Recover from a wedged control channel.

    Both peers exchange frames at least every heartbeat_max seconds. If nothing
    arrives for watchdog_timeout (at least 3×heartbeat_max), the channel and all
    its streams are closed cleanly. If the reader thread hasn't exited within
    reader_exit_timeout seconds after that, the process exits so systemd can
    restart a fresh one.
    """
    limits = mux.limits
    limit = max(limits.watchdog_timeout, 3 * limits.heartbeat_max)

    def run() -> None:
        while not mux.closed.wait(min(5.0, limit / 3)):
            silent = time.monotonic() - mux.last_rx
            if silent > limit:
                LOG.error(
                    "%s watchdog: no frames from peer for %.0fs; "
                    "closing control channel (%d streams)",
                    label, silent, len(mux.streams)
                )
                dump_threads()
                threading.Thread(target=mux.close, daemon=True).start()
                break
        if not mux.reader_done.wait(limits.reader_exit_timeout):
            LOG.critical(
                "%s watchdog: reader did not exit after close; "
                "calling os._exit so systemd can restart",
                label
            )
            dump_threads()
            for handler in logging.getLogger().handlers:
                try:
                    handler.flush()
                except Exception:
                    pass
            _hard_exit(1)

    threading.Thread(target=run, name="%s-watchdog" % label, daemon=True).start()


def stream_recv(mux: "Mux", sid: int, sock: socket.socket) -> bytes:
    """recv() on a stream socket, retrying on timeout while the stream is active.

    Returns b"" when the socket is closed or the stream has been idle for
    longer than idle_timeout (both directions).
    """
    while True:
        try:
            return sock.recv(32 * 1024)
        except socket.timeout:
            idle = mux.stream_idle(sid)
            if idle is None or idle > mux.limits.idle_timeout:
                return b""


class StreamLimitError(ConnectionError):
    pass


class Mux:
    """Thread-safe sender and stream registry over one WebSocket."""

    def __init__(self, sock: socket.socket, limits: Limits, client_side: bool = False):
        self.sock, self.limits = sock, limits
        self.client_side = client_side
        self.last_activity = time.monotonic()
        self.last_rx = time.monotonic()
        self.reader_done = threading.Event()
        # Bound every write on the shared control socket; reads retry on timeout.
        sock.settimeout(limits.control_timeout)
        self.lock = threading.Lock()
        self.read_lock = threading.Lock()
        self.retired = threading.Event()
        self.queued_bytes = 0
        self.state_lock = threading.Condition()
        self.closed = threading.Event()
        self.draining = False
        self.streams: Dict[int, socket.socket] = {}
        self.write_queues: Dict[int, queue.Queue[bytes]] = {}
        self.pending_write_bytes: Dict[int, int] = {}
        self.draining_streams: Set[int] = set()
        self.stream_bytes: Dict[int, int] = {}
        self.stream_seen: Dict[int, float] = {}
        self.ready: Dict[int, threading.Event] = {}
        self.errors: Dict[int, str] = {}
        self.opening: Dict[int, threading.Event] = {}
        # Flow control: tx_paused = peer told us to stop sending DATA on the
        # stream; rx_paused = we told the peer to stop (its client is slow).
        self.tx_paused: Set[int] = set()
        self.rx_paused: Set[int] = set()
        self.rx_paused_sent: Set[int] = set()
        self.flow_signals: "queue.Queue[int]" = queue.Queue()
        self.flow_thread: Optional[threading.Thread] = None

    def register(self, sid: int, sock: socket.socket) -> None:
        with self.state_lock:
            if self.draining or self.closed.is_set():
                raise ConnectionError("relay is shutting down")
            if sid == 0 or sid in self.streams or len(self.streams) >= self.limits.max_streams:
                raise StreamLimitError("stream limit reached or invalid stream ID")
            sock.settimeout(self.limits.io_timeout)
            self.streams[sid] = sock
            writes: queue.Queue[bytes] = queue.Queue(maxsize=self.limits.queue_frames)
            self.write_queues[sid] = writes
            self.pending_write_bytes[sid] = 0
            self.stream_bytes[sid] = 0
            self.stream_seen[sid] = time.monotonic()
            self.ready[sid] = threading.Event()
        try:
            threading.Thread(target=self._write_stream, args=(sid, sock, writes), daemon=True).start()
        except RuntimeError:
            self.finish(sid, expected=sock)
            raise StreamLimitError("writer unavailable")

    def account(self, sid: int, size: int) -> None:
        with self.state_lock:
            if sid not in self.streams:
                raise ConnectionError("stream is closed")
            if self.stream_bytes[sid] + size > self.limits.max_stream_bytes:
                raise StreamLimitError("stream byte limit reached")
            self.stream_bytes[sid] += size
            self.stream_seen[sid] = time.monotonic()

    def keep_waiting(self) -> bool:
        """Return True while the control channel is open."""
        return not self.closed.is_set()

    def mark_rx(self) -> None:
        self.last_rx = time.monotonic()

    def stream_idle(self, sid: int) -> Optional[float]:
        with self.state_lock:
            seen = self.stream_seen.get(sid)
        return None if seen is None else time.monotonic() - seen

    def get_stream(self, sid: int) -> Optional[socket.socket]:
        with self.state_lock:
            return self.streams.get(sid)

    def finish(self, sid: int, error: str = "", expected=None) -> bool:
        with self.state_lock:
            if expected is not None and self.streams.get(sid) is not expected:
                return False
            self.errors.pop(sid, None)
            sock = self.streams.pop(sid, None)
            self.write_queues.pop(sid, None)
            self.queued_bytes -= self.pending_write_bytes.pop(sid, 0)
            self.draining_streams.discard(sid)
            self.tx_paused.discard(sid)
            self.rx_paused.discard(sid)
            self.rx_paused_sent.discard(sid)
            self.stream_bytes.pop(sid, None)
            self.stream_seen.pop(sid, None)
            event = self.ready.pop(sid, None)
            if event:
                event.set()
            self.state_lock.notify_all()
        if sock is not None:
            close_socket(sock)
        return sock is not None

    def reject_open(self, sid: int, error: str) -> None:
        with self.state_lock:
            if sid in self.ready:
                self.errors[sid] = error
                self.ready[sid].set()

    def opened(self, sid: int) -> None:
        with self.state_lock:
            ev = self.ready.get(sid)
            if ev:
                ev.set()

    def wait_open(self, sid: int) -> None:
        with self.state_lock:
            event = self.ready.get(sid)
        if event is None or not event.wait(self.limits.connect_timeout + 1):
            raise TimeoutError("destination open timed out")
        with self.state_lock:
            if self.ready.get(sid) is not event:
                raise ConnectionError("stream closed")
            error = self.errors.pop(sid, "")
            self.ready.pop(sid, None)
        if error:
            raise ConnectionError(error)

    def finish_after_drain(self, sid: int) -> None:
        with self.state_lock:
            if sid in self.opening:
                self.opening[sid].set()
            if sid in self.streams:
                self.draining_streams.add(sid)

    def _write_stream(self, sid: int, sock: socket.socket, writes: queue.Queue[bytes]) -> None:
        try:
            while not self.closed.is_set():
                try:
                    body = writes.get(timeout=0.1)
                except queue.Empty:
                    with self.state_lock:
                        if self.streams.get(sid) is not sock or sid in self.draining_streams:
                            break
                        self._resume_if_drained(sid)
                    continue
                with self.state_lock:
                    if self.streams.get(sid) is not sock:
                        break
                sock.sendall(body)
                with self.state_lock:
                    if self.streams.get(sid) is sock:
                        self.pending_write_bytes[sid] -= len(body)
                        self.queued_bytes -= len(body)
                    self._resume_if_drained(sid)
                    if sid in self.streams and writes.empty() and sid in self.draining_streams:
                        break
        except OSError:
            # Release the stalled socket and its queue budget before a
            # potentially slow control-channel write.
            if self.finish(sid, expected=sock) and not self.closed.is_set():
                try:
                    self.send(sid, CLOSE)
                except (ConnectionError, OSError):
                    pass
        finally:
            self.finish(sid, expected=sock)

    def _resume_if_drained(self, sid: int) -> None:
        # Caller holds state_lock.
        if sid in self.rx_paused and self.pending_write_bytes.get(sid, 0) <= self.limits.stream_pause_low:
            self.rx_paused.discard(sid)
            self._signal_flow(sid)

    def _signal_flow(self, sid: int) -> None:
        # Caller holds state_lock. One thread serialises PAUSE/RESUME per mux so
        # the peer always ends up with the latest state, never a stale PAUSE.
        self.flow_signals.put(sid)
        if not self.closed.is_set() and (self.flow_thread is None or not self.flow_thread.is_alive()):
            self.flow_thread = threading.Thread(target=self._flow_loop, daemon=True)
            self.flow_thread.start()

    def _flow_loop(self) -> None:
        while not self.closed.is_set():
            try:
                sid = self.flow_signals.get(timeout=0.5)
            except queue.Empty:
                continue
            with self.state_lock:
                if sid not in self.streams:
                    continue
                want = sid in self.rx_paused
                sent = sid in self.rx_paused_sent
                kind = PAUSE if want else RESUME
            if want == sent:
                continue
            try:
                self.send(sid, kind)
            except (ConnectionError, OSError):
                return
            with self.state_lock:
                if want:
                    self.rx_paused_sent.add(sid)
                else:
                    self.rx_paused_sent.discard(sid)

    def set_tx_paused(self, sid: int, paused: bool) -> None:
        with self.state_lock:
            if sid not in self.streams:
                return
            if paused:
                self.tx_paused.add(sid)
            else:
                self.tx_paused.discard(sid)
            self.state_lock.notify_all()

    def _wait_sendable(self, sid: int) -> None:
        # Blocks only this stream's sender while the peer's client drains;
        # the control reader and other streams are never affected.
        with self.state_lock:
            while sid in self.tx_paused and not self.closed.is_set():
                seen = self.stream_seen.get(sid)
                idle = None if seen is None else time.monotonic() - seen
                if idle is None or idle > self.limits.idle_timeout:
                    raise ConnectionError("stream paused past idle_timeout")
                self.state_lock.wait(1.0)
            if sid not in self.streams:
                raise ConnectionError("stream is closed")

    def receive(self, sid: int, body: bytes) -> None:
        with self.state_lock:
            writes = self.write_queues.get(sid)
            if writes is None or sid in self.draining_streams:
                return
            try:
                if self.stream_bytes[sid] + len(body) > self.limits.max_stream_bytes:
                    raise StreamLimitError("stream byte limit reached")
                if self.pending_write_bytes[sid] + len(body) > self.limits.stream_stall_bytes:
                    raise queue.Full
                if self.queued_bytes + len(body) > self.limits.queue_budget:
                    raise queue.Full
                writes.put_nowait(body)
                self.queued_bytes += len(body)
                self.pending_write_bytes[sid] += len(body)
                self.stream_bytes[sid] += len(body)
                self.stream_seen[sid] = time.monotonic()
                if self.pending_write_bytes[sid] >= self.limits.stream_pause_high and sid not in self.rx_paused:
                    self.rx_paused.add(sid)
                    self._signal_flow(sid)
                return
            except (queue.Full, StreamLimitError):
                pass
        self.finish(sid)
        threading.Thread(target=self._notify_stream_closed, args=(sid,), daemon=True).start()

    def _notify_stream_closed(self, sid: int) -> None:
        try:
            self.send(sid, CLOSE, b"stream stalled or byte limit reached")
        except (ConnectionError, OSError):
            pass

    def send(self, stream_id: int, kind: int, payload: bytes = b"") -> None:
        if len(payload) + 5 > self.limits.max_frame_bytes:
            raise ValueError("relay frame exceeds limit")
        if kind == DATA:
            self._wait_sendable(stream_id)
            self.account(stream_id, len(payload))
        failed: Optional[BaseException] = None
        with self.lock:
            if self.closed.is_set():
                raise ConnectionError("relay is closed")
            try:
                ws_send(self.sock, frame(stream_id, kind, payload), opcode=2, mask=self.client_side)
            except OSError as exc:
                # Timed out or broken mid-frame: the channel is unusable.
                failed = exc
            else:
                if kind not in (PING, PONG, PAD):
                    self.last_activity = time.monotonic()
        if failed is not None:
            LOG.warning("control channel send failed: %s; closing", failed or type(failed).__name__)
            self.close()
            raise ConnectionError("control channel send failed")

    def drain(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        with self.state_lock:
            self.draining = True
            while self.streams and not self.closed.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.state_lock.wait(remaining)
        self.close()

    def read_frame(self):
        with self.read_lock:
            if self.closed.is_set():
                raise ConnectionError("relay closed")
            return ws_recv(self.sock, self.limits.max_frame_bytes, self.keep_waiting)

    def pong(self, payload):
        with self.lock:
            if not self.closed.is_set():
                ws_send(self.sock, payload, opcode=10, mask=self.client_side)

    def close(self) -> None:
        with self.state_lock:
            if self.closed.is_set():
                return
            self.closed.set()
            for cancel in self.opening.values():
                cancel.set()
            ids = list(self.streams)
        # Wake both directions without clearing SSLSocket's TLS state. Do
        # not release the descriptor for reuse while a reader is polling it.
        try:
            socket.socket.shutdown(self.sock, socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            with self.read_lock, self.lock:
                self.sock.close()
        finally:
            self.retired.set()
        for sid in ids:
            self.finish(sid)


class Alice:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.tls_context: Optional[ssl.SSLContext] = self._tls_context() if cfg.tls else None
        self.server = self._listen(cfg.listen)
        self.control_server: Optional[socket.socket] = None
        if cfg.control_listen:
            self.control_server = self._listen(cfg.control_listen)
        self.mux: Optional[Mux] = None
        self.stop = threading.Event()
        self.clients: Set[socket.socket] = set()
        self.clients_lock = threading.Lock()
        self.thread_slots = threading.BoundedSemaphore(cfg.limits.max_threads)
        self.stream_lock = threading.Lock()
        self.next_stream = 1

    def _tls_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        # Proxy clients don't present a cert; Bob's cert is checked in _control.
        ctx.verify_mode = ssl.CERT_OPTIONAL
        ctx.load_verify_locations(self.cfg.ca_file)
        ctx.load_cert_chain(self.cfg.cert_file, self.cfg.key_file)
        ctx.check_hostname = False
        return ctx

    @staticmethod
    def _listen(address: str) -> socket.socket:
        raw = socket.socket()
        host, port = parse_host_port(address, 443)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.bind((host, port))
        raw.listen(256)
        return raw

    def serve(self) -> None:
        LOG.info("Alice listening on %s (tls=%s)", self.cfg.listen, self.cfg.tls)
        if self.control_server is not None:
            LOG.info("Alice control listener on %s", self.cfg.control_listen)
            threading.Thread(
                target=self._serve_listener, args=(self.control_server, True), daemon=True
            ).start()
        self._serve_listener(self.server, False)

    def _serve_listener(self, server: socket.socket, control_port: bool) -> None:
        while not self.stop.is_set():
            try:
                client, addr = server.accept()
            except OSError:
                return
            if not self.thread_slots.acquire(blocking=False):
                close_socket(client)
                continue
            with self.clients_lock:
                self.clients.add(client)
            threading.Thread(
                target=self._accept_thread, args=(client, addr, control_port), daemon=True
            ).start()

    def shutdown(self) -> None:
        self.stop.set()
        close_socket(self.server)
        if self.control_server is not None:
            close_socket(self.control_server)
        with self.clients_lock:
            clients = list(self.clients)
        for c in clients:
            close_socket(c)
        if self.mux is not None:
            self.mux.drain(self.cfg.limits.shutdown_timeout)

    def _accept_thread(self, raw: socket.socket, addr: tuple, control_port: bool = False) -> None:
        try:
            self._accept(raw, addr, control_port)
        finally:
            self.thread_slots.release()

    def _nginx_fallback(self, sock: socket.socket, head: bytes) -> None:
        """Hand the whole connection to the local web server.

        Everything that is not an authorised CONNECT gets that server's own
        answers: Server/Date headers, its 400/404/405 pages, keep-alive.
        relay.py only pipes bytes.
        """
        try:
            upstream = socket.create_connection(parse_host_port(self.cfg.nginx_fallback, 80), timeout=5)
        except OSError as exc:
            LOG.warning("nginx_fallback %s unreachable: %s", self.cfg.nginx_fallback, exc)
            return
        idle = self.cfg.limits.io_timeout * 3
        upstream.settimeout(idle)
        sock.settimeout(idle)

        def pipe(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(32 * 1024)
                    if not data:
                        break
                    dst.sendall(data)
                # Half-close so a client that finished sending still gets the reply.
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                close_socket(src)
                close_socket(dst)

        try:
            if head:
                upstream.sendall(head)
            back = threading.Thread(target=pipe, args=(upstream, sock), daemon=True)
            back.start()
            pipe(sock, upstream)
            back.join(idle)
        finally:
            close_socket(upstream)

    @staticmethod
    def _read_head(sock: socket.socket) -> Tuple[bytes, bool]:
        """Read up to the end of the request header. Returns (bytes, complete).

        An incomplete or odd start (SOCKS greeting, TLS-in-TLS, silence) is not
        an error: whatever arrived is passed on to the fallback server.
        """
        data = bytearray()
        while b"\r\n\r\n" not in data:
            if data[:1] == b"\x05" or len(data) > MAX_HEADER:
                return bytes(data), False
            try:
                chunk = sock.recv(1)
            except socket.timeout:
                return bytes(data), False
            if not chunk:
                return bytes(data), False
            data.extend(chunk)
        return bytes(data), True

    @staticmethod
    def _headers(head: bytes) -> Dict[str, str]:
        lines = head.decode("latin1").split("\r\n")
        return {k.lower().strip(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:] if ":" in line)}

    def _accept(self, raw: socket.socket, addr: tuple, control_port: bool = False) -> None:
        sock = raw
        try:
            # Slow or silent clients must not pin a thread slot forever.
            raw.settimeout(self.cfg.limits.handshake_timeout)
            if self.tls_context is not None:
                sock = self.tls_context.wrap_socket(raw, server_side=True)
            if self.cfg.nginx_fallback and not control_port and self.tls_context is None:
                head, complete = self._read_head(sock)
                if head == b"\x05" and not self.cfg.connect_only:
                    self._proxy_socks(sock, head)
                elif complete and proxy_authorized(self.cfg, self._headers(head)):
                    # Any authorised request is proxied — CONNECT or plain-HTTP
                    # absolute-URI. Only unauthorised traffic sees the site.
                    sock.settimeout(self.cfg.limits.io_timeout)
                    self._proxy_http(sock, head)
                else:
                    self._nginx_fallback(sock, head)
                return
            first_byte = recv_exact(sock, 1)
            if first_byte == b"\x05":
                if not control_port and not self.cfg.connect_only:
                    self._proxy_socks(sock, first_byte)
                # connect_only: silently close — no indication this is a proxy
                return
            first = first_byte + recv_until(sock, b"\r\n\r\n", limit=MAX_HEADER)
            is_ws = first.startswith(b"GET ") and b"upgrade: websocket" in first.lower()
            if control_port:
                # Reached only via the TLS frontend after it verified Bob's cert.
                # Nothing else is served on this port.
                if is_ws:
                    self._control(sock, first, trusted=True)
                return
            if is_ws and self.tls_context is not None:
                # Standalone mode: check Bob's client cert in _control.
                self._control(sock, first, trusted=False)
            else:
                # Behind a frontend (tls=false) the public port never carries the
                # control channel — a WebSocket upgrade here is just an unknown page.
                sock.settimeout(self.cfg.limits.io_timeout)
                self._proxy_http(sock, first)
        except Exception as exc:
            LOG.debug("connection %s closed: %s", addr, exc)
        finally:
            with self.clients_lock:
                self.clients.discard(raw)
                self.clients.discard(sock)
            close_socket(sock)

    # --- control channel (Bob) ---

    def _control(self, sock: socket.socket, first: bytes, trusted: bool = False) -> None:
        if trusted:
            cn = "(verified by TLS frontend)"
        else:
            # Standalone: Alice checks Bob's mTLS client certificate itself.
            if not isinstance(sock, ssl.SSLSocket):
                sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                raise ssl.SSLError("control channel requires TLS")
            peer_cert = sock.getpeercert()
            if not peer_cert:
                sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                raise ssl.SSLError("control channel requires a client certificate")
            subject = dict(x[0] for x in peer_cert.get("subject", []))
            cn = subject.get("commonName", "")
            if cn.lower() != self.cfg.bob_cn.lower():
                sock.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                raise ssl.SSLError("client CN %r not authorised" % cn)
        lines = first.decode("latin1").split("\r\n")
        headers = {
            k.lower().strip(): v.strip()
            for k, v in (line.split(":", 1) for line in lines[1:] if ":" in line)
        }
        path = lines[0].split(" ", 2)[1]
        if path != self.cfg.ws_path or headers.get("upgrade", "").lower() != "websocket":
            sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            raise ValueError("unexpected control path or upgrade header")
        key = headers.get("sec-websocket-key")
        if not key:
            sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            raise ValueError("missing websocket key")
        sock.sendall((
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n\r\n" % ws_accept(key)
        ).encode("ascii"))
        LOG.info("control channel accepted: CN=%s", cn)
        mux = Mux(sock, self.cfg.limits, client_side=False)
        with self.stream_lock:
            previous, self.mux = self.mux, mux
        if previous is not None:
            previous.close()
        threading.Thread(target=self._control_reader, args=(mux,), daemon=True).start()
        start_watchdog(mux, "Alice")
        self._heartbeat(mux)
        # _accept also closes the socket on return.
        mux.retired.wait()

    def _heartbeat(self, mux: Mux) -> None:
        try:
            lim = self.cfg.limits
            while not mux.closed.wait(random.uniform(lim.heartbeat_min, lim.heartbeat_max)):
                mux.send(0, PING, b"")
        except Exception:
            mux.close()

    def _control_reader(self, mux: Mux) -> None:
        try:
            while not mux.closed.is_set():
                op, payload = mux.read_frame()
                mux.mark_rx()
                if op == 8:
                    break
                if op == 9:
                    mux.pong(payload)
                    continue
                if op != 2:
                    continue
                sid, kind, body = unframe(payload)
                if kind not in (PING, PONG, PAD):
                    mux.last_activity = time.monotonic()
                if kind in (PONG, PAD):
                    continue
                elif kind == OPENED:
                    if body.startswith(b"ERR "):
                        mux.reject_open(sid, body[4:].decode("utf-8", "replace"))
                    else:
                        mux.opened(sid)
                elif kind == DATA:
                    mux.receive(sid, body)
                elif kind == CLOSE:
                    mux.finish_after_drain(sid)
                elif kind == PAUSE:
                    mux.set_tx_paused(sid, True)
                elif kind == RESUME:
                    mux.set_tx_paused(sid, False)
        except Exception as exc:
            LOG.info("control reader stopped: %s", exc or type(exc).__name__)
        finally:
            mux.close()
            mux.reader_done.set()

    # --- proxy streams ---

    def _new_stream(self, target: str, mode: str, client: socket.socket) -> Tuple[Mux, int]:
        with self.stream_lock:
            mux = self.mux
            if mux is None or mux.closed.is_set():
                raise ConnectionError("Bob is not connected")
            sid = self.next_stream
            self.next_stream += 2
            mux.register(sid, client)
        try:
            mux.send(sid, OPEN, (mode + " " + target).encode())
        except Exception:
            mux.finish(sid)
            raise
        return mux, sid

    def _forward_client(self, mux: Mux, client: socket.socket, sid: int) -> None:
        try:
            while True:
                data = stream_recv(mux, sid, client)
                if not data:
                    break
                mux.send(sid, DATA, data)
        except Exception:
            pass

    @staticmethod
    def _release_client(mux, client, sid):
        if mux.finish(sid, expected=client):
            try:
                mux.send(sid, CLOSE)
            except OSError:
                pass

    def _proxy_connect(self, sock: socket.socket, uri: str, headers: Dict[str, str]) -> None:
        if not proxy_authorized(self.cfg, headers):
            if self.cfg.legacy_proxy_auth:
                sock.sendall(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b"Proxy-Authenticate: Basic realm=\"Relay\"\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            # else: silent close
            return
        try:
            mux, sid = self._new_stream(uri, "connect", sock)
        except ConnectionError:
            sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            return
        try:
            try:
                mux.wait_open(sid)
            except Exception:
                sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                return
            sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self._forward_client(mux, sock, sid)
        finally:
            self._release_client(mux, sock, sid)

    def _proxy_socks(self, sock: socket.socket, first: bytes) -> None:
        # Not called when connect_only is set. "first" is the version byte 0x05.
        n_methods = recv_exact(sock, 1)[0]
        offered = set(recv_exact(sock, n_methods))
        if self.cfg.proxy_auth_required:
            if 2 not in offered:
                sock.sendall(b"\x05\xff")
                return
            sock.sendall(b"\x05\x02")
            version, ulen = recv_exact(sock, 2)
            if version != 1:
                return
            username = recv_exact(sock, ulen).decode("utf-8", "replace")
            plen = recv_exact(sock, 1)[0]
            password = recv_exact(sock, plen).decode("utf-8", "replace")
            ok = (
                _configured_proxy_credentials(self.cfg)
                and hmac.compare_digest(username.encode(), self.cfg.proxy_username.encode())
                and hmac.compare_digest(password.encode(), self.cfg.proxy_password.encode())
            )
            sock.sendall(b"\x01\x00" if ok else b"\x01\x01")
            if not ok:
                return
        else:
            if 0 not in offered:
                sock.sendall(b"\x05\xff")
                return
            sock.sendall(b"\x05\x00")
        head = recv_exact(sock, 4)
        if head[0:3] != b"\x05\x01\x00":
            return
        atyp = head[3]
        if atyp == 1:
            host = socket.inet_ntoa(recv_exact(sock, 4))
        elif atyp == 3:
            n = recv_exact(sock, 1)[0]
            # The idna codec rejects errors="replace"; names are ASCII on the wire.
            host = recv_exact(sock, n).decode("ascii")
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(sock, 16))
        else:
            return
        port = struct.unpack("!H", recv_exact(sock, 2))[0]
        try:
            mux, sid = self._new_stream("%s:%d" % (host, port), "socks", sock)
        except ConnectionError:
            sock.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        try:
            try:
                mux.wait_open(sid)
            except Exception:
                sock.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            sock.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            sock.settimeout(self.cfg.limits.io_timeout)
            self._forward_client(mux, sock, sid)
        finally:
            self._release_client(mux, sock, sid)

    def _proxy_http(self, sock: socket.socket, first: bytes) -> None:
        try:
            lines = first.decode("latin1").split("\r\n")
            method, uri, _ = lines[0].split(" ", 2)
        except (ValueError, UnicodeDecodeError):
            self._not_found(sock)
            return
        headers = {
            k.lower().strip(): v.strip()
            for k, v in (line.split(":", 1) for line in lines[1:] if ":" in line)
        }
        # Static site (GET on a relative path)
        if method.upper() == "GET" and not uri.startswith("http"):
            if self._serve_static(sock, uri):
                return
            self._not_found(sock)
            return
        # HTTPS CONNECT
        if method.upper() == "CONNECT":
            self._proxy_connect(sock, uri, headers)
            return
        # Plain-HTTP proxy request with absolute URL: tunnel it through Bob in
        # http mode. Behind a TLS frontend nothing crosses the user-Alice-Bob
        # path in the clear; only the Bob->origin leg is plaintext, exactly as
        # with CONNECT. Requires proxy credentials; without them this stays a
        # plain "Not Found" web page.
        parsed = urllib.parse.urlsplit(uri)
        if not proxy_authorized(self.cfg, headers) or not parsed.hostname:
            self._not_found(sock)
            return
        self._proxy_plain_http(
            sock, "%s:%d" % (parsed.hostname, parsed.port or 80), self._origin_form(first)
        )

    def _proxy_plain_http(self, sock: socket.socket, target: str, request: bytes) -> None:
        try:
            mux, sid = self._new_stream(target, "http", sock)
        except ConnectionError:
            sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            return
        try:
            try:
                mux.wait_open(sid)
            except Exception:
                sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                return
            mux.send(sid, DATA, request)
            self._forward_client(mux, sock, sid)
        finally:
            self._release_client(mux, sock, sid)

    @staticmethod
    def _origin_form(head: bytes) -> bytes:
        """Rewrite an absolute-URI proxy request to origin-form for the origin.

        Rewrites the request line ("GET http://host/path" -> "GET /path"), adds
        Host when missing, and drops Proxy-* headers so relay credentials never
        reach the target server.
        """
        lines = head.decode("latin1").split("\r\n")
        method, uri, version = lines[0].split(" ", 2)
        parsed = urllib.parse.urlsplit(uri)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        header_lines = [line for line in lines[1:] if line]
        kept = [line for line in header_lines
                if not line.split(":", 1)[0].strip().lower().startswith("proxy-")]
        names = {line.split(":", 1)[0].strip().lower() for line in kept if ":" in line}
        if "host" not in names:
            kept.append("Host: %s" % parsed.netloc)
        return ("\r\n".join(["%s %s %s" % (method, path, version)] + kept) + "\r\n\r\n").encode("latin1")

    def _not_found(self, sock: socket.socket) -> None:
        body = b"<html><body>Not Found</body></html>"
        sock.sendall((
            "HTTP/1.1 404 Not Found\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "Content-Length: %d\r\n"
            "Connection: close\r\n\r\n" % len(body)
        ).encode("ascii") + body)

    def _serve_static(self, sock: socket.socket, uri: str) -> bool:
        if not self.cfg.static_root:
            return False
        path = urllib.parse.urlsplit(uri).path or "/"
        if path == "/":
            path = "/index.html"
        if not path.startswith("/") or "\\" in path:
            return False
        root = pathlib.Path(self.cfg.static_root).resolve()
        candidate = (root / urllib.parse.unquote(path.lstrip("/"))).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return False
        if not candidate.is_file():
            return False
        body = candidate.read_bytes()
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".css":  "text/css; charset=utf-8",
            ".js":   "application/javascript; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".txt":  "text/plain; charset=utf-8",
            ".png":  "image/png",
            ".jpg":  "image/jpeg",
            ".svg":  "image/svg+xml",
        }.get(candidate.suffix.lower(), "application/octet-stream")
        sock.sendall((
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %d\r\n"
            "Cache-Control: public, max-age=3600\r\n"
            "Connection: close\r\n\r\n" % (ctype, len(body))
        ).encode("ascii") + body)
        return True


# ---------------------------------------------------------------------------
# Bob
# ---------------------------------------------------------------------------

class Bob:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.stop = threading.Event()
        self.backoff = 1.0
        self.thread_slots = threading.BoundedSemaphore(cfg.limits.max_threads)
        self.session_lock = threading.Lock()
        self.session_mux: Optional[Mux] = None

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                self._session()
            except Exception as exc:
                if self.stop.is_set():
                    break
                LOG.warning("session ended: %s — retrying in %.1fs", exc, self.backoff)
                self.stop.wait(self.backoff + random.uniform(0, self.backoff * 0.25))
                self.backoff = min(self.backoff * 2, 60.0)

    def shutdown(self) -> None:
        self.stop.set()
        with self.session_lock:
            mux = self.session_mux
        if mux is not None:
            mux.drain(self.cfg.limits.shutdown_timeout)

    def _connect(self) -> socket.socket:
        """Plain TCP (tls=false, e.g. to a local uTLS shim) or Python TLS."""
        host, port = parse_host_port(self.cfg.alice)
        timeout = self.cfg.limits.handshake_timeout
        if not self.cfg.tls:
            return socket.create_connection((host, port), timeout=timeout)
        # Validate local credentials before opening a remote connection.
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=self.cfg.ca_file)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.cfg.cert_file, self.cfg.key_file)
        raw = socket.create_connection((host, port), timeout=timeout)
        try:
            return ctx.wrap_socket(raw, server_hostname=self.cfg.server_name)
        except Exception:
            close_socket(raw)
            raise

    def _session(self) -> None:
        sock = self._connect()
        host, _ = parse_host_port(self.cfg.alice)
        try:
            ws_client_handshake(sock, self.cfg.ws_host or self.cfg.server_name or host, self.cfg.ws_path)
        except Exception:
            close_socket(sock)
            raise
        # Reset the reconnect delay once the channel is up: sessions always end
        # with an error, so a reset after a clean return never happens.
        self.backoff = 1.0
        mux = Mux(sock, self.cfg.limits, client_side=True)
        with self.session_lock:
            self.session_mux = mux
        sender_stop = threading.Event()
        threading.Thread(target=self._padding_loop, args=(mux, sender_stop), daemon=True).start()
        start_watchdog(mux, "Bob")
        try:
            while True:
                op, payload = mux.read_frame()
                mux.mark_rx()
                if op == 8:
                    raise ConnectionError("Alice closed the connection")
                if op == 9:
                    mux.pong(payload)
                    continue
                if op != 2:
                    continue
                sid, kind, body = unframe(payload)
                if kind not in (PING, PONG, PAD):
                    mux.last_activity = time.monotonic()
                if kind == PING:
                    mux.send(0, PONG, body)
                elif kind == OPEN:
                    self._spawn_stream(mux, sid, body)
                elif kind == DATA:
                    mux.receive(sid, body)
                elif kind == CLOSE:
                    mux.finish_after_drain(sid)
                elif kind == PAUSE:
                    mux.set_tx_paused(sid, True)
                elif kind == RESUME:
                    mux.set_tx_paused(sid, False)
        finally:
            sender_stop.set()
            mux.close()
            mux.reader_done.set()
            with self.session_lock:
                if self.session_mux is mux:
                    self.session_mux = None

    def _padding_loop(self, mux: Mux, stop: threading.Event) -> None:
        lim = self.cfg.limits
        while not stop.wait(random.uniform(lim.heartbeat_min, lim.heartbeat_max)):
            idle = time.monotonic() - mux.last_activity
            frac = min(idle / max(lim.idle_timeout, 1), 1.0)
            n = int(lim.padding_min + frac * (lim.padding_max - lim.padding_min))
            n = max(0, int(n * random.uniform(0.8, 1.2)))
            if n:
                try:
                    mux.send(0, PAD, os.urandom(n))
                except Exception:
                    return

    def _spawn_stream(self, mux, sid, body):
        # Bound DNS and TCP setup as well as established connections.
        with mux.state_lock:
            if mux.closed.is_set() or sid in mux.opening or sid in mux.streams:
                return
            if (not sid or mux.draining or
                    len(mux.opening) + len(mux.streams) >= mux.limits.max_streams or
                    not self.thread_slots.acquire(blocking=False)):
                cancel = None
            else:
                cancel = mux.opening[sid] = threading.Event()
        if cancel is None:
            mux.send(sid, OPENED, b"ERR stream limit reached")
            return
        try:
            threading.Thread(target=self._open_worker,
                             args=(mux, sid, body, cancel), daemon=True).start()
        except RuntimeError:
            with mux.state_lock:
                mux.opening.pop(sid, None)
            self.thread_slots.release()
            mux.send(sid, OPENED, b"ERR worker unavailable")

    def _open_worker(self, mux, sid, body, cancel):
        try:
            self._open_stream(mux, sid, body, cancel)
        finally:
            with mux.state_lock:
                if mux.opening.get(sid) is cancel:
                    del mux.opening[sid]
            self.thread_slots.release()

    def _open_stream(self, mux, sid, body, cancel):
        try:
            mode, target = body.decode().split(" ", 1)
            host, port = parse_host_port(target, 443 if mode == "connect" else 80)
            destinations = resolve_destination(host, port, self.cfg.destination_allowlist)
            remote: Optional[socket.socket] = None
            for address, rport in destinations:
                if cancel.is_set():
                    return
                try:
                    remote = socket.create_connection(
                        (address, rport), timeout=self.cfg.limits.connect_timeout
                    )
                    # register() switches from connect_timeout to io_timeout.
                    break
                except OSError:
                    continue
            if remote is None:
                raise OSError("could not connect to destination")
            try:
                with mux.state_lock:
                    if cancel.is_set():
                        close_socket(remote)
                        return
                    mux.register(sid, remote)
                    del mux.opening[sid]
            except Exception:
                close_socket(remote)
                raise
        except Exception:
            if not cancel.is_set():
                try:
                    mux.send(sid, OPENED, b"ERR destination unavailable")
                except OSError:
                    pass
            return
        try:
            mux.send(sid, OPENED)
        except OSError:
            mux.finish(sid, expected=remote)
            return
        self._pump_remote(mux, sid, remote)

    def _pump_remote(self, mux: Mux, sid: int, remote: socket.socket) -> None:
        try:
            while True:
                data = stream_recv(mux, sid, remote)
                if not data:
                    break
                mux.send(sid, DATA, data)
        except Exception:
            pass
        finally:
            if mux.finish(sid, expected=remote):
                try:
                    mux.send(sid, CLOSE)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    import argparse
    faulthandler.enable()
    parser = argparse.ArgumentParser(description="ABRelay reverse tunnel")
    parser.add_argument("--version", action="version", version="ABRelay " + __version__)
    parser.add_argument("role", choices=["alice", "bob"])
    parser.add_argument("--config", required=True, help="path to JSON config file")
    parser.add_argument("--log", default="warning",
                        choices=["debug", "info", "warning", "error", "off"],
                        help="log level (default: warning)")
    args = parser.parse_args()
    if args.log != "off":
        logging.basicConfig(
            level=getattr(logging, args.log.upper()),
            format="%(asctime)s %(levelname)s %(message)s",
        )
    cfg = Config.load(args.config)
    service: Alice | Bob = Alice(cfg) if args.role == "alice" else Bob(cfg)

    def _stop(_sig: int, _frame: object) -> None:
        service.shutdown()

    def _dump(_sig: int, _frame: object) -> None:
        dump_threads()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGUSR1, _dump)  # kill -USR1 to dump thread stacks
    if args.role == "alice":
        service.serve()  # type: ignore[union-attr]
    else:
        service.run()  # type: ignore[union-attr]


if __name__ == "__main__":
    main()
