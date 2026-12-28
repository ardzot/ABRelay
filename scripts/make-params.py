#!/usr/bin/env python3
# Copyright (C) 2026 Artur Dzottsoev
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate randomised runtime parameters for a new ABRelay installation.

Every install should have a unique ws_path and traffic profile so that a
fingerprint derived from one installation does not match another.

Usage:
    python3 scripts/make-params.py > my-params.json

Paste the "ws_path" value and the "limits" block into both alice.json and
bob.json. The values must be identical on both sides.

Note on ws_path structure:
    The path is built as /{prefix}/{8hex}/{suffix} where prefix and suffix are
    chosen from fixed word lists. An observer who sees many installations may
    infer the generation pattern. For higher entropy, replace the entire path
    with a truly random string, e.g.:
        ws_path = "/" + secrets.token_urlsafe(16)
    Trade-off: a fully random path (e.g. /aBc1DeF2GhI3JkL4) looks less like a
    typical web resource and may itself be a fingerprint. The default balances
    plausibility and uniqueness.
"""
import json
import random
import secrets

# Random WebSocket path: looks like an ordinary resource URL.
prefixes = ["api", "ws", "stream", "feed", "live", "sock", "hub", "gate"]
suffixes = ["v1", "v2", "data", "relay", "sync", "pipe"]
ws_path = "/%s/%s/%s" % (
    random.choice(prefixes),
    secrets.token_hex(4),
    random.choice(suffixes),
)

# Heartbeat: 10–50 s range, min < max.
heartbeat_min = round(random.uniform(10, 25), 1)
heartbeat_max = round(random.uniform(heartbeat_min + 5, heartbeat_min + 35), 1)

# Padding: randomise window so traffic volume pattern differs per install.
padding_min = random.randint(32, 128)
padding_max = random.randint(padding_min + 64, padding_min + 384)

# Idle timeout: 4–8 minutes.
idle_timeout = random.randint(240, 480)

params = {
    "ws_path": ws_path,
    "limits": {
        "max_threads": 256,
        "max_streams": 128,
        "max_frame_bytes": 262144,
        "max_stream_bytes": 1099511627776,
        "stream_pause_high": 393216,
        "stream_pause_low": 98304,
        "stream_stall_bytes": 8388608,
        "idle_timeout": idle_timeout,
        "heartbeat_min": heartbeat_min,
        "heartbeat_max": heartbeat_max,
        "padding_min": padding_min,
        "padding_max": padding_max,
        "connect_timeout": 10.0,
        "shutdown_timeout": 5.0,
    },
}

print(json.dumps(params, indent=2))
