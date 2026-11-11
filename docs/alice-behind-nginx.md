# Alice behind nginx stream

When `tls: false`, relay.py runs plain TCP on two loopback ports. nginx terminates TLS and routes based on the client certificate CN:

- Cert CN = `bob` (or whatever `bob_cn` is set to) → `:9444` (control port only, Bob's WebSocket)
- No cert / other CN → `:9443` (public port, CONNECT proxy + static site)

This two-port split prevents the public port from accepting an unauthenticated control channel. nginx verifies Bob's cert before routing; relay.py trusts connections on the control port.

## Configuration

Set in `alice.json`:
```json
{
  "tls": false,
  "listen": "127.0.0.1:9443",
  "control_listen": "127.0.0.1:9444",
  "bob_cn": "bob"
}
```

nginx must route verified connections to the control port. Example stream block:

```nginx
stream {
  upstream relay_control {
    server 127.0.0.1:9444;
  }
  upstream relay_public {
    server 127.0.0.1:9443;
  }

  # Require SUCCESS too, not only the subject.
  map "$ssl_client_verify:$ssl_client_s_dn" $relay_backend {
    "~^SUCCESS:CN=bob$" relay_control;
    default relay_public;
  }

  server {
    listen 443 ssl;
    ssl_certificate /path/to/cert;
    ssl_certificate_key /path/to/key;
    ssl_client_certificate /path/to/ca.crt;
    ssl_verify_client optional;

    proxy_pass $relay_backend;
    access_log /var/log/nginx/relay-stream.log "$ssl_client_s_dn → $relay_backend";
  }
}
```

The complete config is in `nginx/nginx-stream.conf`.

## Probe resistance (`nginx_fallback`)

With `"nginx_fallback": "127.0.0.1:8080"`, the public port serves itself only
`CONNECT` with the correct `Proxy-Authorization` and SOCKS5 (handled by
relay.py, with its own username/password check; off with `"connect_only": true`).
Every other connection is piped unchanged to the local nginx site
(`nginx/abrelay-site.conf`). That covers GET/POST, CONNECT with no or wrong
credentials, a SOCKS greeting when `connect_only` is set, TLS-in-TLS, garbage and a WebSocket upgrade to the control path. An active
prober therefore gets nginx's real responses: `200` for the site, `404` with
nginx's page, `405` for POST, `400` for garbage or bad CONNECT, the real
`Server`/`Date` headers and keep-alive. If the site is unreachable the
connection is closed.

The control port (`control_listen`) never falls back; it only takes Bob's
WebSocket.

## Thread dump

If the relay appears stuck, dump all threads to syslog:
```bash
systemctl kill -s USR1 <service-name>
journalctl -u <service-name> | tail
```

The watchdog detects silence (no frames for ~90 seconds) and closes the control channel + all streams. If the reader thread doesn't exit within 5 seconds, the process exits and systemd (with `Restart=always`) starts a fresh one.
