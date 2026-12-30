# ABRelay

**Current release: 0.1.1**. Check with `python3 relay.py --version`.

This patch fixes socket cleanup during reconnection, keeps stream writes
time-limited and bounds queued data across streams. Existing configurations
and the 0.1.0 wire format remain compatible.

Reverse-tunnel relay. Bob dials out to Alice; every proxy connection is
multiplexed back through that one channel. Clients see Bob's exit IP. No
inbound port on Bob is ever opened.

Single Python file, standard library only. Runs on any server with Python 3.8+.

```
client ──HTTPS CONNECT / SOCKS5──► Alice :443  (TLS, Let's Encrypt)
                               │  one WebSocket channel (mTLS, CN check)
                        Bob ◄──┘
                          │
                          └──► destination (direct TCP)
```

---

## Before you start

You need:

| What | Where |
|---|---|
| A server for Alice | public IP, ports 80 and 443 open, Python 3.8+ |
| A server for Bob | any server with outbound internet, Python 3.8+ |
| A domain | pointing to Alice's IP (check with `dig +short <DOMAIN>`) |
| A controlling machine | SSH access to both, `openssl` and `python3` installed |

Replace every `<PLACEHOLDER>` below before running a command.

---

## Phase 0 — Gather values

Write these down before starting. Every placeholder below maps to one of them.

```
ALICE_HOST   = <IP or hostname of Alice server>
BOB_HOST     = <IP or hostname of Bob server>
DOMAIN       = <domain that resolves to Alice's IP>
LE_EMAIL     = <email for Let's Encrypt expiry notices>
PROXY_USER   = <proxy username, e.g. relay>
PROXY_PASS   = <proxy password — use `python3 -c "import secrets; print(secrets.token_urlsafe(24))"` to generate>
```

---

## Phase 1 — Generate CA and random parameters (on the controlling machine)

```bash
git clone https://github.com/<you>/abrelay && cd abrelay
```

Generate a private CA and Bob's client certificate (never leaves this machine):

```bash
bash scripts/make-ca.sh ./certs
```

Generate randomised runtime parameters so every install has a unique profile:

```bash
python3 scripts/make-params.py > my-params.json
cat my-params.json   # review before use
```

Build Alice's config from the example:

```bash
cp configs/alice.example.json alice.json
# Edit alice.json:
#   "server_name"        → "<DOMAIN>"
#   "proxy_username"     → "<PROXY_USER>"
#   "proxy_password_env" → "ABRELAY_PROXY_PASSWORD"
#   "ws_path"            → value from my-params.json
#   limits block         → paste the limits block from my-params.json
```

Build Bob's config:

```bash
cp configs/bob.example.json bob.json
# Edit bob.json:
#   "alice"       → "<DOMAIN>:443"
#   "server_name" → "<DOMAIN>"
#   "ws_path"     → same value as alice.json
#   limits block  → same limits block as alice.json
```

Verify configs parse without error:

```bash
python3 -c "import relay; relay.Config.load('alice.json'); print('alice ok')"
python3 -c "import relay; relay.Config.load('bob.json');  print('bob ok')"
```

---

## Phase 2 — Install Alice

```bash
ssh root@<ALICE_HOST> "mkdir -p /opt/abrelay/bin /etc/abrelay/certs"
scp relay.py          root@<ALICE_HOST>:/opt/abrelay/bin/relay.py
scp alice.json        root@<ALICE_HOST>:/etc/abrelay/alice.json
scp certs/ca.crt      root@<ALICE_HOST>:/etc/abrelay/certs/ca.crt
scp systemd/abrelay@.service root@<ALICE_HOST>:/etc/systemd/system/
scp scripts/certbot-deploy-hook.sh root@<ALICE_HOST>:/tmp/abrelay-hook.sh
```

Write the proxy password (never commit this file):

```bash
ssh root@<ALICE_HOST> "echo 'ABRELAY_PROXY_PASSWORD=<PROXY_PASS>' > /etc/abrelay/relay.env"
```

Create the unprivileged service user and lock down permissions:

```bash
ssh root@<ALICE_HOST> "useradd --system --no-create-home --shell /usr/sbin/nologin abrelay && chown -R root:abrelay /opt/abrelay /etc/abrelay && chmod 750 /etc/abrelay && chmod 640 /etc/abrelay/relay.env /etc/abrelay/certs/ca.crt"
```

Obtain a Let's Encrypt certificate (port 80 must be free). The deploy hook
copies it to `/etc/abrelay/certs/alice.{crt,key}` (readable by the `abrelay`
user; certbot's own copy is root-only) and restarts Alice on every renewal:

```bash
ssh root@<ALICE_HOST> "apt-get install -y certbot && mkdir -p /etc/letsencrypt/renewal-hooks/deploy && install -m 0755 /tmp/abrelay-hook.sh /etc/letsencrypt/renewal-hooks/deploy/abrelay.sh"
ssh root@<ALICE_HOST> "certbot certonly --standalone -d <DOMAIN> -m <LE_EMAIL> --agree-tos --non-interactive --deploy-hook /etc/letsencrypt/renewal-hooks/deploy/abrelay.sh"
ssh root@<ALICE_HOST> "ls -l /etc/abrelay/certs/alice.crt /etc/abrelay/certs/alice.key"
```

Start Alice:

```bash
ssh root@<ALICE_HOST> "systemctl daemon-reload && systemctl enable --now abrelay@alice"
```

Check Alice is running:

```bash
ssh root@<ALICE_HOST> "systemctl is-active abrelay@alice && journalctl -u abrelay@alice -n 20 --no-pager"
```

Expected: `active` and no error lines.

---

## Phase 3 — Install Bob

```bash
ssh root@<BOB_HOST> "mkdir -p /opt/abrelay/bin /etc/abrelay/certs"
scp relay.py           root@<BOB_HOST>:/opt/abrelay/bin/relay.py
scp bob.json           root@<BOB_HOST>:/etc/abrelay/bob.json
scp certs/ca.crt       root@<BOB_HOST>:/etc/abrelay/certs/ca.crt
scp certs/bob.crt      root@<BOB_HOST>:/etc/abrelay/certs/bob.crt
scp certs/bob.key      root@<BOB_HOST>:/etc/abrelay/certs/bob.key
scp systemd/abrelay@.service root@<BOB_HOST>:/etc/systemd/system/
ssh root@<BOB_HOST> "mkdir -p /etc/systemd/system/abrelay@bob.service.d"
scp systemd/abrelay-bob.override.conf root@<BOB_HOST>:/etc/systemd/system/abrelay@bob.service.d/override.conf
```

Set up the service user on Bob:

```bash
ssh root@<BOB_HOST> "useradd --system --no-create-home --shell /usr/sbin/nologin abrelay && chown -R root:abrelay /opt/abrelay /etc/abrelay && chmod 750 /etc/abrelay && chmod 640 /etc/abrelay/certs/*.crt /etc/abrelay/certs/*.key"
```

```bash
ssh root@<BOB_HOST> "systemctl daemon-reload && systemctl enable --now abrelay@bob"
```

Check Bob is running:

```bash
ssh root@<BOB_HOST> "systemctl is-active abrelay@bob && journalctl -u abrelay@bob -n 20 --no-pager"
```

Expected: `active` and no `session ended` lines. Bob logs at `warning` by
default, so a healthy Bob is quiet. On Alice, `--log info` shows
`control channel accepted: CN=bob`.

---

## Phase 4 — Verify

```bash
curl --proxy https://<PROXY_USER>:<PROXY_PASS>@<DOMAIN>:443 https://api.ipify.org
```

The returned IP must match Bob's public IP.

Alice also accepts SOCKS5 with username/password on the same port, inside the
same TLS. Use a client that can wrap SOCKS5 in TLS (sing-box, Clash/mihomo,
v2rayN, `stunnel` in front of any SOCKS client). Set `"connect_only": true` in
`alice.json` to serve HTTPS CONNECT only; a SOCKS greeting then gets a silent
close (or the site, with `nginx_fallback`).

If it returns Alice's IP or fails, check Bob's journal for connection errors.

---

## Phase 5 — Site (optional)

By default, all non-proxy requests receive a plain `404 Not Found` response.

To add a website, set `"static_root": "/opt/abrelay/static"` in `alice.json`,
create the directory on Alice and put your `index.html` there:

```bash
ssh root@<ALICE_HOST> "mkdir -p /opt/abrelay/static"
scp -r my-site/ root@<ALICE_HOST>:/opt/abrelay/static/
ssh root@<ALICE_HOST> "systemctl restart abrelay@alice"
```

An example site scaffolding is in `static/`. See `AGENTS.md` for instructions
on generating a site automatically.

---

## Deployment variants

**Standalone** (above): relay.py binds :443 directly. Single Python file, no
dependencies. Works for most use cases.

**nginx stream** (below): nginx terminates TLS on :443, relay.py runs on
localhost:9443. Recommended when you want a standard nginx/OpenSSL TLS
fingerprint instead of Python ssl.

If you deployed standalone above, you can migrate later — see
[Production deployment with nginx](#production-deployment-with-nginx).

---

## Production deployment with nginx

nginx with the stream module sits in front of relay.py and handles TLS
termination. relay.py listens only on localhost and never touches the outer
TLS layer.

Why: the TLS ClientHello from relay.py is recognisable as a Python
application. nginx/OpenSSL is one of the most common server fingerprints on
the internet, so the connection blends in with ordinary web traffic.

nginx terminates TLS on :443, verifies Bob's client certificate (mTLS) and
routes Bob to the control port (127.0.0.1:9444) and everyone else to the
client port (127.0.0.1:9443). relay.py runs with `"tls": false`.

On the client port relay.py serves `CONNECT` with the right password and
SOCKS5 (unless `"connect_only": true`). Everything else — browsers, scanners, active probes, wrong passwords,
garbage — is piped byte for byte to a real nginx site on 127.0.0.1:8080
(`"nginx_fallback"`), so probers see nginx's own 200/400/404/405 answers and
headers, not a relay.

Bob still connects to Alice's domain on :443 with mTLS. To protect the
metadata of that connection as well (Bob's TLS fingerprint would otherwise
reveal the software it runs), add the optional shim from [`shim/`](shim/README.md).

### Phase 2-N — Install Alice with nginx

Follow Phase 1 as usual, but build Alice's config from the nginx example:

```bash
cp configs/alice.nginx.json alice.json
# Edit alice.json: server_name, proxy_username, ws_path and the limits block,
# as in Phase 1. Keep "tls": false, both loopback listen addresses and
# "nginx_fallback".
```

Then, instead of Phase 2, do this.

Install nginx with the stream module and certbot, and drop the default site
(it would hold port 80, which certbot needs):

```bash
ssh root@<ALICE_HOST> "apt-get update && apt-get install -y nginx libnginx-mod-stream certbot && rm -f /etc/nginx/sites-enabled/default && systemctl reload nginx"
```

Upload relay.py, configs and the site:

```bash
ssh root@<ALICE_HOST> "mkdir -p /opt/abrelay/bin /opt/abrelay/static /etc/abrelay/certs"
scp relay.py          root@<ALICE_HOST>:/opt/abrelay/bin/relay.py
scp alice.json        root@<ALICE_HOST>:/etc/abrelay/alice.json
scp certs/ca.crt      root@<ALICE_HOST>:/etc/abrelay/certs/ca.crt
scp systemd/abrelay@.service root@<ALICE_HOST>:/etc/systemd/system/
scp static/index.html root@<ALICE_HOST>:/opt/abrelay/static/index.html
scp scripts/certbot-deploy-hook.sh root@<ALICE_HOST>:/tmp/abrelay-hook.sh
```

Set the password, the service user and permissions:

```bash
ssh root@<ALICE_HOST> "echo 'ABRELAY_PROXY_PASSWORD=<PROXY_PASS>' > /etc/abrelay/relay.env"
ssh root@<ALICE_HOST> "useradd --system --no-create-home --shell /usr/sbin/nologin abrelay && chown -R root:abrelay /opt/abrelay /etc/abrelay && chmod 750 /etc/abrelay && chmod 640 /etc/abrelay/relay.env /etc/abrelay/certs/ca.crt"
```

Obtain the Let's Encrypt certificate before nginx is told to use it. The
deploy hook copies it to `/etc/abrelay/certs/alice.{crt,key}` and reloads
nginx on every renewal:

```bash
ssh root@<ALICE_HOST> "mkdir -p /etc/letsencrypt/renewal-hooks/deploy && install -m 0755 /tmp/abrelay-hook.sh /etc/letsencrypt/renewal-hooks/deploy/abrelay.sh"
ssh root@<ALICE_HOST> "certbot certonly --standalone -d <DOMAIN> -m <LE_EMAIL> --agree-tos --non-interactive --deploy-hook /etc/letsencrypt/renewal-hooks/deploy/abrelay.sh"
```

Install the nginx configs. They need no editing unless your `bob_cn` is not
`bob`; then change the CN regex in the `map` block of the stream config:

```bash
scp nginx/nginx-stream.conf root@<ALICE_HOST>:/etc/nginx/modules-enabled/abrelay-stream.conf
scp nginx/abrelay-site.conf root@<ALICE_HOST>:/etc/nginx/sites-enabled/abrelay-site.conf
```

Test and reload nginx, then start relay.py:

```bash
ssh root@<ALICE_HOST> "nginx -t && systemctl reload nginx"
ssh root@<ALICE_HOST> "systemctl daemon-reload && systemctl enable --now abrelay@alice"
```

Verify both are running and the site answers:

```bash
ssh root@<ALICE_HOST> "systemctl is-active nginx abrelay@alice && journalctl -u abrelay@alice -n 10 --no-pager"
curl -sI https://<DOMAIN>/ | head -1   # → HTTP/1.1 200 OK, served by nginx through relay.py
```

Continue with Phase 3 (Bob) as usual, then verify with Phase 4.

**Migrating from standalone.** Stop Alice, replace `/etc/abrelay/alice.json`
with the nginx config, install nginx and the two configs as above, then
`nginx -t && systemctl reload nginx && systemctl restart abrelay@alice`. The
certificate, hook, Bob and clients stay the same; the hook reloads nginx from
now on.

---

## Maintenance

**Update relay.py** (after pulling a new version):

```bash
scp relay.py root@<ALICE_HOST>:/opt/abrelay/bin/relay.py
scp relay.py root@<BOB_HOST>:/opt/abrelay/bin/relay.py
ssh root@<ALICE_HOST> "systemctl restart abrelay@alice"
ssh root@<BOB_HOST>   "systemctl restart abrelay@bob"
```

Installs created before this version have `"max_stream_bytes": 67108864` in
the `limits` block of both configs. That closes every stream at 64 MiB, which
cuts large downloads, uploads and video mid-transfer. Remove the key from
`alice.json` and `bob.json` (or set it to `1099511627776`) before restarting.

Each stream now has its own writer: a slow client no longer blocks other streams.
Peers at this version exchange PAUSE/RESUME frames when a per-stream backlog
builds up. Older peers ignore those frames, so **upgrade both Alice and Bob**
to benefit from flow control. The new `stream_pause_high`, `stream_pause_low`
and `stream_stall_bytes` limits are optional; add the same values to both
configs if you want to tune them. The old proxy socket `io_timeout` remains
20 seconds, so a client that never drains is still closed after that interval.

In 0.1.1, `limits.queue_budget` defaults to 67,108,864 bytes per control
channel, including payloads being written. `limits.queue_frames` defaults to
4,096 waiting frames per stream. If a new frame exceeds a limit, the
receiving peer closes the stream that submitted it. These limits do not
cap total process memory. Leave the new keys out of 0.1.0 configurations.

**Rotate proxy password**:

```bash
ssh root@<ALICE_HOST> "echo 'ABRELAY_PROXY_PASSWORD=<NEW_PASS>' > /etc/abrelay/relay.env && chmod 640 /etc/abrelay/relay.env && chown root:abrelay /etc/abrelay/relay.env && systemctl restart abrelay@alice"
```

**Rotate Bob's certificate**:

```bash
bash scripts/make-ca.sh ./certs  # keeps the existing CA, issues a new bob.crt / bob.key
scp certs/bob.crt certs/bob.key root@<BOB_HOST>:/etc/abrelay/certs/
ssh root@<BOB_HOST> "chown root:abrelay /etc/abrelay/certs/bob.* && chmod 640 /etc/abrelay/certs/bob.* && systemctl restart abrelay@bob"
```

---

## Security notes

- TLS 1.2 minimum. Alice uses a Let's Encrypt certificate; Bob verifies it
  against the system bundle.
- Bob presents a client certificate signed by your private CA. Alice (or
  nginx, in the nginx variant) checks that the CN equals `bob_cn` exactly
  (default: `"bob"`).
- Proxy credentials are never stored in a config file — the password is read
  from the environment variable named by `proxy_password_env`.
- Bob blocks outbound connections to loopback, private, link-local,
  multicast and reserved address space. Use `destination_allowlist` only
  for narrow exceptions in test environments.
- The Python TLS stack does not mimic a browser's TLS fingerprint. For
  stricter traffic blending, run nginx with the stream module in front of
  Alice and have Bob connect through it — see
  [Production deployment with nginx](#production-deployment-with-nginx).
  This gives a standard nginx/OpenSSL fingerprint.

---

## Run tests

```bash
python3 -m unittest discover -s tests -v
```

Tests generate short-lived certificates locally; no network access required.

---

## Licensing

ABRelay is licensed under the **GNU Affero General Public License v3.0 only**
([LICENSE](LICENSE)). You may use, study, modify and share it. If you
distribute a modified version, or run one as a network service for others,
you must publish your version's source code under the same licence.
Questions about licensing: admin@dzotsoev.ru.

Copyright (C) 2026 Artur Dzottsoev. Contributions require accepting the
[CLA](CLA.md), see [CONTRIBUTING.md](CONTRIBUTING.md). Third-party notices:
[THIRD_PARTY.md](THIRD_PARTY.md).
