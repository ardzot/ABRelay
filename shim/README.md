# abrelay-shim: metadata protection for Bob

Optional add-on for the private node (Bob). The Bob → Alice channel is always
encrypted and mutually authenticated (TLS 1.3 + mTLS), so its content is not
readable on the path. Its metadata is: Python's `ssl` sends a recognisable
OpenSSL ClientHello (JA3/JA4), which tells a passive observer what software
Bob runs and singles Bob's host out as a target. This small Go program does
Bob's TLS handshake with [uTLS](https://github.com/refraction-networking/utls)
(`HelloChrome_Auto`), a common browser profile, so the connection reveals
nothing about the software behind it. That minimises the risk of attacks aimed
at Bob.

Encryption and authentication are unchanged: the shim verifies Alice's server
certificate and presents Bob's client certificate, exactly as relay.py does.
The core works without it.

```
relay.py bob ("tls": false) --plain TCP--> 127.0.0.1:8443 abrelay-shim
    --TLS (Chrome hello, Bob's client cert)--> <ALICE_HOST>:443 nginx stream (Alice)
```

For each local connection the shim dials Alice and runs a uTLS handshake with
SNI `-sni`. It checks the server certificate against the system roots (or
`-ca`), sends Bob's client certificate, and then pipes bytes both ways. The
Chrome hello offers ALPN `h2,http/1.1`. nginx stream selects none, so Bob speaks
HTTP/1.1 WebSocket inside; if a server ever picks `h2` the shim drops the
connection.

| Client | JA4 |
|---|---|
| relay.py (Python 3.10 / OpenSSL 3.0) | `t13d181100_85036bcba153_d41ae481755e` |
| abrelay-shim (uTLS Chrome) | `t13d1516h2_8daaf6152771_d8a2da3f94cd` |

The JA3 hash changes on every connection, as in current Chrome (extension order
is shuffled).

The shim adds little CPU. In tests, throughput was the same as direct TLS or
better; the limit is relay.py itself.

## Build

```bash
cd shim
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o abrelay-shim .
```

## Install on Bob

```bash
scp shim/abrelay-shim root@<BOB_HOST>:/opt/abrelay/bin/abrelay-shim
scp shim/abrelay-shim.service root@<BOB_HOST>:/etc/systemd/system/
ssh root@<BOB_HOST> "mkdir -p /etc/systemd/system/abrelay@bob.service.d"
scp shim/abrelay-bob-shim.conf root@<BOB_HOST>:/etc/systemd/system/abrelay@bob.service.d/shim.conf
ssh root@<BOB_HOST> "sed -i 's/<ALICE_HOST>/alice.ip.or.name/; s/<DOMAIN>/your.domain/' /etc/systemd/system/abrelay-shim.service"
```

Use `configs/bob.shim.json` for `/etc/abrelay/bob.json`. It sets `"alice": "127.0.0.1:8443"`,
`"tls": false` and `"ws_host": "<DOMAIN>"`, so the WebSocket Host header still
names the real domain. Then:

```bash
ssh root@<BOB_HOST> "systemctl daemon-reload && systemctl enable --now abrelay-shim && systemctl restart abrelay@bob"
```

To roll back, put the old `bob.json` (`"alice": "<DOMAIN>:443"`, no `tls`) back
and restart `abrelay@bob`.

Flags: `-listen -connect -sni -cert -key -ca -insecure -handshake-timeout -keepalive`.
