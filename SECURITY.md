# Security notes

## What is hardened by default

- **No root process.** The systemd unit runs as `abrelay` (system account, no
  login shell). `CapabilityBoundingSet` is restricted to `CAP_NET_BIND_SERVICE`
  only; all other capabilities are dropped.
- **Full systemd sandbox.** `ProtectSystem=strict`, `PrivateTmp`,
  `ProtectKernelTunables/Modules/Logs`, `ProtectControlGroups`,
  `LockPersonality`, `MemoryDenyWriteExecute`, `RestrictNamespaces`,
  `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`.
- **Exact CN check.** Bob's client certificate CN must equal the value of
  `bob_cn` in Alice's config (case-insensitive exact match). A cert whose CN
  merely contains the word will not pass.
- **Outbound ACL.** Bob blocks connections to loopback, private, link-local,
  multicast and reserved address space. All DNS answers are checked before
  the first connect() call.
- **No proxy fingerprinting on probes.** SOCKS5 is on by default and
  answers a greeting the way any SOCKS5 server does (`\x05\x02`, or
  `\x05\xff` if username/password is not offered). If that is too visible,
  set `"connect_only": true`: SOCKS5 probes then get a silent close (or the
  `nginx_fallback` site). CONNECT without credentials gets a silent close
  (no `407`). Full-URL HTTP proxy requests get `400 Bad Request`, the same
  response a plain web server would return.
- **Credentials out of config files.** The proxy password is read from an
  environment variable set by `relay.env` (mode 0640, owned `root:abrelay`,
  not committed).

## What is NOT hardened (operator responsibility)

**Rate limiting.** There is no per-IP connection rate limit in relay.py. Put
it in front of Alice. With the nginx stream variant, add to the `stream {}`
block of `nginx/nginx-stream.conf`:

```nginx
limit_conn_zone $binary_remote_addr zone=abrelay_conn:10m;
# and inside server {}:
limit_conn abrelay_conn 64;
```

In either variant a host firewall can cap new connections per source address:

```
nft add table inet abrelay
nft add chain inet abrelay input '{ type filter hook input priority 0; }'
nft add rule inet abrelay input tcp dport 443 ct state new meter abrelay_rl '{ ip saddr limit rate over 20/second burst 40 packets }' drop
```

**Egress firewall.** The Python ACL prevents Bob from connecting to reserved
address space, but it cannot prevent a compromised process from using raw
sockets or other syscalls. A host-level egress policy (nftables OUTPUT chain,
or a network namespace) adds a second layer.

**TLS fingerprint.** Python's `ssl` module uses OpenSSL's default TLS
ClientHello. This does not mimic a browser's JA4 fingerprint. For stricter
traffic blending, run nginx as a TLS-terminating frontend on Alice (see
`nginx/`). Bob's own ClientHello also identifies its software to a passive
observer; the optional `shim/` add-on protects that metadata by doing Bob's
TLS with a common browser profile.

**Secret rotation.** The proxy password and Bob's client certificate should be
rotated regularly. See the Maintenance section in README.md. There is no
automated rotation — set a calendar reminder.

**Certificate validation depth.** Alice validates that Bob's cert was signed by
the configured CA and that the CN matches. It does not pin the certificate's
serial number or fingerprint. If your CA is compromised, re-generate the CA
and all certs (see `scripts/make-ca.sh`) and update both servers.

**Thread exhaustion (DoS).** `max_threads` (default 256) limits total threads.
Under a targeted flood this can still cause connection queuing or latency. A
host firewall rate-limit on :443 is the primary mitigation; `max_threads` is a
second-layer backstop.

**Logging.** The default log level is `warning`, which logs reconnection events
but not individual connections or payloads. If you raise it to `info` or
`debug`, connection addresses and error messages will appear in the journal.
Review what is logged before forwarding journal output to external systems.
