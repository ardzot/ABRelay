# Agent deployment guide

This file is for AI agents deploying ABRelay on behalf of a user. Read it
before touching any file or running any command.

---

## Deployment variants

Ask the user which variant they want BEFORE starting Phase 0:

**A. nginx stream** (recommended for production): nginx terminates TLS on
:443 and verifies Bob's client certificate; relay.py runs with `"tls": false`
on loopback (`configs/alice.nginx.json`). Clients and visitors see a standard
nginx/OpenSSL server; anything that is not an authenticated proxy request is
answered by a real nginx site (`"nginx_fallback"`). Needs nginx with the
stream module (`libnginx-mod-stream` on Debian/Ubuntu). README section
"Production deployment with nginx".

**B. Standalone**: relay.py binds :443 directly (`configs/alice.example.json`).
Single Python file, no other software. Fine for testing or a quick start; can
be migrated to A later without touching Bob or clients.

Independently of A/B, Bob can use the optional **shim** (`shim/README.md`):
a small Go binary that does Bob's TLS with a common browser profile, so Bob's
connection does not reveal the software it runs. Ask whether to add it; it
needs Go on the controlling machine to build.

If the user is unsure, recommend **A without the shim**.

---

## Ground rules

- Ask ALL questions in a phase before running any commands. Never interrupt
  mid-way to ask a follow-up.
- After every phase, run the listed verification command and confirm it passes
  before moving to the next phase. If it fails, stop and show the user the
  error output — do not guess a fix and continue silently.
- Never print secret values (passwords, private keys) in your response.
  Reference them by variable name only.
- Never commit, push, or transmit certificate private keys or the
  `relay.env` file.
- Do not modify `relay.py` unless the user explicitly asks. Configuration
  only.

---

## Phase 0 — Ask the user

Ask everything at once. Do not proceed until all answers are provided.

```
1. Alice server: IP address or hostname?
2. Bob server: IP address or hostname?
3. Domain that points to Alice (verify: `dig +short <DOMAIN>` should return Alice's IP)?
4. Email address for Let's Encrypt expiry notices?
5. Proxy username?
6. Proxy password? (or: shall I generate one?)
7. Deployment variant: nginx stream or standalone? Add the Bob shim? (recommend nginx stream, no shim)
8. SSH access method for both servers: key-based (which key path?) or agent forwarding?
9. OS on each server? (Debian/Ubuntu recommended; other distros need manual certbot/nginx install)
10. Proxy protocols: HTTPS CONNECT and SOCKS5 (default), or CONNECT only?
```

If the user asks you to generate the proxy password, run:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(24))"
```

Show the output to the user exactly once and remind them to save it. Do not
store it in any file you create.

---

## Phase 1 — Controlling machine setup

```bash
bash scripts/make-ca.sh ./certs
python3 scripts/make-params.py > my-params.json
```

Show the user `my-params.json` and confirm they are happy with the values
before proceeding. Explain that `ws_path` and the limits block must be
identical in both configs.

Build configs by copying the examples and substituting all `<PLACEHOLDER>`
values using the user's answers:

- Alice: `configs/alice.nginx.json` (variant A) or `configs/alice.example.json` (B).
  Set `"connect_only": true` only if the user chose CONNECT only.
- Bob: `configs/bob.example.json`, or `configs/bob.shim.json` with the shim.

Remove the `_comment` key if you like; it is ignored. Verify:

```bash
python3 -c "import relay; relay.Config.load('alice.json'); print('alice ok')"
python3 -c "import relay; relay.Config.load('bob.json');  print('bob ok')"
```

Both must print `ok`. Do not proceed if either fails.

---

## Phase 2 — Install Alice

Variant A: run each command in README.md "Phase 2-N — Install Alice with
nginx" in order. Variant B: README.md "Phase 2" in order. After the final step, run:

```bash
ssh root@<ALICE_HOST> "systemctl is-active abrelay@alice"
```

Expected output: `active`. If not active, run:

```bash
ssh root@<ALICE_HOST> "journalctl -u abrelay@alice -n 40 --no-pager"
```

Show the last 40 lines to the user and stop.

---

## Phase 3 — Install Bob

Run each command in README.md Phase 3 in order. With the shim, build and
install it as in `shim/README.md` (use `configs/bob.shim.json`). After the
final step, run:

```bash
ssh root@<BOB_HOST> "systemctl is-active abrelay@bob && journalctl -u abrelay@bob -n 20 --no-pager"
```

Expected: `active` and no `session ended` lines (a healthy Bob is quiet at
the default log level). If not, show the journal and stop.

---

## Phase 4 — Verify

```bash
curl --proxy https://<PROXY_USER>:<PROXY_PASS>@<DOMAIN>:443 https://api.ipify.org
```

The result must equal Bob's public IP. Confirm with the user.

Variant A only: confirm that probes reach the site, not the relay:

```bash
curl -sI https://<DOMAIN>/ | head -1        # HTTP/1.1 200 OK
curl -sI https://<DOMAIN>/nope | head -1    # HTTP/1.1 404 Not Found
```

---

## Phase 5 — Site (optional)

Ask the user the following questions all at once before writing any code.
If the user says they do not want a site, skip to the end.

```
1. What is this service called? (shown as the page title and heading)
2. One sentence: what does it offer to users?
   (Examples: "private file vault", "document archive", "media library")
3. What language(s) should the site be in?
   (If multiple, list them: en, ru, de, etc.)
4. Style preference: dark or light background? Minimal or content-rich?
   Any specific colours?
5. Do you have a logo or icon to use, or should I leave a placeholder?
```

Based on the answers, generate `static/index.html`:

- A login form (username + password fields, submit button) as the main UI.
  The form POSTs to `/login`.
- Brief description of the service above the form.
- Correct `<html lang="...">` for the primary language.
- If multiple languages: a small language switcher at the top; each language
  gets its own `static/<lang>/index.html`; the switcher links between them.
  Set `<html lang>` correctly per page. Use `dir="rtl"` for Arabic, Farsi,
  Hebrew.
- Mobile-friendly layout, works without JavaScript.
- Error state shown via `?error=1` query parameter (no JS required for this).
- Do not add any explanatory comment in the HTML about whether the form is
  functional. Write it as a real login form.

The site is static. Point the form at a path that does not exist (for example
`action="/login"`): with variant A nginx answers the POST with its own
`405`, with variant B relay.py answers `404`. Do not add a backend, a login
handler or any code to `relay.py`; if the user wants a working login, tell
them that is a separate web application behind nginx and stop.

Deploy the site:

```bash
scp -r static/. root@<ALICE_HOST>:/opt/abrelay/static/
ssh root@<ALICE_HOST> "chown -R root:abrelay /opt/abrelay/static"
```

Variant A: nginx serves `/opt/abrelay/static` already (`nginx/abrelay-site.conf`);
nothing to restart. Variant B: set `"static_root": "/opt/abrelay/static"` in
`alice.json` and restart Alice:

```bash
scp alice.json root@<ALICE_HOST>:/etc/abrelay/alice.json
ssh root@<ALICE_HOST> "systemctl restart abrelay@alice"
```

Verify the site is reachable:

```bash
curl -s https://<DOMAIN>/ | grep -i '<title'
```

---

## Done

Summarise for the user:

- Proxy endpoint and credentials (username only; remind them where the
  password is stored).
- Bob's exit IP (shown in Phase 4 output).
- Whether a site was deployed and its URL.
- Any manual steps remaining (DNS, firewall rules, etc.).
