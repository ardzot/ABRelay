#!/bin/sh
# Copyright (C) 2026 Artur Dzottsoev
# SPDX-License-Identifier: AGPL-3.0-only
# Generate a private CA, an Alice server certificate, and a Bob client
# certificate. Run this on the controlling machine; the CA key never leaves.
#
# Usage: bash scripts/make-ca.sh <output-dir>
#
# If <output-dir> already holds ca.crt and ca.key, the CA is kept and only the
# Alice test and Bob certificates are issued again.
#
# Outputs:
#   <dir>/ca.crt          private CA certificate (copy to both servers)
#   <dir>/ca.key          private CA key        (keep only on this machine)
#   <dir>/alice.crt/.key  for local testing only (production uses Let's Encrypt)
#   <dir>/bob.crt/.key    Bob's client certificate (copy to Bob)
set -eu

out=${1:?Usage: make-ca.sh <output-dir>}
mkdir -p "$out"

days_ca=3650
days_leaf=825

if [ -f "$out/ca.key" ] && [ -f "$out/ca.crt" ]; then
    # Re-run (e.g. to rotate Bob's certificate): keep the existing CA so the
    # servers' ca.crt stays valid.
    echo "Reusing existing CA in $out"
else
    echo "Generating CA..."
    openssl req -x509 -newkey rsa:4096 -nodes \
        -keyout "$out/ca.key" \
        -out    "$out/ca.crt" \
        -days   "$days_ca" \
        -subj   "/CN=abrelay-ca" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

echo "Generating Alice certificate (for local testing)..."
openssl req -newkey rsa:2048 -nodes \
    -keyout "$out/alice.key" \
    -out    "$out/alice.csr" \
    -subj   "/CN=alice.local"
printf 'subjectAltName=DNS:alice.local,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
    > "$out/alice.ext"
openssl x509 -req -days "$days_leaf" \
    -in     "$out/alice.csr" \
    -CA     "$out/ca.crt" \
    -CAkey  "$out/ca.key" \
    -CAcreateserial \
    -extfile "$out/alice.ext" \
    -out    "$out/alice.crt"
rm -f "$out/alice.csr" "$out/alice.ext"

echo "Generating Bob certificate..."
openssl req -newkey rsa:2048 -nodes \
    -keyout "$out/bob.key" \
    -out    "$out/bob.csr" \
    -subj   "/CN=bob"
printf 'extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$out/bob.ext"
openssl x509 -req -days "$days_leaf" \
    -in      "$out/bob.csr" \
    -CA      "$out/ca.crt" \
    -CAkey   "$out/ca.key" \
    -CAcreateserial \
    -extfile "$out/bob.ext" \
    -out     "$out/bob.crt"
rm -f "$out/bob.csr" "$out/bob.ext"

chmod 600 "$out"/*.key

echo ""
echo "Done. Files in $out:"
echo "  ca.crt       — copy to both servers (public, safe to share)"
echo "  ca.key       — keep here only, never upload"
echo "  bob.crt/key  — copy to Bob server"
echo "  alice.crt/key — for local test only; production uses Let's Encrypt"
