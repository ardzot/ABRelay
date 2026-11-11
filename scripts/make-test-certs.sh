#!/bin/sh
# Copyright (C) 2026 Artur Dzottsoev
# SPDX-License-Identifier: AGPL-3.0-only
# Generate short-lived certificates for the test suite only.
# Never use these in production. Usage: make-test-certs.sh <output-dir>
set -eu
out=${1:?Usage: make-test-certs.sh <output-dir>}
mkdir -p "$out"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj "/CN=abrelay-test-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$out/ca.key" -out "$out/ca.crt"

for name in alice bob eve; do
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$name" \
        -keyout "$out/$name.key" -out "$out/$name.csr"
    if [ "$name" = "alice" ]; then
        printf 'subjectAltName=DNS:alice.local,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
            > "$out/$name.ext"
    else
        printf 'extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$out/$name.ext"
    fi
    openssl x509 -req -days 1 \
        -in "$out/$name.csr" \
        -CA "$out/ca.crt" -CAkey "$out/ca.key" -CAcreateserial \
        -extfile "$out/$name.ext" \
        -out "$out/$name.crt"
    rm -f "$out/$name.csr" "$out/$name.ext"
done

chmod 600 "$out"/*.key
echo "Created short-lived test certificates in $out (never use in production)."
