#!/bin/sh
# Copyright (C) 2026 Artur Dzottsoev
# SPDX-License-Identifier: AGPL-3.0-only
# certbot deploy hook for Alice. certbot keeps keys readable by root only, so
# copy the issued certificate to /etc/abrelay/certs where the abrelay user can
# read it, then make the TLS endpoint pick it up:
#   nginx variant: nginx reloads (it reads the copy too)
#   standalone:    abrelay@alice restarts (Bob reconnects within seconds)
#
# Install on Alice:
#   install -m 0755 scripts/certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/abrelay.sh
# certbot runs it after every renewal; pass it as --deploy-hook on the first
# issue as well.
set -eu

lineage=${RENEWED_LINEAGE:?run by certbot as a deploy hook}
install -d -m 0750 -o root -g abrelay /etc/abrelay/certs
install -m 0640 -o root -g abrelay "$lineage/fullchain.pem" /etc/abrelay/certs/alice.crt
install -m 0640 -o root -g abrelay "$lineage/privkey.pem"   /etc/abrelay/certs/alice.key

if systemctl is-active --quiet nginx; then
    systemctl reload nginx
elif systemctl is-active --quiet abrelay@alice; then
    systemctl restart abrelay@alice
fi
