#!/bin/sh
# Copyright 2026 The OpenSandbox Authors
# SPDX-License-Identifier: Apache-2.0

# A fresh process cannot rebuild this sandbox's in-memory Vault. Keep its
# network rules and require a new sandbox after the first egress process exits.
set -eu
(umask 077 && mkdir /var/lib/opensandbox-egress-startup/started) || {
    echo 'credential-bound egress requires a fresh sandbox' >&2
    exit 1
}
exec /opt/opensandbox-egress/egress
