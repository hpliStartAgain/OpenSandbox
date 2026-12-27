#!/usr/bin/env bash
# Copyright 2026 The OpenSandbox Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
set -euo pipefail
umask 077
cd "${LAB_ROOT:?}"
# Export selected paths by immutable SHA. No repository hooks, submodules,
# branches, pull request inputs or credentials are needed.
git init -q --bare objects.git
objects() { git --git-dir=objects.git "$@"; }
objects fetch -q --depth=1 --no-tags https://github.com/hpliStartAgain/OpenSandbox.git     "$STACK" "$SHIM" "$TEMPLATE" "$RUNNER_REV" "$EVIDENCE" "$INSTALLER"
objects fetch -q --depth=1 --no-tags https://github.com/jianpingpei/OpenSandbox.git "$SERVER"
extract() {
    local rev="$1" output="$2"
    shift 2
    test "$(objects rev-parse "$rev^{commit}")" = "$rev"
    mkdir -p "$output"
    objects archive "$rev" -- "$@" | tar -xf - -C "$output"
}

extract "$STACK" stack . ':!server'
extract "$SERVER" stack server
extract "$SHIM" shim components/e2b-shim components/internal
extract "$TEMPLATE" checks scripts/fast-sandbox-env/envd-only.py
extract "$RUNNER_REV" checks scripts/fast-sandbox-env/verify/{e2b-compat.py,e2b-compat.sh}
extract "$EVIDENCE" checks scripts/fast-sandbox-env/verify/e2b_evidence.py
extract "$INSTALLER" checks .github/scripts/e2b-gate1a-{prepare.py,requirements.lock,wheels.json}
grep -Fxq "commit: $FSB" stack/manifests/third-party/fast-sandbox.commit
grep -Fxq 'repo: https://github.com/opensandbox-group/fast-sandbox.git' stack/manifests/third-party/fast-sandbox.commit
test "$(go env GOVERSION)" = go1.26.11
CGO_ENABLED=0 go build -C shim/components/e2b-shim -mod=readonly -trimpath -buildvcs=false     -o "$LAB_ROOT/e2b-lab" ./tests/gate1a
python -IB -m pip --isolated download --no-cache-dir --no-deps --only-binary=:all: --require-hashes     -r checks/.github/scripts/e2b-gate1a-requirements.lock -d wheels
