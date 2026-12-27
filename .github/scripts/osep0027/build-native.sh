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
# Called only by the disposable, SHA-checked integration harness.
set -euo pipefail
cd "${FSB_DIR:?}"
test "$(git rev-parse HEAD)" = "$FSB"
mkdir -p .build/linux-amd64
CGO_ENABLED=0 go build -mod=readonly -trimpath -o .build/linux-amd64/     ./cmd/controller ./cmd/janitor ./cmd/fastlet ./cmd/fastlet-proxy ./cmd/firecracker-runtime     ./cmd/fsb-guest-control ./cmd/sandbox-init ./cmd/sandboxtemplate-builder

# Use the native runtime and original Firecracker assets. The template
# builder gets only the verified envd image, with no registry credentials.
cp "$LAB_ROOT/guest.tar" guest.tar
for component in controller fastlet fastlet-proxy janitor firecracker-runtime sandboxtemplate-builder; do
    file="build/Dockerfile.$component"
    recipe="$LAB_ROOT/$component.Dockerfile"
    # Reuse the host builds for both guest binaries and the fastlet. Do
    # not build the unused OverlayBD/OCI toolchain for native snapshots.
    awk '
        /^FROM .* AS (fastlet-build|builder-build)$/ { skip = 1 }
        /^FROM ubuntu:/ { skip = 0 }
        skip || /^FROM .* AS oci-tools$/ || /^COPY --from=oci-tools / { next }
        { sub(/^COPY --from=(fastlet-build|builder-build) \/out\//, "COPY .build/linux-amd64/"); print }
    ' "$file" > "$recipe"
    if [[ "$component" == sandboxtemplate-builder ]]; then
        printf '\nCOPY guest.tar /opt/guest.tar\nENV SANDBOX_TEMPLATE_IMAGE_TAR=/opt/guest.tar\n' >>"$recipe"
    fi
    docker build --quiet -t "opensandbox/fsb-$component:dev" -f "$recipe" .
done
