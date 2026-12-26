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
set -euEo pipefail
if [[ "$-" == *x* || "${SHELLOPTS:-}" == *xtrace* ]]; then
	printf '%s\n' 'E2B verification refuses shell tracing' >&2
	exit 2
fi
if [[ "${E2B_COMPAT_VERIFY:-0}" != 1 ]]; then
	printf '%s\n' 'NOT_RUN: E2B real-backend verification is disabled (E2B_COMPAT_VERIFY=1 required)' >&2
	exit 2
fi
exec "${E10_PYTHON:-python3}" -IB "$(dirname "${BASH_SOURCE[0]}")/e2b-compat.py" "$@"
