#!/usr/bin/env python3
# Copyright 2026 The OpenSandbox Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Prepare the pinned official Linux/amd64 envd without starting it."""
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

URL = 'https://storage.googleapis.com/e2b-artifact-binaries/envd/v0.8.0/envd'
SHA256 = '752cfbc7ba66649ec1bffdc9b59529dd3527e7d3899c69351e05bd21dfc0dbf0'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def interrupted(signum, frame):
    raise InterruptedError('installation interrupted')


def main():
    if len(sys.argv) != 2 or sys.argv[1] in ('-h', '--help'):
        print('Usage: python3 install-envd.py DESTINATION (explicit file path)')
        return 0 if len(sys.argv) == 2 else 2
    destination = Path(os.path.abspath(sys.argv[1]))
    if destination.is_symlink() or (destination.exists() and not destination.is_file()):
        raise ValueError('destination must be a regular file, not a symlink or directory')
    if destination.is_file() and digest(destination) == SHA256:
        destination.chmod(0o755)
        print('Reused verified envd 0.8.0')
        return 0
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    # Parent must exist; keep temporary data on the destination filesystem.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(prefix='.envd-', dir=destination.parent, delete=False) as stream:
            temporary = Path(stream.name)
        subprocess.run(['curl', '--disable', '--fail', '--silent', '--show-error',
                        '--proto', '=https', '--proto-redir', '=https',
                        '--connect-timeout', '15', '--max-time', '300',
                        '--output', str(temporary), URL], check=True)
        # No --location: redirects cannot change the expected source.
        if digest(temporary) != SHA256:
            raise ValueError('envd SHA-256 mismatch')
        temporary.chmod(0o755)
        os.replace(temporary, destination)
        print('Installed verified envd 0.8.0 (Linux/amd64)')
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f'envd installation failed: {error}', file=sys.stderr)
        sys.exit(1)
