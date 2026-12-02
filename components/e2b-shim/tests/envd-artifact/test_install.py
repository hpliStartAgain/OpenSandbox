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

"""Offline failure tests; curl is replaced only through the test subprocess PATH."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

INSTALLER = Path(__file__).with_name('install-envd.py')


class InstallerTests(unittest.TestCase):
    def test_failures_preserve_target_and_cleanup(self):
        for body in ('exit 22', 'echo fake > "${14}"', 'kill -TERM "$PPID"; exit 1'):
            for existing in (False, True):
                with self.subTest(body=body, existing=existing), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    curl = root / 'curl'
                    curl.write_text('#!/bin/sh\n' + body + '\n')
                    curl.chmod(0o755)
                    target = root / 'envd'
                    if existing:
                        target.write_bytes(b'previous')
                    result = subprocess.run([sys.executable, str(INSTALLER), str(target)],
                                            env={**os.environ, 'PATH': str(root)}, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(target.read_bytes() if target.exists() else None,
                                     b'previous' if existing else None)
                    self.assertEqual(list(root.glob('.envd-*')), [])


if __name__ == '__main__':
    unittest.main()
