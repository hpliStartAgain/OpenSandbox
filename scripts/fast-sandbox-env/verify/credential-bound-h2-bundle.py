# Copyright 2026 The OpenSandbox Authors
# SPDX-License-Identifier: Apache-2.0
"""Write the verify client's offline zipapp on stdout inside the fixture image."""

import sys
import zipfile
from importlib.metadata import distribution
from pathlib import Path


def main():
    with zipfile.ZipFile(sys.stdout.buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(Path(__file__).with_name("credential-bound-client.py"), "__main__.py")
        for name in ("h2", "hpack", "hyperframe"):
            package = distribution(name)
            for source in package.files:
                if (source.parts[0] == name and source.suffix == ".py") or source.name == "LICENSE":
                    archive.write(package.locate_file(source), source)


if __name__ == "__main__":
    main()
