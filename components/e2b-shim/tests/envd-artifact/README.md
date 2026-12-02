# Prepare envd for development

Requires Python 3.11+ and curl. Create a local destination directory outside the repository, then run from the repository root:

```bash
python3 components/e2b-shim/tests/envd-artifact/install-envd.py /absolute/local/directory/envd
python3 components/e2b-shim/tests/envd-artifact/test_install.py
```

The destination is an explicit file path whose parent must exist. The installer downloads only `https://storage.googleapis.com/e2b-artifact-binaries/envd/v0.8.0/envd`, verifies SHA-256 `752cfbc7ba66649ec1bffdc9b59529dd3527e7d3899c69351e05bd21dfc0dbf0`, and atomically installs mode `0755`. A matching file is reused without downloading. Transfer failure, checksum mismatch, SIGINT, or SIGTERM cleans temporary data and preserves an existing destination. Symlink and directory destinations are rejected. Concurrent modification of the destination directory is outside this development tool's scope.

The artifact is Linux/x86-64; preparation on macOS does not make it executable there. Use it later in an isolated Linux/amd64 environment. This command starts no daemon and provides no SDK forwarding or KVM validation. Keep binaries and caches outside the repository.

The source is the official [runtime release procedure at f32ee8a2a50052f32e3632ceb451111a98dd5104](https://github.com/e2b-dev/infra/blob/f32ee8a2a50052f32e3632ceb451111a98dd5104/docs/RELEASING.md). The runtime release label `2026.30`, package version `envd 0.8.0`, and a locally built KVM binary are separate identities; the pinned digest applies only to the official envd download.
