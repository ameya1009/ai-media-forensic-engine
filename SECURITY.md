# Security Policy
- Report issues privately to `ameyakshirsagar02@gmail.com`.
- Hard 50 MB size cap prevents memory-exhaustion DoS on untrusted uploads.
- Uses `os.path.basename` on filenames to prevent path traversal in reports.
- Container runs as non-root `appuser`.
