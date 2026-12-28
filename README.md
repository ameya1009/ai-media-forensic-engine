# AI Media Forensic Engine

Deterministic, provenance-first media integrity & forensic triage engine (benchmarked against the modular gateway architecture of **DeepSafe** and **DocForensics**).

> **Honest Scope Notice:** This repository implements **deterministic classical forensic checks** (magic-byte/polyglot verification, SHA-256 provenance, JPEG EOI & PNG IEND trailing-byte detection, EXIF/text metadata presence). It does **not** claim deepfake accuracy from untrained or fabricated neural scores. See [docs/LIMITATIONS.md](./docs/LIMITATIONS.md).

## Quickstart & Tests
```bash
python -m unittest discover -s tests -v
```

> **Live Deployment:** [https://ai-media-forensic-engine.vercel.app](https://ai-media-forensic-engine.vercel.app)

