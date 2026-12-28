# Architecture

```mermaid
flowchart LR
    Input["Uploaded Media Bytes / Path"] --> Size["Size Guard (50 MB cap)"]
    Size --> Hash["SHA-256 Provenance Hash"]
    Size --> Magic["Magic-Byte Detector vs Declared Extension"]
    Magic --> JPEG["JPEG EOI / EXIF Check"]
    Magic --> PNG["PNG Chunk & IEND Check"]
    JPEG --> Agg["Deterministic Risk Rubric (low / moderate / elevated)"]
    PNG --> Agg
    Hash --> Report["ForensicReport JSON"]
    Agg --> Report
```

## Pluggable Detector Roadmap
Future ML detectors (e.g., frequency-domain CNN or audio anti-spoof models) can be plugged in behind the same `Finding` + `ForensicReport` contract without changing the API or provenance schema.
