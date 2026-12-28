"""Zero-dependency HTTP API server for AI Media Forensic Engine (zero-retention RAM only)."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from .analyzer import analyze_bytes

MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB


class ForensicHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok", "service": "ai-media-forensic-engine"})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/v1/analyze":
            self._send_json(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return
        if length <= 0 or length > MAX_UPLOAD_BYTES:
            self._send_json(413 if length > MAX_UPLOAD_BYTES else 400, {"error": "invalid_payload_size"})
            return
        data = self.rfile.read(length)
        filename = os.path.basename(self.headers.get("X-Filename", "upload.bin"))
        try:
            report = analyze_bytes(data, filename, max_bytes=MAX_UPLOAD_BYTES)
        except ValueError as exc:
            self._send_json(413, {"error": str(exc)})
            return
        self._send_json(200, report.to_dict())


def create_server(host: str = "0.0.0.0", port: int = 8080) -> HTTPServer:
    return HTTPServer((host, port), ForensicHandler)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"ai-media-forensic-engine listening on :{port}")
    create_server(port=port).serve_forever()
