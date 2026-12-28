"""Zero-dependency HTTP API server for AI Media Forensic Engine (zero-retention RAM only)."""

from __future__ import annotations

import hmac
import json
import os
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

from .analyzer import analyze_bytes

MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB


def _configured_api_keys() -> list[str]:
    raw = os.environ.get("API_KEYS", "")
    return [k.strip() for k in raw.split(",") if k.strip()]


def _is_authorized(provided: str | None) -> bool:
    keys = _configured_api_keys()
    if not keys:
        return True
    if not provided:
        return False
    return any(hmac.compare_digest(provided, expected) for expected in keys)


class ForensicHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict, request_id: str | None = None) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Request-Id", request_id or str(uuid.uuid4()))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/healthz"):
            self._send_json(200, {"status": "ok", "service": "ai-media-forensic-engine"})
            return
        if path == "/readyz":
            self._send_json(
                200,
                {
                    "status": "ready",
                    "service": "ai-media-forensic-engine",
                    "auth_enabled": bool(_configured_api_keys()),
                    "max_upload_bytes": MAX_UPLOAD_BYTES,
                },
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        req_id = str(uuid.uuid4())
        path = self.path.split("?", 1)[0]
        if path != "/api/v1/analyze":
            self._send_json(404, {"error": "not_found"}, req_id)
            return
        if not _is_authorized(self.headers.get("X-API-Key")):
            self._send_json(401, {"error": "unauthorized"}, req_id)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"}, req_id)
            return
        if length <= 0 or length > MAX_UPLOAD_BYTES:
            self._send_json(413 if length > MAX_UPLOAD_BYTES else 400, {"error": "invalid_payload_size"}, req_id)
            return
        data = self.rfile.read(length)
        filename = os.path.basename(self.headers.get("X-Filename", "upload.bin"))
        try:
            report = analyze_bytes(data, filename, max_bytes=MAX_UPLOAD_BYTES)
        except ValueError as exc:
            self._send_json(413, {"error": str(exc)}, req_id)
            return
        self._send_json(200, report.to_dict(), req_id)


def create_server(host: str = "0.0.0.0", port: int = 8080) -> HTTPServer:
    return HTTPServer((host, port), ForensicHandler)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"ai-media-forensic-engine listening on :{port}")
    create_server(port=port).serve_forever()
