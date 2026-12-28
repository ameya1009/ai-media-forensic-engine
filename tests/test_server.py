import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from forensic_engine.server import create_server


class TestForensicServer(unittest.TestCase):
    def setUp(self):
        self.server = create_server("127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        # Bypass HTTP(S)_PROXY env vars so loopback tests always hit the local server directly.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_healthz(self):
        with self.opener.open(f"http://127.0.0.1:{self.port}/healthz") as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(json.loads(resp.read())["status"], "ok")

    def test_analyze_extension_mismatch(self):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/v1/analyze",
            data=b"%PDF-1.7 test",
            headers={"X-Filename": "photo.jpg", "Content-Type": "application/octet-stream"},
            method="POST",
        )
        with self.opener.open(req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertTrue(resp.headers.get("X-Request-Id"))
            body = json.loads(resp.read())
            self.assertEqual(body["risk_level"], "elevated")
            self.assertEqual(body["detected_format"], "pdf")

    def test_readyz_and_api_key_enforcement(self):
        import os

        with self.opener.open(f"http://127.0.0.1:{self.port}/readyz") as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
            self.assertEqual(json.loads(resp.read())["status"], "ready")

        prev = os.environ.get("API_KEYS")
        os.environ["API_KEYS"] = "secret-key-123"
        try:
            bad_req = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/v1/analyze",
                data=b"%PDF-1.7 test",
                headers={"X-Filename": "a.pdf"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                self.opener.open(bad_req)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            good_req = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/v1/analyze",
                data=b"%PDF-1.7 test",
                headers={"X-Filename": "a.pdf", "X-API-Key": "secret-key-123"},
                method="POST",
            )
            with self.opener.open(good_req) as resp:
                self.assertEqual(resp.status, 200)
        finally:
            if prev is None:
                os.environ.pop("API_KEYS", None)
            else:
                os.environ["API_KEYS"] = prev


if __name__ == "__main__":
    unittest.main()
