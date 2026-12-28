import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from forensic_engine import analyze_bytes, detect_format


class TestForensicEngine(unittest.TestCase):
    def test_valid_png_with_text_chunk(self):
        # Minimal PNG signature + IHDR + tEXt + IEND
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = b"\x00\x00\x00\x0dIHDR" + b"\x00" * 13 + b"\x00\x00\x00\x00"
        text = b"\x00\x00\x00\x05tEXt" + b"a=123" + b"\x00\x00\x00\x00"
        iend = b"\x00\x00\x00\x00IEND\xaeB`\x82"
        report = analyze_bytes(sig + ihdr + text + iend, "sample.png")
        self.assertEqual(report.detected_format, "png")
        self.assertEqual(report.risk_level, "low")
        codes = {f.code for f in report.findings}
        self.assertIn("PNG_TEXT_METADATA", codes)

    def test_extension_mismatch_is_elevated(self):
        report = analyze_bytes(b"%PDF-1.7 test", "photo.jpg")
        self.assertEqual(report.detected_format, "pdf")
        self.assertEqual(report.risk_level, "elevated")
        self.assertTrue(any(f.code == "EXTENSION_MISMATCH" for f in report.findings))

    def test_jpeg_trailing_bytes_flagged(self):
        data = b"\xff\xd8\xff\xe0" + b"\x00" * 10 + b"\xff\xd9HIDDEN"
        report = analyze_bytes(data, "img.jpg")
        self.assertEqual(report.risk_level, "moderate")
        self.assertTrue(any(f.code == "JPEG_TRAILING_BYTES" for f in report.findings))
        self.assertTrue(any(f.code == "METADATA_NO_EXIF" for f in report.findings))

    def test_json_serialization_and_sha256(self):
        report = analyze_bytes(b"GIF89a\x01\x00\x01\x00", "anim.gif")
        d = report.to_dict()
        self.assertEqual(len(d["sha256"]), 64)
        self.assertTrue(json.dumps(d))

    def test_oversized_file_rejected(self):
        with self.assertRaises(ValueError):
            analyze_bytes(b"x" * 100, "big.bin", max_bytes=10)

    def test_unknown_format(self):
        self.assertEqual(detect_format(b"hello world"), "unknown")


if __name__ == "__main__":
    unittest.main()
