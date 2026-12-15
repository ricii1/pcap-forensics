import unittest

from pcaptools.inspect import (
    describe_stream,
    detect_signature,
    format_profile,
    preview_text,
    shannon_entropy,
)


class InspectTest(unittest.TestCase):
    def test_shannon_entropy(self):
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"A" * 128), 0.0)
        uniform = bytes(range(256))
        self.assertAlmostEqual(shannon_entropy(uniform), 8.0, places=5)

    def test_detect_signatures(self):
        self.assertEqual(detect_signature(b"GET /index.html HTTP/1.1\r\n"), "HTTP")
        self.assertEqual(detect_signature(b"HTTP/1.1 200 OK\r\n"), "HTTP")
        self.assertEqual(detect_signature(b"\x16\x03\x01\x00\xa5rest"), "TLS")
        self.assertEqual(detect_signature(b"SSH-2.0-OpenSSH_8.9\r\n"), "SSH")
        self.assertEqual(detect_signature(b"\x00\x00\x00\x45\xfeSMB\x00"), "SMB")
        self.assertEqual(detect_signature(b"PK\x03\x04zipdata"), "ZIP")
        self.assertEqual(detect_signature(b"\x1f\x8b\x08\x00gzip"), "GZIP")
        self.assertEqual(detect_signature(b"\xff\xd8\xff\xe0jpeg"), "JPEG")
        self.assertEqual(detect_signature(b"\x89PNG\r\n\x1a\npng"), "PNG")
        self.assertEqual(detect_signature(b"%PDF-1.7\n"), "PDF")
        self.assertEqual(detect_signature(b"\x7fELF\x02\x01"), "ELF")
        self.assertEqual(detect_signature(b"MZ" + b"\x00" * 60 + b"PE\x00\x00"), "PE")
        self.assertIsNone(detect_signature(b"MZhello world"))
        self.assertIsNone(detect_signature(b"USER admin\r\n"))

    def test_describe_and_format_plaintext_http(self):
        profile = describe_stream(b"GET /secret.docx HTTP/1.1\r\nHost: example.com\r\n")
        self.assertEqual(profile.signature, "HTTP")
        self.assertFalse(profile.high_entropy)
        self.assertEqual(profile.preview, "GET /secret.docx HTTP/1.1")
        self.assertEqual(format_profile(profile), '[HTTP] "GET /secret.docx HTTP/1.1"')

    def test_describe_and_format_tls_high_entropy(self):
        tls_payload = b"\x16\x03\x03\x01\x00" + bytes(range(256))
        profile = describe_stream(tls_payload)
        self.assertEqual(profile.signature, "TLS")
        self.assertTrue(profile.high_entropy)
        self.assertIsNone(profile.preview)
        rendered = format_profile(profile)
        self.assertIn("TLS", rendered)
        self.assertIn("high-entropy", rendered)

    def test_preview_truncates_long_text(self):
        long_text = b"A" * 80
        preview = preview_text(long_text, max_chars=20)
        self.assertEqual(len(preview), 20)
        self.assertTrue(preview.endswith("..."))


if __name__ == "__main__":
    unittest.main()
