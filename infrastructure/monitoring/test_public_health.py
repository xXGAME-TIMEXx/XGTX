import json
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from check_public_health import HTTPSRedirectHandler, check_indexer, check_site


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            body = json.dumps({"ok": True, "latest_height": 42}).encode()
            self.send_response(200)
        elif self.path == "/bad-health":
            body = json.dumps({"ok": True, "latest_height": True}).encode()
            self.send_response(200)
        elif self.path == "/empty":
            body = b""
            self.send_response(200)
        elif self.path == "/large":
            body = b"x" * (1024 * 1024 + 1)
            self.send_response(200)
        else:
            body = b"<html><title>Network Status | XGTX Chain</title>XGTX</html>"
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class PublicHealthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.worker = threading.Thread(target=cls.server.serve_forever)
        cls.worker.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.worker.join(timeout=5)
        cls.server.server_close()

    def test_accepts_valid_indexer_and_site(self):
        self.assertEqual(
            check_indexer(f"{self.base}/health", 2, allow_http=True),
            {"ok": True, "latest_height": 42},
        )
        self.assertEqual(check_site(f"{self.base}/", 2, allow_http=True)["ok"], True)
        self.assertEqual(
            check_site(f"{self.base}/", 2, allow_http=True, required_text="XGTX")["ok"],
            True,
        )
        self.assertEqual(
            check_site(
                f"{self.base}/",
                2,
                allow_http=True,
                required_text="Network Status | XGTX Chain",
            )["ok"],
            True,
        )

    def test_rejects_missing_page_marker(self):
        with self.assertRaisesRegex(RuntimeError, "required marker"):
            check_site(
                f"{self.base}/", 2, allow_http=True, required_text="NOT PRESENT"
            )

    def test_rejects_boolean_height(self):
        with self.assertRaises(RuntimeError):
            check_indexer(f"{self.base}/bad-health", 2, allow_http=True)

    def test_rejects_empty_and_oversized_responses(self):
        with self.assertRaises(RuntimeError):
            check_site(f"{self.base}/empty", 2, allow_http=True)
        with self.assertRaises(RuntimeError):
            check_site(f"{self.base}/large", 2, allow_http=True)

    def test_rejects_https_redirect_to_http(self):
        with self.assertRaisesRegex(RuntimeError, "redirects must use HTTPS"):
            HTTPSRedirectHandler().redirect_request(
                urllib.request.Request("https://example.com/health"),
                None,
                302,
                "Found",
                {},
                self.base,
            )

    def test_rejects_cross_origin_https_redirect(self):
        with self.assertRaisesRegex(RuntimeError, "original HTTPS origin"):
            HTTPSRedirectHandler().redirect_request(
                urllib.request.Request("https://example.com/health"),
                None,
                302,
                "Found",
                {},
                "https://other.example/health",
            )

    def test_rejects_urls_with_embedded_credentials(self):
        with self.assertRaisesRegex(ValueError, "no embedded credentials"):
            check_site("https://user:password@example.com/", 2)

    def test_public_checks_require_https(self):
        with self.assertRaises(ValueError):
            check_site(f"{self.base}/", 2)


if __name__ == "__main__":
    unittest.main()
