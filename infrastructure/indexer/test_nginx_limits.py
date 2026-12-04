#!/usr/bin/env python3
"""Static safety checks for the production indexer edge configuration."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parent
LOCATION = (ROOT / "nginx-location.conf").read_text(encoding="utf-8")
INSTALLER = (ROOT / "install-production.sh").read_text(encoding="utf-8")


class NginxEdgeLimitTests(unittest.TestCase):
    def test_request_rate_is_bounded(self):
        self.assertIn(
            "limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;",
            INSTALLER,
        )
        self.assertIn("limit_req zone=api burst=20 nodelay;", LOCATION)

    def test_per_client_connections_are_bounded(self):
        self.assertIn(
            "limit_conn_zone $binary_remote_addr zone=indexer_conn:10m;",
            INSTALLER,
        )
        self.assertIn("limit_conn indexer_conn 20;", LOCATION)

    def test_request_body_and_timeout_are_bounded(self):
        self.assertIn("client_max_body_size 1k;", LOCATION)
        self.assertIn("client_body_timeout 5s;", LOCATION)

    def test_backend_remains_loopback_only(self):
        self.assertIn("proxy_pass http://127.0.0.1:48400/;", LOCATION)


if __name__ == "__main__":
    unittest.main()
