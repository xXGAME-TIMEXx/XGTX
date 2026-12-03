import unittest
from unittest.mock import MagicMock, patch

from werkzeug.exceptions import BadGateway

from app import app as flask_app, call


class RPCResponseTests(unittest.TestCase):
    @patch("app.requests.Session")
    def test_accepts_response_at_limit(self, session_factory):
        body = b'{"status":"OK"}'
        session = session_factory.return_value.__enter__.return_value
        response = session.request.return_value.__enter__.return_value
        response.iter_content.return_value = [body[:4], body[4:]]
        with patch("app.MAX_RPC_RESPONSE_BYTES", len(body)):
            self.assertEqual(call("/get_info"), {"status": "OK"})
        session.request.assert_called_once_with(
            "GET", "http://127.0.0.1:48081/get_info", json=None,
            timeout=(2, 8), stream=True, allow_redirects=False,
        )
        session.request.return_value.__exit__.assert_called_once()

    @patch("app.requests.Session")
    def test_stops_reading_and_closes_oversized_response(self, session_factory):
        session = session_factory.return_value.__enter__.return_value
        response = session.request.return_value.__enter__.return_value
        read_past_limit = MagicMock()

        def chunks():
            yield b"1234"
            yield b"5678"
            read_past_limit()

        response.iter_content.return_value = chunks()
        with patch("app.MAX_RPC_RESPONSE_BYTES", 7), self.assertRaises(BadGateway):
            call("/json_rpc", {"method": "example"})
        read_past_limit.assert_not_called()
        session.request.return_value.__exit__.assert_called_once()

    @patch("app.requests.Session")
    def test_rejects_non_object_json(self, session_factory):
        session = session_factory.return_value.__enter__.return_value
        response = session.request.return_value.__enter__.return_value
        response.iter_content.return_value = [b"[]"]
        with self.assertRaises(BadGateway):
            call("/get_info")

    @patch("app.requests.Session")
    def test_rejects_non_object_result(self, session_factory):
        session = session_factory.return_value.__enter__.return_value
        response = session.request.return_value.__enter__.return_value
        response.iter_content.return_value = [b'{"result":[],"status":"OK"}']
        with self.assertRaises(BadGateway):
            call("/json_rpc", {"method": "example"})

    def test_rejects_oversized_search_before_rpc(self):
        with flask_app.test_client() as client:
            response = client.get("/search", query_string={"q": "a" * 65})
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Search value is too long", response.data)

    def test_security_headers_are_present_on_errors(self):
        with flask_app.test_client() as client:
            response = client.get("/search", query_string={"q": "invalid"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.headers["Cross-Origin-Opener-Policy"], "same-origin")
        self.assertIn("camera=()", response.headers["Permissions-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")
