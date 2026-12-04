import http.client
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
import unittest
from unittest.mock import MagicMock, patch
import sqlite3
from pathlib import Path

from xgtx_indexer import API, EXPECTED_CHAIN, Indexer, IndexerHTTPServer, MAX_SNAPSHOT_AGE_SECONDS, NATIVE_ID, fetch_json, poll, validate_state

TOKEN = "1" * 64
POOL = "2" * 64
ISSUER = "3" * 64


def state(height=100, tip="4" * 64, native="10000000000", token="2000000"):
    return {"chain": EXPECTED_CHAIN, "tip": tip, "height": height, "synchronized": True, "peers": 2,
            "lp_fee_bps": 25, "protocol_fee_bps": 5,
            "assets": [{"id": NATIVE_ID, "issuer": EXPECTED_CHAIN, "ticker": "XGTX", "decimals": 10, "supply": "10000000000"},
                       {"id": TOKEN, "issuer": ISSUER, "ticker": "TEST", "decimals": 6, "supply": "9000000"}],
            "pools": [{"id": POOL, "asset_a": NATIVE_ID, "asset_b": TOKEN,
                       "reserve_a": native, "reserve_b": token, "shares": "100"}]}


class IndexerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.indexer = Indexer(Path(self.temp.name) / "index.sqlite3")

    def tearDown(self):
        self.temp.cleanup()

    def test_health_requires_recent_poll_and_advancing_snapshot(self):
        self.indexer.record(state(), 1000)
        with patch("xgtx_indexer.time.time", return_value=1000):
            self.assertEqual(
                self.indexer.health(90),
                {
                    "ok": False,
                    "latest_height": 100,
                    "latest_snapshot_age_seconds": 0,
                },
            )

        self.indexer.last_successful_poll = 100
        with patch("xgtx_indexer.time.monotonic", return_value=190), patch(
            "xgtx_indexer.time.time", return_value=1000 + MAX_SNAPSHOT_AGE_SECONDS
        ):
            self.assertTrue(self.indexer.health(90)["ok"])

        with patch("xgtx_indexer.time.monotonic", return_value=190), patch(
            "xgtx_indexer.time.time", return_value=1001 + MAX_SNAPSHOT_AGE_SECONDS
        ):
            health = self.indexer.health(90)
        self.assertFalse(health["ok"])
        self.assertEqual(
            health["latest_snapshot_age_seconds"], MAX_SNAPSHOT_AGE_SECONDS + 1
        )

        with patch("xgtx_indexer.time.monotonic", return_value=191), patch(
            "xgtx_indexer.time.time", return_value=1000
        ):
            self.assertFalse(self.indexer.health(90)["ok"])

    def test_source_response_is_bounded_before_json_parsing(self):
        response = MagicMock()
        response.status = 200
        response.headers.get_content_type.return_value = "application/json"
        response.read.return_value = b"12345"
        with patch("xgtx_indexer.MAX_SOURCE_RESPONSE_BYTES", 4), patch(
            "xgtx_indexer.urllib.request.urlopen"
        ) as urlopen:
            urlopen.return_value.__enter__.return_value = response
            with self.assertRaisesRegex(RuntimeError, "response exceeded"):
                fetch_json("https://example.com")
        response.read.assert_called_once_with(5)

    def test_poll_log_redacts_exception_details(self):
        stop = MagicMock()
        stop.is_set.side_effect = [False, True]
        secret = "https://rpc-user:rpc-password@example.invalid/state"
        with patch("xgtx_indexer.fetch_json", side_effect=RuntimeError(secret)), patch(
            "builtins.print"
        ) as output:
            poll(self.indexer, secret, 30, stop)
        message = output.call_args.args[0]
        self.assertEqual(message, "indexer poll failed: RuntimeError")
        self.assertNotIn("rpc-password", message)
        self.assertNotIn(secret, message)

    def test_http_server_does_not_advertise_python_version(self):
        self.assertEqual(API.server_version, "XGTXIndexer")
        self.assertEqual(API.sys_version, "")
        self.assertNotIn("Python", API.version_string(API))

    def test_records_exact_snapshot_and_rejects_duplicate(self):
        self.assertTrue(self.indexer.record(state(), 1000))
        self.assertFalse(self.indexer.record(state(), 1001))
        latest = self.indexer.latest()
        self.assertEqual(latest["height"], 100)
        self.assertEqual(latest["assets"][1]["supply_atomic"], "9000000")
        self.assertFalse(latest["coverage"]["holder_count"])
        enriched = state()
        for asset in enriched["assets"]:
            asset.update({"holders": "2", "treasury_balance": "50"})
        self.assertFalse(self.indexer.record(enriched, 1002))
        latest = self.indexer.latest()
        self.assertTrue(latest["coverage"]["holder_count"])
        self.assertTrue(latest["coverage"]["treasury_balance"])
        self.assertEqual(latest["assets"][1]["holder_count"], "2")

    def test_history_and_candles_use_exact_reserve_ratio(self):
        self.indexer.record(state(), 1000)
        self.indexer.record(state(101, "5" * 64, "12000000000", "2000000"), 1100)
        history = self.indexer.market_history(TOKEN)
        self.assertEqual([row["price_xgtx"] for row in history], ["0.5", "0.6"])
        candle = self.indexer.candles(TOKEN, 600, 10)[0]
        self.assertEqual((candle["open"], candle["high"], candle["close"]), ("0.5", "0.6", "0.6"))
        self.assertIsNone(candle["volume_xgtx"])

    def test_optional_public_metrics_are_validated_and_preserved(self):
        measured = state()
        measured["assets"][0].update({"holders": "2", "treasury_balance": "50"})
        measured["assets"][1].update({"holders": "3", "treasury_balance": "75"})
        self.indexer.record(measured, 1000)
        latest = self.indexer.latest()
        self.assertEqual(latest["assets"][1]["holder_count"], "3")
        self.assertEqual(latest["assets"][1]["treasury_balance_atomic"], "75")
        self.assertTrue(latest["coverage"]["holder_count"])
        self.assertTrue(latest["coverage"]["treasury_balance"])
        invalid = state(101, "5" * 64)
        invalid["assets"][0]["holders"] = "-1"
        with self.assertRaises(ValueError):
            validate_state(invalid)

    def test_existing_database_schema_migrates_metrics_columns(self):
        with sqlite3.connect(self.indexer.database) as db:
            db.execute("CREATE TABLE assets(snapshot_id INTEGER,asset_id TEXT,issuer TEXT,ticker TEXT,decimals INTEGER,supply_atomic TEXT)")
        with self.indexer.connect() as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(assets)")}
        self.assertIn("holder_count", columns)
        self.assertIn("treasury_balance_atomic", columns)

    def test_reorg_tip_at_same_height_is_preserved(self):
        self.indexer.record(state(), 1000)
        self.assertTrue(self.indexer.record(state(tip="6" * 64), 1010))
        self.assertEqual(len(self.indexer.market_history(TOKEN)), 2)

    def test_validation_rejects_malformed_shapes_and_unbounded_values(self):
        with self.assertRaisesRegex(ValueError, "must be an object"):
            validate_state([])
        invalid = state(); invalid["assets"][1] = "not-an-object"
        with self.assertRaisesRegex(ValueError, "invalid asset"):
            validate_state(invalid)
        invalid = state(); invalid["pools"][0] = []
        with self.assertRaisesRegex(ValueError, "invalid pool"):
            validate_state(invalid)
        invalid = state(); invalid["synchronized"] = "false"
        with self.assertRaisesRegex(ValueError, "synchronization"):
            validate_state(invalid)
        invalid = state(); invalid["assets"][1]["supply"] = "9" * 79
        with self.assertRaisesRegex(ValueError, "atomic amount"):
            validate_state(invalid)
        invalid = state(); invalid["pools"][0]["reserve_a"] = "9" * 79
        with self.assertRaisesRegex(ValueError, "pool amount"):
            validate_state(invalid)
        invalid = state(); invalid["lp_fee_bps"] = 10001
        with self.assertRaisesRegex(ValueError, "outside allowed range"):
            validate_state(invalid)
        invalid = state(); invalid["peers"] = True
        with self.assertRaisesRegex(ValueError, "network metric"):
            validate_state(invalid)


    def test_validation_rejects_wrong_chain_and_unknown_pool_asset(self):
        wrong = state(); wrong["chain"] = "f" * 64
        with self.assertRaises(ValueError): validate_state(wrong)
        wrong = state(); wrong["pools"][0]["asset_b"] = "a" * 64
        with self.assertRaises(ValueError): validate_state(wrong)


class ConnectionLimitTests(unittest.TestCase):
    def test_rejects_excess_connections_and_recovers(self):
        entered = threading.Event()
        release = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                entered.set()
                release.wait(timeout=5)
                self.send_response(200)
                self.end_headers()

        with IndexerHTTPServer(("127.0.0.1", 0), Handler, max_connections=1) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            connections = [http.client.HTTPConnection(*server.server_address, timeout=3)
                           for _ in range(3)]
            first, excess, next_request = connections
            try:
                first.request("GET", "/")
                self.assertTrue(entered.wait(timeout=3))
                excess.request("GET", "/")
                self.assertEqual(excess.getresponse().status, 503)
                release.set()
                self.assertEqual(first.getresponse().status, 200)
                self.assertTrue(server.connections.acquire(timeout=3))
                server.connections.release()
                next_request.request("GET", "/")
                self.assertEqual(next_request.getresponse().status, 200)
            finally:
                release.set()
                for connection in connections:
                    connection.close()
                server.shutdown()
                worker.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
