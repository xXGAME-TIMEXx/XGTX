import io
import os
import tempfile
import unittest
from pathlib import Path

from tools.xgtx_desktop_swap import (
    MAX_RPC_RESPONSE_BYTES,
    OrderError,
    decode_rpc_response,
    discover_credentials,
    require_loopback,
    validate_order,
)

A = "0" * 64
B = "1" * 64
P = "2" * 64


def order():
    return {
        "schema": "xgtx-desktop-swap-request-v1",
        "quote": {
            "height": 100,
            "expiresAfterHeight": 120,
            "poolId": P,
            "amountInAtomic": "1000",
            "minimumOutAtomic": "900",
        },
        "walletRpc": {
            "params": {
                "kind": 7,
                "asset": A,
                "other": B,
                "quantity": "1000",
                "minimum": "900",
                "limit": "0",
                "deadline_window": 20,
                "priority": 0,
                "do_not_relay": True,
            }
        },
        "safety": {
            "executionEnabled": False,
            "privateKeysIncluded": False,
            "seedPhraseIncluded": False,
        },
    }


class DesktopSwapOrderTests(unittest.TestCase):
    def test_accepts_strict_order(self):
        self.assertEqual(validate_order(order())["schema"], "xgtx-desktop-swap-request-v1")

    def test_rejects_changed_minimum(self):
        value = order()
        value["walletRpc"]["params"]["minimum"] = "899"
        with self.assertRaises(OrderError):
            validate_order(value)

    def test_rejects_direct_relay(self):
        value = order()
        value["walletRpc"]["params"]["do_not_relay"] = False
        with self.assertRaises(OrderError):
            validate_order(value)

    def test_rejects_bad_expiry(self):
        value = order()
        value["quote"]["expiresAfterHeight"] = 100
        with self.assertRaises(OrderError):
            validate_order(value)

    def test_rejects_excessive_expiry_window(self):
        value = order()
        value["quote"]["expiresAfterHeight"] = 1101
        value["walletRpc"]["params"]["deadline_window"] = 1001
        with self.assertRaises(OrderError):
            validate_order(value)

    def test_rejects_same_asset_pair(self):
        value = order()
        value["walletRpc"]["params"]["other"] = A
        with self.assertRaises(OrderError):
            validate_order(value)

    def test_rejects_noncanonical_atomic_amount(self):
        value = order()
        value["quote"]["amountInAtomic"] = "01000"
        value["walletRpc"]["params"]["quantity"] = "01000"
        with self.assertRaises(OrderError):
            validate_order(value)

    def test_rejects_zero_pool(self):
        value = order()
        value["quote"]["poolId"] = A
        with self.assertRaises(OrderError):
            validate_order(value)

    def test_discovers_one_private_login(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "wallet.conf"
            config.write_text("rpc-login=test-user:test-pass\n", encoding="utf-8")
            os.chmod(config, 0o600)
            self.assertEqual(discover_credentials(Path(directory)), ("test-user", "test-pass"))

    def test_ignores_insecure_login_file(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "wallet.conf"
            config.write_text("rpc-login=test-user:test-pass\n", encoding="utf-8")
            os.chmod(config, 0o644)
            with self.assertRaises(OrderError):
                discover_credentials(Path(directory))

    def test_rejects_ambiguous_logins(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "one.conf"
            second = Path(directory) / "two.conf"
            first.write_text("rpc-login=one:secret1\n", encoding="utf-8")
            second.write_text("rpc-login=two:secret2\n", encoding="utf-8")
            os.chmod(first, 0o600)
            os.chmod(second, 0o600)
            with self.assertRaises(OrderError):
                discover_credentials(Path(directory))

    def test_loopback_only(self):
        self.assertEqual(require_loopback("http://127.0.0.1:48190"), "http://127.0.0.1:48190")
        with self.assertRaises(OrderError):
            require_loopback("https://wallet.example.com")
        with self.assertRaises(OrderError):
            require_loopback("http://127.0.0.1:48190?password=secret")
        with self.assertRaises(OrderError):
            require_loopback("http://user:secret@127.0.0.1:48190")

    def test_decodes_bounded_rpc_object(self):
        self.assertEqual(decode_rpc_response(io.BytesIO(b'{"result":{}}')), {"result": {}})

    def test_rejects_oversized_rpc_response(self):
        with self.assertRaises(RuntimeError):
            decode_rpc_response(io.BytesIO(b"x" * (MAX_RPC_RESPONSE_BYTES + 1)))

    def test_rejects_non_object_rpc_response(self):
        with self.assertRaises(RuntimeError):
            decode_rpc_response(io.BytesIO(b"[]"))

    def test_rejects_invalid_utf8_rpc_response(self):
        with self.assertRaises(RuntimeError):
            decode_rpc_response(io.BytesIO(b"\xff"))


if __name__ == "__main__":
    unittest.main()
