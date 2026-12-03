import unittest

from tools.xgtx_desktop_swap import OrderError, require_loopback, validate_order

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

    def test_loopback_only(self):
        self.assertEqual(require_loopback("http://127.0.0.1:48190"), "http://127.0.0.1:48190")
        with self.assertRaises(OrderError):
            require_loopback("https://wallet.example.com")
        with self.assertRaises(OrderError):
            require_loopback("http://127.0.0.1:48190?password=secret")


if __name__ == "__main__":
    unittest.main()
