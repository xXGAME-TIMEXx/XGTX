import unittest

from xgtx_quote import quote

A = "0" * 64
B = "1" * 64
C = "2" * 64
P1 = "3" * 64
P2 = "4" * 64


def snapshot():
    return {
        "height": 123,
        "tip": "a" * 64,
        "observed_at": 1000,
        "synchronized": 1,
        "peers": 2,
        "lp_fee_bps": 25,
        "protocol_fee_bps": 5,
        "assets": [
            {"asset_id": A, "ticker": "XGTX", "decimals": 10},
            {"asset_id": B, "ticker": "TEST", "decimals": 6},
            {"asset_id": C, "ticker": "OTHER", "decimals": 4},
        ],
        "pools": [
            {"pool_id": P1, "asset_a": A, "asset_b": B,
             "reserve_a_atomic": "1000000", "reserve_b_atomic": "2000000"},
        ],
    }


class QuoteTests(unittest.TestCase):
    def test_exact_fee_rounding_and_constant_product_output(self):
        result = quote(snapshot(), A, B, "10000", 100)
        self.assertEqual(result["lp_fee_atomic"], "25")
        self.assertEqual(result["protocol_fee_atomic"], "5")
        self.assertEqual(result["effective_input_atomic"], "9970")
        expected = 2000000 * 9970 // (1000000 + 9970)
        self.assertEqual(result["amount_out_atomic"], str(expected))
        self.assertEqual(result["minimum_out_atomic"], str(expected * 9900 // 10000))
        self.assertTrue(result["ready"])
        self.assertTrue(result["read_only"])
        self.assertIsNone(result["execution"])

    def test_reverse_direction_and_best_pool(self):
        data = snapshot()
        data["pools"].append({"pool_id": P2, "asset_a": B, "asset_b": A,
                              "reserve_a_atomic": "2000000", "reserve_b_atomic": "2000000"})
        result = quote(data, B, A, "10000")
        self.assertEqual(result["pool_id"], P2)
        self.assertEqual(result["input_ticker"], "TEST")
        self.assertEqual(result["output_ticker"], "XGTX")

    def test_zero_peers_marks_quote_not_ready(self):
        data = snapshot()
        data["peers"] = 0
        result = quote(data, A, B, "10000")
        self.assertFalse(result["ready"])
        self.assertIn("zero peers", result["not_ready_reason"])

    def test_rejects_bad_inputs_and_missing_liquidity(self):
        for value in ("", "0", "-1", "1.5", "9" * 79):
            with self.subTest(value=value), self.assertRaises(ValueError):
                quote(snapshot(), A, B, value)
        with self.assertRaisesRegex(ValueError, "slippage"):
            quote(snapshot(), A, B, "100", 5001)
        with self.assertRaisesRegex(ValueError, "no liquid direct pool"):
            quote(snapshot(), A, C, "100")
        with self.assertRaisesRegex(ValueError, "invalid quote assets"):
            quote(snapshot(), A, A, "100")

    def test_large_integer_quote_has_no_float_rounding(self):
        data = snapshot()
        data["pools"][0]["reserve_a_atomic"] = "9" * 70
        data["pools"][0]["reserve_b_atomic"] = "8" * 70
        result = quote(data, A, B, "7" * 60)
        self.assertTrue(result["amount_out_atomic"].isdigit())
        self.assertLess(int(result["amount_out_atomic"]), int(data["pools"][0]["reserve_b_atomic"]))


if __name__ == "__main__":
    unittest.main()
