import re

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _atomic(value: object, name: str, allow_zero: bool = False) -> int:
    if not isinstance(value, str) or not value.isdigit() or len(value) > 78:
        raise ValueError(f"invalid {name}")
    amount = int(value)
    if amount < (0 if allow_zero else 1):
        raise ValueError(f"invalid {name}")
    return amount


def quote(latest: dict, input_asset: str, output_asset: str, amount_in: str,
          slippage_bps: int = 50) -> dict:
    if not isinstance(latest, dict):
        raise ValueError("market snapshot is unavailable")
    if not HEX64.fullmatch(input_asset) or not HEX64.fullmatch(output_asset) or input_asset == output_asset:
        raise ValueError("invalid quote assets")
    if not isinstance(slippage_bps, int) or isinstance(slippage_bps, bool) or not 0 <= slippage_bps <= 5000:
        raise ValueError("slippage_bps must be between 0 and 5000")
    input_amount = _atomic(amount_in, "amount_in")
    lp_fee_bps = latest.get("lp_fee_bps")
    protocol_fee_bps = latest.get("protocol_fee_bps")
    if (not isinstance(lp_fee_bps, int) or isinstance(lp_fee_bps, bool)
            or not isinstance(protocol_fee_bps, int) or isinstance(protocol_fee_bps, bool)
            or lp_fee_bps < 0 or protocol_fee_bps < 0
            or lp_fee_bps + protocol_fee_bps >= 10000):
        raise ValueError("invalid snapshot fees")

    assets = {asset.get("asset_id"): asset for asset in latest.get("assets", []) if isinstance(asset, dict)}
    if input_asset not in assets or output_asset not in assets:
        raise ValueError("quote asset is not indexed")

    lp_fee = input_amount * lp_fee_bps // 10000
    protocol_fee = input_amount * protocol_fee_bps // 10000
    effective_input = input_amount - lp_fee - protocol_fee
    if effective_input <= 0:
        raise ValueError("amount_in is too small after fees")

    candidates = []
    for pool in latest.get("pools", []):
        if not isinstance(pool, dict):
            continue
        if pool.get("asset_a") == input_asset and pool.get("asset_b") == output_asset:
            reserve_in = _atomic(pool.get("reserve_a_atomic"), "pool reserve")
            reserve_out = _atomic(pool.get("reserve_b_atomic"), "pool reserve")
        elif pool.get("asset_b") == input_asset and pool.get("asset_a") == output_asset:
            reserve_in = _atomic(pool.get("reserve_b_atomic"), "pool reserve")
            reserve_out = _atomic(pool.get("reserve_a_atomic"), "pool reserve")
        else:
            continue
        amount_out = reserve_out * effective_input // (reserve_in + effective_input)
        if amount_out <= 0 or amount_out >= reserve_out:
            continue
        ideal_out = effective_input * reserve_out // reserve_in
        price_impact_bps = 0 if ideal_out <= 0 else max(0, (ideal_out - amount_out) * 10000 // ideal_out)
        candidates.append((amount_out, str(pool.get("pool_id", "")), reserve_in, reserve_out, price_impact_bps))
    if not candidates:
        raise ValueError("no liquid direct pool is indexed for this pair")

    amount_out, pool_id, reserve_in, reserve_out, price_impact_bps = max(candidates, key=lambda item: (item[0], item[1]))
    minimum_out = amount_out * (10000 - slippage_bps) // 10000
    synchronized = bool(latest.get("synchronized"))
    peers = latest.get("peers") if isinstance(latest.get("peers"), int) else 0
    ready = synchronized and peers > 0
    return {
        "schema": "xgtx-read-only-quote-v1",
        "read_only": True,
        "ready": ready,
        "not_ready_reason": None if ready else "snapshot is unsynchronized or the public node reports zero peers",
        "height": latest.get("height"),
        "tip": latest.get("tip"),
        "observed_at": latest.get("observed_at"),
        "pool_id": pool_id,
        "input_asset": input_asset,
        "output_asset": output_asset,
        "input_ticker": assets[input_asset].get("ticker"),
        "output_ticker": assets[output_asset].get("ticker"),
        "input_decimals": assets[input_asset].get("decimals"),
        "output_decimals": assets[output_asset].get("decimals"),
        "amount_in_atomic": str(input_amount),
        "lp_fee_atomic": str(lp_fee),
        "protocol_fee_atomic": str(protocol_fee),
        "effective_input_atomic": str(effective_input),
        "amount_out_atomic": str(amount_out),
        "minimum_out_atomic": str(minimum_out),
        "slippage_bps": slippage_bps,
        "price_impact_bps": price_impact_bps,
        "reserve_in_atomic": str(reserve_in),
        "reserve_out_atomic": str(reserve_out),
        "execution": None,
        "warning": "Quote only. No transaction was constructed, signed, submitted, or guaranteed.",
    }
