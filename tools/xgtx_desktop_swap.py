#!/usr/bin/env python3
"""Review, draft, and relay an XGTX swap through a LOCAL wallet RPC.

This tool never accepts recovery words or private keys. The wallet RPC must stay
on loopback and performs all signing with the wallet already open on the PC.
"""
from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCHEMA = "xgtx-desktop-swap-request-v1"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ATOMIC = re.compile(r"^(?:0|[1-9][0-9]{0,77})$")
MAX_RPC_RESPONSE_BYTES = 1_048_576


class OrderError(ValueError):
    pass


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise OrderError(f"{label} must be an object")
    return value


def _atomic(value: Any, label: str, *, positive: bool = False) -> str:
    if not isinstance(value, str) or not ATOMIC.fullmatch(value):
        raise OrderError(f"{label} must be a canonical atomic amount")
    if positive and int(value) == 0:
        raise OrderError(f"{label} must be positive")
    return value


def _asset(value: Any, label: str) -> str:
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise OrderError(f"{label} must be a 32-byte lowercase asset ID")
    return value


def validate_order(raw: Any) -> dict[str, Any]:
    order = _object(raw, "order")
    if order.get("schema") != SCHEMA:
        raise OrderError(f"unsupported order schema (expected {SCHEMA})")

    quote = _object(order.get("quote"), "quote")
    rpc = _object(order.get("walletRpc"), "walletRpc")
    params = _object(rpc.get("params"), "walletRpc.params")
    safety = _object(order.get("safety"), "safety")

    height = quote.get("height")
    expires = quote.get("expiresAfterHeight")
    if not isinstance(height, int) or height < 0:
        raise OrderError("quote.height must be a non-negative integer")
    if not isinstance(expires, int) or expires <= height or expires - height > 1000:
        raise OrderError("quote expiry is invalid")
    if params.get("kind") != 7:
        raise OrderError("only swap operation kind 7 is accepted")
    if params.get("do_not_relay") is not True:
        raise OrderError("order must create a draft before relay")
    if params.get("deadline_window") != expires - height:
        raise OrderError("deadline window does not match quote expiry")
    if safety.get("executionEnabled") is not False:
        raise OrderError("website must not mark an order executable")
    if safety.get("privateKeysIncluded") is not False or safety.get("seedPhraseIncluded") is not False:
        raise OrderError("unsafe key-material declaration")

    input_asset = _asset(params.get("asset"), "input asset")
    output_asset = _asset(params.get("other"), "output asset")
    if input_asset == output_asset:
        raise OrderError("input and output assets must differ")
    quantity = _atomic(params.get("quantity"), "quantity", positive=True)
    minimum = _atomic(params.get("minimum"), "minimum output", positive=True)
    if quantity != _atomic(quote.get("amountInAtomic"), "quoted input", positive=True):
        raise OrderError("wallet quantity does not match quoted input")
    if minimum != _atomic(quote.get("minimumOutAtomic"), "quoted minimum output", positive=True):
        raise OrderError("wallet minimum does not match quoted minimum")
    if _asset(quote.get("poolId"), "pool ID") == "0" * 64:
        raise OrderError("pool ID cannot be zero")

    return order


def load_order(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise OrderError(f"cannot read order: {exc}") from exc
    return validate_order(raw)


def discover_credentials(setup_dir: Path) -> tuple[str, str]:
    if not setup_dir.is_dir():
        raise OrderError(f"private setup directory not found: {setup_dir}")
    found: set[tuple[str, str]] = set()
    patterns = (
        re.compile(r"^\s*(?:rpc-login|--rpc-login)(?:=|\s+)([^:\s]+):([^\s]+)\s*$"),
        re.compile(r"^\s*XGTX_WALLET_RPC_LOGIN=([^:\s]+):([^\s]+)\s*$"),
    )
    for path in setup_dir.rglob("*"):
        try:
            if not path.is_file() or path.stat().st_size > 65536:
                continue
            if path.stat().st_mode & 0o077:
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        for line in text.splitlines():
            for pattern in patterns:
                match = pattern.fullmatch(line)
                if match:
                    found.add((match.group(1), match.group(2)))
    if len(found) != 1:
        raise OrderError("could not identify exactly one private wallet RPC login in the local setup")
    return next(iter(found))


def require_loopback(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise OrderError("wallet RPC URL must be unencrypted loopback HTTP only")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise OrderError("put credentials in prompts, not in the RPC URL")
    return url.rstrip("/")


def decode_rpc_response(response: Any) -> dict[str, Any]:
    """Read a bounded UTF-8 JSON object from a wallet RPC response."""
    raw = response.read(MAX_RPC_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RPC_RESPONSE_BYTES:
        raise RuntimeError("wallet RPC response exceeded the 1 MiB safety limit")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("wallet RPC returned invalid UTF-8 JSON") from exc
    if not isinstance(body, dict):
        raise RuntimeError("wallet RPC returned an invalid response")
    return body


class WalletRpc:
    def __init__(self, url: str, username: str, password: str):
        self.url = require_loopback(url)
        manager = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        manager.add_password(None, self.url, username, password)
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPDigestAuthHandler(manager),
            urllib.request.HTTPBasicAuthHandler(manager),
        )
        self.request_id = 0

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.request_id += 1
        payload = json.dumps({
            "jsonrpc": "2.0", "id": self.request_id, "method": method, "params": params or {}
        }).encode("utf-8")
        request = urllib.request.Request(
            self.url + "/json_rpc",
            data=payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with self.opener.open(request, timeout=30) as response:
                body = decode_rpc_response(response)
        except (OSError, urllib.error.HTTPError) as exc:
            raise RuntimeError(f"wallet RPC request failed: {exc}") from exc
        if body.get("error"):
            error = body["error"]
            message = error.get("message") if isinstance(error, dict) else str(error)
            raise RuntimeError(f"{method} rejected: {message}")
        result = body.get("result")
        if not isinstance(result, dict):
            raise RuntimeError(f"{method} returned no result")
        return result


def run(order: dict[str, Any], rpc: WalletRpc) -> int:
    quote = order["quote"]
    params = dict(order["walletRpc"]["params"])

    identity = rpc.call("xgtx_identity")
    height_result = rpc.call("get_height")
    height = height_result.get("height")
    if not isinstance(height, int):
        raise RuntimeError("wallet RPC did not return a numeric chain height")
    if height > quote["expiresAfterHeight"]:
        raise OrderError(
            f"order expired at height {quote['expiresAfterHeight']}; wallet is at {height}. Request a new quote."
        )

    print("\nXGTX DESKTOP SWAP REVIEW")
    print(f"Wallet:       {identity.get('address', 'unknown')}")
    print(f"Chain height: {height} (order expires after {quote['expiresAfterHeight']})")
    print(f"Pool:         {quote['poolId']}")
    print(f"Swap:         {quote.get('inputTicker', '?')} -> {quote.get('outputTicker', '?')}")
    print(f"Input atomic: {quote['amountInAtomic']}")
    print(f"Expected out: {quote.get('expectedOutAtomic', 'unknown')}")
    print(f"Minimum out:  {quote['minimumOutAtomic']}")
    print(f"Slippage:     {quote.get('slippageBps', '?')} bps")

    max_fee = _atomic(input("Maximum native network fee (atomic XGTX): ").strip(), "maximum fee", positive=True)
    params["max_fee"] = max_fee
    params["do_not_relay"] = True

    approval = input("Type DRAFT to create a signed local draft (nothing relayed): ").strip()
    if approval != "DRAFT":
        print("Cancelled before signing.")
        return 2

    draft = rpc.call("xgtx_operation", params)
    draft_id = draft.get("draft_id")
    if not isinstance(draft_id, str) or not HEX64.fullmatch(draft_id):
        raise RuntimeError("wallet did not return a valid draft ID")

    print("\nSIGNED DRAFT — NOT RELAYED")
    print(f"Draft ID: {draft_id}")
    print(f"Tx hash:  {draft.get('tx_hash', 'unknown')}")
    print(f"Fee:      {draft.get('fee', 'unknown')} atomic XGTX")
    print(f"Deadline: {draft.get('deadline', 'unknown')}")
    print(f"Minimum:  {params['minimum']} atomic {quote.get('outputTicker', 'output asset')}")

    phrase = "RELAY " + draft_id[-8:]
    if input(f"Final check: type {phrase} to broadcast, or press Enter to stop: ").strip() != phrase:
        print("Draft retained locally and not relayed.")
        return 3

    sent = rpc.call("xgtx_relay_operation", {"draft_id": draft_id})
    if sent.get("relayed") is not True:
        raise RuntimeError("wallet did not confirm relay")
    print(f"Broadcast accepted. Transaction: {sent.get('tx_hash', 'unknown')}")
    print("Keep the wallet running and confirm the transaction on-chain.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("order", type=Path, help="JSON order exported by the XGTX Chain app")
    parser.add_argument("--rpc-url", default="http://127.0.0.1:48190")
    parser.add_argument("--rpc-user", help="wallet RPC username; omit to read the private local setup")
    parser.add_argument("--setup-dir", type=Path, default=Path.home() / "xgtx-local-setup")
    args = parser.parse_args(argv)
    try:
        order = load_order(args.order)
        if args.rpc_user:
            username = args.rpc_user
            password = getpass.getpass("Local wallet RPC password: ")
        else:
            username, password = discover_credentials(args.setup_dir)
        return run(order, WalletRpc(args.rpc_url, username, password))
    except (OrderError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
