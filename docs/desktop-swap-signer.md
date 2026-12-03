# XGTX desktop swap signer

This is the local signing half of the XGTX Chain app's desktop order flow. It
accepts only the strict `xgtx-desktop-swap-request-v1` JSON exported after a
ready live quote.

## Safety boundary

- Run the wallet RPC on the same PC and keep it bound to loopback.
- The JSON order contains no seed phrase, password, spend key or signature.
- The helper rejects non-loopback RPC URLs, mismatched amounts, altered minimum
  output, invalid expiry and orders that request immediate relay.
- The wallet creates a signed draft first. Broadcast requires a second explicit
  confirmation containing the draft ID.
- A maximum native mining fee is entered and approved locally. It is never
  selected by the website.

## Use

Start the native daemon and open the correct wallet in `xgtx-wallet-rpc` with
authentication enabled. Export an order from the XGTX Chain app, then run:

```bash
python3 tools/xgtx_desktop_swap.py ~/Downloads/xgtx-swap-....json \
  --rpc-url http://127.0.0.1:48190 \
  --rpc-user xgtx
```

Enter the local wallet RPC password when prompted. Review the wallet address,
chain height, expiry, pool, asset direction, input, expected output and minimum
output. Enter a maximum native fee, type `DRAFT`, review the signed draft, and
only then type the displayed `RELAY <suffix>` phrase if every field is correct.

If the order expired, the network is not ready, the wallet is watch-only or the
wallet/node build does not contain the exchange RPC, stop and request a new
quote or install a verified compatible build. Do not bypass those checks.

## Audit boundary

The frozen reviewer scope, acceptance evidence, and automatic rejection conditions are documented in [desktop-trade-audit-scope.md](desktop-trade-audit-scope.md).

## Tests

```bash
python3 -m unittest tools.test_xgtx_desktop_swap
```

A real-funds release still requires a compatible exchange-enabled wallet/node
build, two or more independent peers, disposable-wallet end-to-end testing and
independent security review. This helper does not make an exchange-disabled
binary capable of trading.
