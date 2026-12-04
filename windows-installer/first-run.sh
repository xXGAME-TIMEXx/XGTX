#!/usr/bin/env bash
set -euo pipefail
umask 077

runtime='/opt/xgtx/runtime'
wallet_ui='/opt/xgtx/wallet-ui'
wallet="$HOME/xgtx-public-test-wallet"
setup="$HOME/xgtx-local-setup"

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[[ $(id -u) -ne 0 ]] || fail 'Wallet setup must run as the ordinary XGTX user, not root.'
[[ -x "$runtime/bin/xgtx-wallet-cli" ]] || fail 'XGTX runtime is not installed.'
[[ -f "$wallet_ui/setup-local.py" ]] || fail 'XGTX wallet interface is not installed.'

clear
cat <<'EOF'
XGTX Wallet Setup

Recovery words and passwords stay in this window. Never send them to anyone,
paste them into a website, or include them in a screenshot.

1) Create a new disposable test wallet
2) Recover a disposable wallet from recovery words
3) Exit
EOF
read -r -p 'Choose 1, 2, or 3: ' choice

if [[ -e $wallet || -e $wallet.keys ]]; then
  fail "A wallet already exists at $wallet. Nothing was overwritten."
fi

case "$choice" in
  1)
    "$runtime/bin/xgtx-wallet-cli" --offline --generate-new-wallet "$wallet"
    ;;
  2)
    "$runtime/bin/xgtx-wallet-cli" --offline --restore-deterministic-wallet --generate-new-wallet "$wallet"
    ;;
  3)
    exit 0
    ;;
  *)
    fail 'Invalid selection.'
    ;;
esac

[[ -f $wallet.keys ]] || fail 'Wallet setup did not create a wallet keys file.'
if [[ -e $setup ]]; then
  fail "$setup already exists. It was not overwritten."
fi

python3 "$wallet_ui/setup-local.py" \
  --bin-dir "$runtime/bin" \
  --wallet-file "$wallet" \
  --output "$setup"

cat <<'EOF'

Wallet setup completed. XGTX Chain will now start the node, request your wallet
password locally, and open the app from the single desktop shortcut.

The node must synchronize before balances and transactions are reliable.
Never share the interface session link, wallet password, or recovery words.
EOF
