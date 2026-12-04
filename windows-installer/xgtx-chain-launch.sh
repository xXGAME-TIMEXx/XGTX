#!/usr/bin/env bash
set -euo pipefail
umask 077

setup="$HOME/xgtx-local-setup"
installer="$HOME/xgtx-installer/first-run.sh"
node_log="$setup/background-node.log"
interface_log="$setup/interface.log"

fail() {
  printf 'XGTX could not start: %s\n' "$*" >&2
  printf 'Press Enter to close...'
  read -r _
  exit 1
}

if [[ ! -x $setup/start-node.sh || ! -x $setup/start-wallet.sh || ! -x $setup/start-interface.sh ]]; then
  [[ -x $installer ]] || fail 'the verified wallet setup is missing.'
  "$installer"
fi

[[ -x $setup/start-node.sh ]] || fail 'node launcher is missing. Run the installer repair.'
[[ -x $setup/start-wallet.sh ]] || fail 'wallet launcher is missing. Run the installer repair.'
[[ -x $setup/start-interface.sh ]] || fail 'interface launcher is missing. Run the installer repair.'

port_open() {
  local port=$1
  (exec 3<>"/dev/tcp/127.0.0.1/$port") >/dev/null 2>&1
}

if ! port_open 48281; then
  nohup "$setup/start-node.sh" >"$node_log" 2>&1 </dev/null &
  printf '%s\n' "$!" >"$setup/background-node.pid"
  printf 'Starting the XGTX node in the background...\n'
fi

# The wallet password remains interactive in this window. Once wallet RPC is
# listening, open the local interface without exposing its private session URL.
if port_open 48283; then
  exec "$setup/start-interface.sh"
fi

(
  for _ in $(seq 1 180); do
    if port_open 48283; then
      nohup "$setup/start-interface.sh" >"$interface_log" 2>&1 </dev/null &
      exit 0
    fi
    sleep 1
  done
  printf 'Wallet RPC did not become ready within three minutes.\n' >>"$interface_log"
) &
watcher_pid=$!
trap 'kill "$watcher_pid" 2>/dev/null || true' EXIT

printf '\nUnlock your XGTX wallet. The password stays local and is not stored.\n\n'
exec "$setup/start-wallet.sh"
