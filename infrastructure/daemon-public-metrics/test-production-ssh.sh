#!/usr/bin/env bash
set -euo pipefail

test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT
export HOME="$test_root/home"
mkdir "$HOME"
export DEPLOY_HOST=192.0.2.1
export XGTX_DEPLOY_KEY=test-only
helper="$(dirname -- "${BASH_SOURCE[0]}")/configure-production-ssh.sh"

unset XGTX_PRODUCTION_HOST_KEY
if bash "$helper" 2>/dev/null; then
  echo "Missing host key was accepted" >&2
  exit 1
fi
export XGTX_PRODUCTION_HOST_KEY='ssh-ed25519 invalid'
if bash "$helper" 2>/dev/null; then
  echo "Invalid host key was accepted" >&2
  exit 1
fi
test ! -e "$HOME/.ssh/xgtx-github-deploy"

ssh-keygen -q -t ed25519 -N '' -f "$test_root/host"
XGTX_PRODUCTION_HOST_KEY="$(cut -d ' ' -f 1,2 "$test_root/host.pub")"
bash "$helper"
ssh-keygen -F "$DEPLOY_HOST" -f "$HOME/.ssh/xgtx-known-hosts" > "$test_root/known"
grep -Fqx "$DEPLOY_HOST $XGTX_PRODUCTION_HOST_KEY" "$test_root/known"
ssh -G -F "$HOME/.ssh/xgtx-production-config" xgtx-production > "$test_root/config"
grep -Fx 'stricthostkeychecking true' "$test_root/config"
grep -Fx 'globalknownhostsfile /dev/null' "$test_root/config"
