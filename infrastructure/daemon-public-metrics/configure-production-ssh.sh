#!/usr/bin/env bash
set -euo pipefail
umask 077

: "${DEPLOY_HOST:?Set DEPLOY_HOST}"
: "${XGTX_DEPLOY_KEY:?Configure the XGTX_DEPLOY_KEY repository secret}"
: "${XGTX_PRODUCTION_HOST_KEY:?Configure the XGTX_PRODUCTION_HOST_KEY repository secret}"

# The secret contains one OpenSSH public key (type and base64 data).
if [[ ! "$XGTX_PRODUCTION_HOST_KEY" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))\ [A-Za-z0-9+/]+=*$ ]]; then
  echo "XGTX_PRODUCTION_HOST_KEY must contain one OpenSSH public host key" >&2
  exit 1
fi
ssh-keygen -lf <(printf '%s\n' "$XGTX_PRODUCTION_HOST_KEY") >/dev/null

install -d -m 0700 "$HOME/.ssh"
printf '%s %s\n' "$DEPLOY_HOST" "$XGTX_PRODUCTION_HOST_KEY" > "$HOME/.ssh/xgtx-known-hosts"
printf '%s\n' "$XGTX_DEPLOY_KEY" > "$HOME/.ssh/xgtx-github-deploy"
chmod 0600 "$HOME/.ssh/xgtx-known-hosts" "$HOME/.ssh/xgtx-github-deploy"
cat > "$HOME/.ssh/xgtx-production-config" <<EOF
Host xgtx-production
    HostName $DEPLOY_HOST
    User root
    IdentityFile ~/.ssh/xgtx-github-deploy
    IdentitiesOnly yes
    BatchMode yes
    StrictHostKeyChecking yes
    UserKnownHostsFile ~/.ssh/xgtx-known-hosts
    GlobalKnownHostsFile /dev/null
    UpdateHostKeys no
EOF
