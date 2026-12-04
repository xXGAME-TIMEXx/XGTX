#!/usr/bin/env bash
set -euo pipefail
umask 077

package_dir="${1:?installer package directory required}"
runtime_sha="${XGTX_RUNTIME_SHA256:?runtime checksum required}"
wallet_ui_sha="${XGTX_WALLET_UI_SHA256:?wallet UI checksum required}"
installer_version="${XGTX_INSTALLER_VERSION:?installer version required}"
runtime_url='https://github.com/xXGAME-TIMEXx/XGTX/releases/download/v0.18.1.0-xgtx-p16/runtime.tar.gz'
wallet_ui_url='https://github.com/xXGAME-TIMEXx/XGTX/releases/download/wallet-ui-20261016-setup/xgtx-local-wallet-ui-20261016-setup.tar.gz'
install_root='/opt/xgtx'
state_file='/var/lib/xgtx-installer/version'

if [[ $(id -u) -ne 0 ]]; then
  echo 'This provisioning step must run as root.' >&2
  exit 1
fi

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
fi
if [[ ${VERSION_ID:-} != '24.04' ]]; then
  echo "Ubuntu 24.04 is required; found ${VERSION_ID:-unknown}." >&2
  exit 1
fi
if [[ $(uname -m) != 'x86_64' ]]; then
  echo "x86_64 is required; found $(uname -m)." >&2
  exit 1
fi

created_user=0
user_name="$(getent passwd 1000 | cut -d: -f1 || true)"
if [[ -z $user_name || $user_name == root ]]; then
  user_name='xgtxuser'
  if ! id "$user_name" >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash "$user_name"
    passwd --lock "$user_name" >/dev/null
    created_user=1
  fi
fi
user_home="$(getent passwd "$user_name" | cut -d: -f6)"
[[ $user_home == /home/* ]] || { echo 'Could not identify a safe ordinary-user home.' >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl python3 python3-requests

mkdir -p "$install_root/downloads" /var/lib/xgtx-installer
chmod 0755 "$install_root"
cd "$install_root/downloads"

download_verified() {
  local url=$1 output=$2 expected=$3
  if [[ -f $output ]] && printf '%s  %s\n' "$expected" "$output" | sha256sum --check --status; then
    return
  fi
  rm -f -- "$output"
  curl --fail --location --proto '=https' --tlsv1.2 --retry 3 --output "$output" "$url"
  printf '%s  %s\n' "$expected" "$output" | sha256sum --check
}

download_verified "$runtime_url" runtime.tar.gz "$runtime_sha"
download_verified "$wallet_ui_url" wallet-ui.tar.gz "$wallet_ui_sha"

rm -rf "$install_root/runtime.new" "$install_root/wallet-ui.new"
mkdir "$install_root/runtime.new" "$install_root/wallet-ui.new"
tar -xzf runtime.tar.gz -C "$install_root/runtime.new" --no-same-owner
tar -xzf wallet-ui.tar.gz -C "$install_root/wallet-ui.new" --no-same-owner

runtime_dir="$install_root/runtime.new/xgtx-ubuntu24-x86_64"
wallet_ui_dir="$install_root/wallet-ui.new/xgtx-local-wallet-ui"
[[ -x "$runtime_dir/bin/xgtxd" && -x "$runtime_dir/bin/xgtx-wallet-cli" && -x "$runtime_dir/bin/xgtx-wallet-rpc" ]] || {
  echo 'Verified runtime archive did not contain the expected executables.' >&2
  exit 1
}
[[ -f "$wallet_ui_dir/setup-local.py" && -f "$wallet_ui_dir/SHA256SUMS" ]] || {
  echo 'Verified wallet UI archive did not contain the expected setup files.' >&2
  exit 1
}
(cd "$runtime_dir" && sha256sum --check SHA256SUMS)
(cd "$wallet_ui_dir" && sha256sum --check SHA256SUMS)

if [[ -x "$runtime_dir/install-runtime-deps.sh" ]]; then
  bash "$runtime_dir/install-runtime-deps.sh"
fi
rm -rf "$install_root/runtime" "$install_root/wallet-ui"
mv "$runtime_dir" "$install_root/runtime"
mv "$wallet_ui_dir" "$install_root/wallet-ui"
rm -rf "$install_root/runtime.new" "$install_root/wallet-ui.new"

install -d -m 0700 -o "$user_name" -g "$user_name" "$user_home/xgtx-installer"
install -m 0700 -o "$user_name" -g "$user_name" "$package_dir/first-run.sh" "$user_home/xgtx-installer/first-run.sh"
install -m 0700 -o "$user_name" -g "$user_name" "$package_dir/xgtx-chain-launch.sh" "$user_home/xgtx-installer/xgtx-chain-launch.sh"
printf '%s\n' "$installer_version" > "$state_file"
chmod 0644 "$state_file"

# Preserve an existing distribution's default user and WSL configuration.
# A default user is needed only when this installer had to create one.
if [[ $created_user -eq 1 ]]; then
  if [[ -f /etc/wsl.conf ]] && grep -Eq '^[[:space:]]*\[user\][[:space:]]*$' /etc/wsl.conf; then
    echo 'Existing /etc/wsl.conf [user] settings were preserved.'
  else
    {
      [[ ! -s /etc/wsl.conf ]] || printf '\n'
      printf '[user]\ndefault=%s\n' "$user_name"
    } >>/etc/wsl.conf
  fi
fi

chown -R root:root "$install_root"
chmod -R go-w "$install_root"
echo "PASS: XGTX $installer_version installed and verified for $user_name."
