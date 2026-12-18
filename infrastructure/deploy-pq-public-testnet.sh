#!/usr/bin/env bash
set -Eeuo pipefail

# Deploy only the CI-verified experimental PQ testnet commit. This script does
# not modify the XGTX mainnet service, data directory, ports, or wallets.
SOURCE_COMMIT="2525bc69670254d978ed19509f8cd3802b73e480"
OPENSSL_VERSION="3.5.10"
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
REPOSITORY="https://github.com/xXGAME-TIMEXx/XGTX.git"
PREFIX="/opt/xgtx-pq-testnet"
SOURCE_DIR="/opt/xgtx-pq-testnet-source"
BUILD_DIR="/opt/xgtx-pq-testnet-build"
OPENSSL_PREFIX="${PREFIX}/openssl-${OPENSSL_VERSION}"
DATA_DIR="/var/lib/xgtx-pq-testnet"
LOG_DIR="/var/log/xgtx-pq-testnet"
SERVICE="xgtx-pq-testnet.service"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this installer as root." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  build-essential ca-certificates cmake curl git pkg-config \
  libboost-all-dev libexpat1-dev libhidapi-dev liblzma-dev \
  libprotobuf-dev libreadline-dev libsodium-dev libunbound-dev \
  libunwind-dev libusb-1.0-0-dev libzmq3-dev protobuf-compiler

if ! getent passwd xgtx >/dev/null; then
  useradd --system --home-dir "${DATA_DIR}" --shell /usr/sbin/nologin xgtx
fi
install -d -o xgtx -g xgtx -m 0750 "${DATA_DIR}" "${LOG_DIR}"
install -d -o root -g root -m 0755 "${PREFIX}" "${PREFIX}/bin"

if [[ ! -d "${SOURCE_DIR}/.git" ]]; then
  git clone --filter=blob:none "${REPOSITORY}" "${SOURCE_DIR}"
fi
git -C "${SOURCE_DIR}" fetch --force origin "${SOURCE_COMMIT}"
git -C "${SOURCE_DIR}" checkout --detach --force "${SOURCE_COMMIT}"
test "$(git -C "${SOURCE_DIR}" rev-parse HEAD)" = "${SOURCE_COMMIT}"

if [[ ! -x "${OPENSSL_PREFIX}/bin/openssl" ]]; then
  openssl_archive="$(mktemp)"
  openssl_source="$(mktemp -d)"
  trap 'rm -f "${openssl_archive:-}"; rm -rf "${openssl_source:-}"' EXIT
  curl --fail --location --proto '=https' --tlsv1.2 \
    "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
    --output "${openssl_archive}"
  echo "${OPENSSL_SHA256}  ${openssl_archive}" | sha256sum --check --strict
  tar -C "${openssl_source}" --strip-components=1 -xzf "${openssl_archive}"
  (
    cd "${openssl_source}"
    ./Configure --prefix="${OPENSSL_PREFIX}" --libdir=lib no-docs no-tests
    make --jobs "$(nproc)"
    make install_sw
  )
fi

rm -rf "${BUILD_DIR}"
cmake -S "${SOURCE_DIR}" -B "${BUILD_DIR}" \
  -DCMAKE_BUILD_TYPE=Release -DSTATIC=OFF -DARCH=default \
  -DMANUAL_SUBMODULES=ON -DBUILD_TESTS=OFF -DUSE_DEVICE_TREZOR=OFF \
  -DOPENSSL_ROOT_DIR="${OPENSSL_PREFIX}"
cmake --build "${BUILD_DIR}" --target daemon --parallel "$(nproc)"

systemctl stop "${SERVICE}" 2>/dev/null || true
install -o root -g root -m 0755 "${BUILD_DIR}/bin/xgtxd" "${PREFIX}/bin/xgtxd.new"
mv -f "${PREFIX}/bin/xgtxd.new" "${PREFIX}/bin/xgtxd"
echo "${SOURCE_COMMIT}" >"${PREFIX}/SOURCE_COMMIT"
sha256sum "${PREFIX}/bin/xgtxd" >"${PREFIX}/SHA256SUMS"

cat >"/etc/systemd/system/${SERVICE}" <<EOF
[Unit]
Description=XGTX experimental PQ public testnet node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=xgtx
Group=xgtx
Environment=LD_LIBRARY_PATH=${OPENSSL_PREFIX}/lib
ExecStart=${PREFIX}/bin/xgtxd --testnet --data-dir ${DATA_DIR} --p2p-bind-ip 0.0.0.0 --p2p-bind-port 58080 --rpc-bind-ip 127.0.0.1 --rpc-bind-port 58081 --restricted-rpc --confirm-external-bind --no-igd --disable-dns-checkpoints --check-updates disabled --rpc-ssl disabled --non-interactive --log-file ${LOG_DIR}/xgtxd.log --log-level 1
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR} ${LOG_DIR}
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "${SERVICE}"

if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
  ufw allow 58080/tcp comment 'XGTX PQ public testnet P2P'
fi

for _ in $(seq 1 60); do
  if curl --silent --fail --max-time 2 \
      -H 'Content-Type: application/json' \
      --data '{"jsonrpc":"2.0","id":"0","method":"get_info"}' \
      http://127.0.0.1:58081/json_rpc >"${PREFIX}/get-info.json"; then
    break
  fi
  sleep 2
done

curl --silent --fail --max-time 5 \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":"0","method":"get_info"}' \
  http://127.0.0.1:58081/json_rpc >/dev/null
systemctl --no-pager --full status "${SERVICE}"
ss -lntp | grep -E ':(58080|58081)\b'
echo
echo "XGTX PQ TESTNET BETA is running from verified commit ${SOURCE_COMMIT}."
echo "Public P2P endpoint: $(curl -4 --silent --max-time 10 https://api.ipify.org || hostname -I | awk '{print $1}'):58080"
echo "WARNING: experimental, unaudited, valueless testnet; not quantum-proof."
