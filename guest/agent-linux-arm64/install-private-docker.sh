#!/usr/bin/env bash
set -euo pipefail

fail() { printf 'private Docker check: %s\n' "$*" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || fail 'must run as root inside the guest'
[[ -r /etc/os-release ]] || fail 'cannot identify guest OS'
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 24.04 && "$(uname -m)" == aarch64 ]] \
  || fail 'requires Ubuntu 24.04/aarch64 guest'

readonly DOCKER_KEY_FINGERPRINT="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
readonly UBUNTU_SNAPSHOT="20261211T000000Z"
install_trusted_bake() {
  tmpkey=$(mktemp)
  trap 'rm -f -- "$tmpkey"' EXIT
  curl --fail --location --silent --show-error https://download.docker.com/linux/ubuntu/gpg -o "$tmpkey"
  actual=$(gpg --batch --show-keys --with-colons "$tmpkey" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
  [[ "$actual" == "$DOCKER_KEY_FINGERPRINT" ]] || fail 'Docker repository key fingerprint mismatch'
  install -d -m 0755 /etc/apt/keyrings
  install -o root -g root -m 0644 "$tmpkey" /etc/apt/keyrings/docker.asc
  cat >/etc/apt/sources.list.d/docker.sources <<'EOF_DOCKER'
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
Architectures: arm64
Signed-By: /etc/apt/keyrings/docker.asc
EOF_DOCKER
  apt-get -S "$UBUNTU_SNAPSHOT" update
  DEBIAN_FRONTEND=noninteractive apt-get -y -S "$UBUNTU_SNAPSHOT" install \
    docker-ce=5:29.9.3-1~ubuntu.24.04~noble \
    docker-ce-cli=5:29.9.3-1~ubuntu.24.04~noble \
    containerd.io=2.4.3-1~ubuntu.24.04~noble \
    docker-buildx-plugin=0.39.1-1~ubuntu.24.04~noble \
    docker-compose-plugin=5.8.1-1~ubuntu.24.04~noble
  id admin >/dev/null 2>&1 || fail 'expected image account admin is missing'
  usermod -aG docker admin
  systemctl enable --now docker
}

if [[ "${1:-}" == "--install-trusted-bake" && $# == 1 ]]; then
  install_trusted_bake
elif [[ "${1:-}" != "--verify-installed" || $# != 1 ]]; then
  fail 'usage: install-private-docker.sh --verify-installed | --install-trusted-bake'
fi

check_package() {
  local package="$1" expected="$2" actual
  actual=$(dpkg-query -W -f='${Version}' "$package" 2>/dev/null) \
    || fail "private Docker package is missing: $package"
  [[ "$actual" == "$expected" ]] || fail "$package version mismatch: expected $expected, got $actual"
}
check_package docker-ce '5:29.9.3-1~ubuntu.24.04~noble'
check_package docker-ce-cli '5:29.9.3-1~ubuntu.24.04~noble'
check_package containerd.io '2.4.3-1~ubuntu.24.04~noble'
check_package docker-buildx-plugin '0.39.1-1~ubuntu.24.04~noble'
check_package docker-compose-plugin '5.8.1-1~ubuntu.24.04~noble'
command -v docker >/dev/null || fail 'private Docker CLI is missing'
systemctl is-active --quiet docker || fail 'private guest Docker daemon is not active'
runuser -u admin -- docker info >/dev/null 2>&1 \
  || fail 'private guest Docker daemon API is unavailable to the intended agent account'
printf 'private guest Docker versions and daemon access verified; docker group grants guest-root-equivalent authority; no host socket is used\n'
