#!/usr/bin/env bash
# Q-HEN host prerequisites (run as root) - matches the Q-HEN README
# "System Packages" list. Idempotent (apt skips what is installed).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y -o APT::Status-Fd=1 --no-install-recommends \
    build-essential git curl unzip xz-utils python3 ca-certificates \
    clang llvm lld make e2fsprogs util-linux default-jdk-headless adb \
    network-manager dnsmasq-base iptables iw
apt-get clean
echo "APT_DONE"
