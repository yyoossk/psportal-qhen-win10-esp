#!/usr/bin/env bash
# Q-HEN host prerequisites (run as root) - matches the Q-HEN README
# "System Packages" list. Idempotent (apt skips what is installed).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
timeout 1800 apt-get update -o DPkg::Lock::Timeout=600
timeout 1800 apt-get install -y -o APT::Status-Fd=1 -o DPkg::Lock::Timeout=600 --no-install-recommends \
    build-essential git curl unzip xz-utils python3 ca-certificates \
    clang llvm lld make e2fsprogs util-linux default-jdk-headless adb \
    network-manager dnsmasq-base iptables iw
timeout 600 apt-get clean
echo "APT_DONE"
