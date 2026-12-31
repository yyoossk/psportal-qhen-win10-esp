#!/usr/bin/env bash
# mitmproxy 12.3.1+ (with --emudhra) is required by qhen_serve. Run as root.
set -euo pipefail
if [ -x /usr/bin/mitmdump ]; then
  echo "PREREQ_OK: mitmproxy already installed, skipping."
  /usr/bin/mitmdump --version
  echo "MITMPROXY_DONE"
  exit 0
fi
curl -fsSL https://downloads.mitmproxy.org/12.3.1/mitmproxy-12.3.1-linux-x86_64.tar.gz \
    -o /tmp/mitmproxy.tar.gz
tar -xzf /tmp/mitmproxy.tar.gz -C /usr/bin
rm -f /tmp/mitmproxy.tar.gz
/usr/bin/mitmdump --version
echo "MITMPROXY_DONE"
