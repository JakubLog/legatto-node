#!/usr/bin/env bash
# Regenerates tests/pq/fixtures/interop.json (ML-DSA-65 signatures from OpenSSL and
# @noble/post-quantum). Manual step, not part of tests/pq/run.sh.
# Needs: OpenSSL >= 3.5 ($OPENSSL, default Homebrew openssl@3), node >= 20, npm.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
openssl="${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}"
noble_version=0.7.1   # same exact pin as legatto-app and worker/package.json

"$openssl" list -signature-algorithms | grep -q ML-DSA-65 || { echo "$openssl has no ML-DSA-65 (need >= 3.5)" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$here/generate-interop.mjs" "$work/"
(cd "$work" && npm init -y >/dev/null && npm install --silent --no-audit --no-fund "@noble/post-quantum@$noble_version" >/dev/null)
node "$work/generate-interop.mjs" "$openssl" "$here/interop.json" "$noble_version"
echo "wrote $here/interop.json"
