#!/usr/bin/env bash
# Tailnet compatibility of the pinned server side (Headscale + Tailscale from
# contract/versions.yml, as on every office server) with office-device clients:
#   pinned  the same pinned Tailscale
#   latest  the newest stable Tailscale (pkgs.tailscale.com), which phones and laptops
#           install by themselves
# Each client joins as tag:office-device and must (1) get a TSMP pong through WireGuard and
# (2) fetch an HTTP page from the server's tailnet address. A disco ping alone is not enough:
# with Headscale 0.29.7 a Tailscale 1.106 client answered disco pings but never completed a
# WireGuard handshake with the 1.104 server (canary, 2026-12-05).
# Needs: docker (linux/amd64; NET_ADMIN and /dev/net/tun), yq, curl, python3. Exit 0 = PASS.
# Usage: tests/compat/run.sh [pinned|latest ...]   (default: pinned latest)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
versions="$repo/contract/versions.yml"
cache="${LEGATTO_TEST_CACHE:-$HOME/.cache/legatto/debs}"
net="legatto-compat"
subnet="172.31.241.0/24"
srv_ip="172.31.241.10"
clients=("$@")
[[ ${#clients[@]} -gt 0 ]] || clients=(pinned latest)

for tool in docker yq curl python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "tests/compat: missing tool: $tool" >&2; exit 1; }
done

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

pinned_file() {  # download a pinned .deb into the cache once, check its sha256, print its name
  local url want file
  url="$(yq -r ".legatto_debs.$1.url" "$versions")"
  want="$(yq -r ".legatto_debs.$1.sha256" "$versions")"
  file="$(basename "$url")"
  [[ -f "$cache/$file" ]] || curl -fsSL --proto '=https' -o "$cache/$file" "$url"
  [[ "$(sha256 "$cache/$file")" == "$want" ]] || { echo "tests/compat: sha256 mismatch for $file" >&2; exit 1; }
  echo "$file"
}

mkdir -p "$cache"
work="$(mktemp -d "${TMPDIR:-/tmp}/legatto-compat.XXXXXX")"
containers=()
cleanup() {
  for c in "${containers[@]+"${containers[@]}"}"; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

hs_deb="$(pinned_file headscale)"
ts_deb="$(pinned_file tailscale)"
build() {  # build <tag> <files...> -- <docker build args...>
  local tag="$1"; shift
  local ctx="$work/$tag"; mkdir -p "$ctx"
  while [[ "$1" != "--" ]]; do cp "$1" "$ctx/"; shift; done; shift
  docker build --quiet --platform linux/amd64 -t "legatto-compat-$tag:test" -f "$here/Dockerfile" "$@" "$ctx" >/dev/null
}
build srv "$cache/$hs_deb" "$cache/$ts_deb" -- \
  --build-arg "HEADSCALE_DEB=$hs_deb" --build-arg "HEADSCALE_SHA256=$(yq -r .legatto_debs.headscale.sha256 "$versions")" \
  --build-arg "TAILSCALE_DEB=$ts_deb" --build-arg "TAILSCALE_SHA256=$(yq -r .legatto_debs.tailscale.sha256 "$versions")"

docker network rm "$net" >/dev/null 2>&1 || true
docker network create --subnet "$subnet" "$net" >/dev/null
run_node() {  # run_node <name> <image> [ip]
  local args=(--detach --platform linux/amd64 --name "$1" --network "$net" --cap-add NET_ADMIN --device /dev/net/tun
              -v "$here:/compat:ro")
  [[ -z "${3:-}" ]] || args+=(--ip "$3")
  containers+=("$1")
  docker run "${args[@]}" "$2" sleep infinity >/dev/null
}

run_node legatto-compat-srv legatto-compat-srv:test "$srv_ip"
docker exec legatto-compat-srv bash /compat/node.sh server "$srv_ip"
srv_ts4="$(docker exec legatto-compat-srv tailscale ip -4)"
echo "server: headscale $(yq -r .legatto_debs.headscale.version "$versions"), tailscale $(docker exec legatto-compat-srv tailscale version | head -1), $srv_ts4"

failed=0
for kind in "${clients[@]}"; do
  case "$kind" in
    pinned)
      build "client-$kind" "$cache/$ts_deb" -- \
        --build-arg "TAILSCALE_DEB=$ts_deb" --build-arg "TAILSCALE_SHA256=$(yq -r .legatto_debs.tailscale.sha256 "$versions")" ;;
    latest)
      tgz="$(curl -fsSL 'https://pkgs.tailscale.com/stable/?mode=json' | python3 -c 'import json,sys; print(json.load(sys.stdin)["Tarballs"]["amd64"])')"
      [[ -f "$cache/$tgz" ]] || curl -fsSL --proto '=https' -o "$cache/$tgz" "https://pkgs.tailscale.com/stable/$tgz"
      build "client-$kind" "$cache/$tgz" -- --build-arg "TAILSCALE_TGZ=$tgz" ;;
    *) echo "tests/compat: unknown client $kind (pinned|latest)" >&2; exit 2 ;;
  esac
  name="legatto-compat-$kind"
  run_node "$name" "legatto-compat-client-$kind:test"
  key="$(docker exec legatto-compat-srv headscale preauthkeys create --tags tag:office-device --expiration 10m --output json \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')"
  version="$(docker exec "$name" tailscale version | head -1)"
  if docker exec -e LEGATTO_KEY="$key" "$name" bash /compat/node.sh client "$srv_ip" "$srv_ts4"; then
    echo "PASS client $kind (tailscale $version)"
  else
    echo "FAIL client $kind (tailscale $version)"
    docker exec legatto-compat-srv tail -n 30 /var/log/tailscaled.log || true
    failed=1
  fi
done
if [[ $failed != 0 ]]; then echo "FAIL compat"; exit 1; fi
echo "PASS compat"
