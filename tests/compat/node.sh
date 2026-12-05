#!/usr/bin/env bash
# Inside a tests/compat container.
#   node.sh server <srv-ip>                 Headscale + tag:server node + HTTP on the tailnet address
#   node.sh client <srv-ip> <srv-ts4>       join as tag:office-device ($LEGATTO_KEY), prove the path
set -euo pipefail

start_tailscaled() {
  mkdir -p /var/lib/tailscale /run/tailscale
  TS_NO_LOGS_NO_SUPPORT=true tailscaled --state=/var/lib/tailscale/tailscaled.state \
    --socket=/run/tailscale/tailscaled.sock --port=41641 --no-logs-no-support >/var/log/tailscaled.log 2>&1 &
  for _ in $(seq 1 30); do [ -S /run/tailscale/tailscaled.sock ] && return 0; sleep 1; done
  echo "tailscaled did not start" >&2; tail -n 20 /var/log/tailscaled.log >&2; return 1
}

up() {  # up <auth-key> <hostname> <srv-ip>
  tailscale up --reset --login-server="http://$3:8080" --auth-key="$1" --hostname="$2" \
    --netfilter-mode=off --accept-dns=false --accept-routes=false --timeout=120s
}

case "$1" in
server)
  ip="$2"
  mkdir -p /var/lib/headscale /var/run/headscale /etc/headscale
  python3 - "$ip" <<'EOF'
import sys, yaml
cfg = yaml.safe_load(open("/etc/headscale/config.yaml"))  # the defaults shipped in the .deb
ip = sys.argv[1]
cfg["server_url"] = f"http://{ip}:8080"
cfg["listen_addr"] = f"{ip}:8080"
cfg["derp"]["server"]["enabled"] = False       # the embedded DERP needs TLS
cfg["derp"]["urls"] = []
cfg["derp"]["paths"] = ["/etc/headscale/derp.yaml"]
cfg["derp"]["auto_update_enabled"] = False
cfg["disable_check_updates"] = True
cfg["dns"]["magic_dns"] = False
cfg["dns"]["override_local_dns"] = False
cfg["dns"]["nameservers"] = {"global": []}
cfg["policy"] = {"mode": "file", "path": "/etc/headscale/policy.hujson"}
yaml.safe_dump(cfg, open("/etc/headscale/config.yaml", "w"))
EOF
  # No relay: one STUN-only node on this container (tests/compat/stun.py). Nodes on the
  # container network connect directly; netcheck gets its STUN answer and does not rebind.
  python3 /compat/stun.py "$ip" >/var/log/stun.log 2>&1 &
  cat > /etc/headscale/derp.yaml <<EOF
regions:
  900:
    regionid: 900
    regioncode: test
    regionname: test STUN only
    nodes:
      - name: 900a
        regionid: 900
        hostname: compat-stun
        ipv4: $ip
        ipv6: none
        stunport: 3478
        stunonly: true
EOF
  # Same shape as the office policy: office devices reach the server, never the reverse.
  cat > /etc/headscale/policy.hujson <<'EOF'
{
  "tagOwners": {"tag:server": [], "tag:office-device": []},
  "grants": [{"src": ["tag:office-device"], "dst": ["tag:server"], "ip": ["tcp:8443"]}],
  "ssh": [],
  "randomizeClientPort": false,
}
EOF
  headscale serve >/var/log/headscale.log 2>&1 &
  for _ in $(seq 1 60); do [ -S /var/run/headscale/headscale.sock ] && break; sleep 1; done
  start_tailscaled
  key="$(headscale preauthkeys create --tags tag:server --expiration 10m --output json \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')"
  up "$key" compat-srv "$ip"
  ts4="$(tailscale ip -4)"
  mkdir -p /srv/www && echo legatto-compat-ok > /srv/www/index.html
  (cd /srv/www && python3 -m http.server 8443 --bind "$ts4" >/var/log/http.log 2>&1 &)
  ;;
client)
  ip="$2"; srv_ts4="$3"
  start_tailscaled
  up "$LEGATTO_KEY" compat-client "$ip"
  # TSMP goes through WireGuard (a disco ping does not) and is answered by tailscaled itself.
  ok=""
  for _ in $(seq 1 12); do
    if tailscale ping --tsmp -c 1 --timeout 5s "$srv_ts4" >/tmp/ping.log 2>&1; then ok=1; break; fi
    sleep 2
  done
  cat /tmp/ping.log
  [ -n "$ok" ] || { echo "no TSMP pong from the server"; exit 1; }
  body="$(curl -fsS --max-time 15 "http://$srv_ts4:8443/")"
  [ "$body" = "legatto-compat-ok" ] || { echo "unexpected HTTP answer: $body"; exit 1; }
  echo "HTTP over the tailnet: ok"
  ;;
*)
  echo "usage: node.sh server|client ..." >&2; exit 2 ;;
esac
