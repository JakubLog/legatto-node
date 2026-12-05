# Tailnet compatibility test (tests/compat/run.sh): Ubuntu 24.04 amd64 with Headscale and
# Tailscale. The server image gets the .deb files pinned in contract/versions.yml (sha256
# checked again here); the client image gets either the same pinned Tailscale or the newest
# stable release from pkgs.tailscale.com, which office devices (iOS, Android, macOS) install
# by themselves. Build context: a directory holding the downloaded files (run.sh).
FROM ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289

ARG HEADSCALE_DEB=""
ARG HEADSCALE_SHA256=""
ARG TAILSCALE_DEB=""
ARG TAILSCALE_SHA256=""
ARG TAILSCALE_TGZ=""

ENV DEBIAN_FRONTEND=noninteractive
COPY . /tmp/in/
RUN set -eu; cd /tmp/in; \
    if [ -n "$HEADSCALE_DEB" ]; then echo "$HEADSCALE_SHA256  $HEADSCALE_DEB" | sha256sum -c -; fi; \
    if [ -n "$TAILSCALE_DEB" ]; then echo "$TAILSCALE_SHA256  $TAILSCALE_DEB" | sha256sum -c -; fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends python3 python3-yaml iproute2 iptables curl ca-certificates \
      ${HEADSCALE_DEB:+./$HEADSCALE_DEB} ${TAILSCALE_DEB:+./$TAILSCALE_DEB}; \
    if [ -n "$TAILSCALE_TGZ" ]; then \
      tar -xzf "$TAILSCALE_TGZ"; install -m 0755 tailscale_*/tailscale tailscale_*/tailscaled /usr/local/bin/; \
    fi; \
    rm -rf /var/lib/apt/lists/* /tmp/in
