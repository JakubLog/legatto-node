# Test image for tests/ops: the target userland (Ubuntu 24.04, Python 3.12)
# plus the pinned age of versions.yml at its contract paths
# (/opt/legatto/sbin/{age,age-keygen}, as the base role installs it), qrencode,
# zbarimg and rsvg-convert to decode the printed QR codes back, and openssl
# for the test CA of the Kuma push test. Ubuntu's apt `age` (1.1, no
# post-quantum recipients) stays on PATH on purpose: the tools must refuse it
# when it sits at the contract path, and passphrase files they write must
# still open with it (an office opens its export with any age).
# The pinned binary is linux-amd64 (the servers); arm64 hosts run it through
# their amd64 emulation (OrbStack / Docker Desktop binfmt).
# Build context `contract` = contract/ of this repository (tests/ops/run.sh).
# Multi-arch index digest of ubuntu:24.04.
FROM docker.io/library/ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289 AS base
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 python3-yaml age qrencode zbar-tools librsvg2-bin openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

FROM base AS age
COPY fetch_age.py /tmp/fetch_age.py
COPY --from=contract versions.yml contract.yml /tmp/contract/
RUN python3 /tmp/fetch_age.py /tmp/contract

FROM base
COPY --from=age /opt/legatto/sbin/ /opt/legatto/sbin/
