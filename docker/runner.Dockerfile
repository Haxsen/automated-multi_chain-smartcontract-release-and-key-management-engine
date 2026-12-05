# syntax=docker/dockerfile:1
# ─────────────────────────────────────────────────────────────────────────────
# Hermetic release runner: pinned Foundry + pinned solc + hash-locked Python deps,
# running as an unprivileged user. Base images are pinned by digest (supply chain).
# ─────────────────────────────────────────────────────────────────────────────
FROM ghcr.io/foundry-rs/foundry:v1.9.0@sha256:3a392c18f9b16e665e932de159fb6fa9ed972c4b4352f2f76a1a8c7ca9b57d39 AS foundry

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

LABEL org.opencontainers.image.title="release-engine-runner" \
      org.opencontainers.image.description="Multi-chain smart contract release & key management engine"

# openssl >= 3.5 (Debian trixie) provides native FIPS 204 ML-DSA for the PQ attestation.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates openssl \
 && rm -rf /var/lib/apt/lists/* \
 # The workspace is bind-mounted with a different owner; git must still read provenance.
 && git config --system --add safe.directory '*'

COPY --from=foundry /usr/local/bin/forge /usr/local/bin/cast /usr/local/bin/anvil /usr/local/bin/

COPY engine/requirements-aws.lock /tmp/requirements-aws.lock
RUN pip install --no-cache-dir --require-hashes --root-user-action=ignore -r /tmp/requirements-aws.lock \
 && rm /tmp/requirements-aws.lock

COPY engine/release_engine /opt/engine/release_engine
ENV PYTHONPATH=/opt/engine \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RELEASE_CONFIG=/workspace/release.toml

RUN groupadd --gid 10001 release && useradd --uid 10001 --gid 10001 --create-home release
USER release
# Fixed HOME so the image also works under an arbitrary --user uid (e.g. CI runners map
# the workspace owner's uid), which has no passwd entry and therefore no home directory.
ENV HOME=/home/release

# Pre-install the pinned solc so releases never download a compiler at deploy time.
COPY --chown=release:release contracts /tmp/warm
RUN cd /tmp/warm && forge build --quiet && rm -rf /tmp/warm \
 && chmod -R a+rX /home/release

WORKDIR /workspace
ENTRYPOINT ["python", "-m", "release_engine"]
CMD ["--help"]
