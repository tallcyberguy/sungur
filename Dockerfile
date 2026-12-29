# Sungur: one image for web + worker.
# Plaso comes from the GIFT PPA so the image builds natively on amd64 (server) and arm64 (Mac).

# masstin (AGPL-3.0, lateral movement / logons): built from source, headless (no viewer), because the
# release binaries need glibc 2.43 and Ubuntu 24.04 has 2.39. Pinned to the v1.5.1 commit.
FROM rust:1-bookworm AS masstin
ARG MASSTIN_COMMIT=e33cba812cb3aafd68eb2b7c04ec71c1ce86361d
ARG MASSTIN_SHA256=97c7e5ff9f778d27556ac64259c20840d730e0402d530c4d9d6f6abd89231c84
WORKDIR /src
RUN set -eux; \
    curl -fsSL -o m.tgz "https://github.com/jupyterj0nes/masstin/archive/${MASSTIN_COMMIT}.tar.gz"; \
    echo "${MASSTIN_SHA256}  m.tgz" | sha256sum -c -; \
    tar xzf m.tgz --strip-components=1; \
    cargo build --release --locked --no-default-features; \
    install -D target/release/masstin /out/masstin; cp LICENSE* /out/ 2>/dev/null || true

FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends software-properties-common gpg-agent curl unzip ca-certificates \
 && add-apt-repository -y ppa:gift/stable \
 && apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends plaso-tools python3-venv python3-pip \
 && apt-get purge -y -qq software-properties-common \
 && apt-get autoremove -y -qq && rm -rf /var/lib/apt/lists/*

# Detection tools, pinned by version and SHA-256 (a changed download fails the build). When bumping a version,
# take the new digests from the GitHub release page (asset "sha256:") or sha256sum the downloaded files.
ARG HAYABUSA_VERSION=4.5.2
ARG CHAINSAW_VERSION=2.18.1
ARG HAYABUSA_SHA256_AMD64=2e8b61c3ec33bb28648c8449a312a8cf83883052be8994cec6e811a65f12680f
ARG HAYABUSA_SHA256_ARM64=8a410dc682d3e45b776f00213bdfaee968d8e6ea17df598f43efc1d622dce4a8
ARG CHAINSAW_SHA256_AMD64=903c993dcf43455992863437b0215e6d79a7746d6a362c50401ed3373073f901
ARG CHAINSAW_SHA256_ARM64=207b2c2f1533b04f84c5ab337e5bc9c00527be21635106e747e9191f9772a6d0
ARG CHAINSAW_SRC_SHA256=68b9abf1037ab0460554cfc3fa1d2d79505204fa2fea2b2b0547e39d5a99603e
RUN set -eux; arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) H=lin-x64-gnu; C=x86_64-unknown-linux-gnu; HS="$HAYABUSA_SHA256_AMD64"; CS="$CHAINSAW_SHA256_AMD64" ;; \
      arm64) H=lin-aarch64-gnu; C=aarch64-unknown-linux-gnu; HS="$HAYABUSA_SHA256_ARM64"; CS="$CHAINSAW_SHA256_ARM64" ;; \
      *) echo "unsupported arch $arch"; exit 1 ;; \
    esac; \
    mkdir -p /opt/hayabusa /opt/chainsaw; cd /tmp; \
    curl -fsSL -o h.zip "https://github.com/Yamato-Security/hayabusa/releases/download/v${HAYABUSA_VERSION}/hayabusa-${HAYABUSA_VERSION}-${H}.zip"; \
    echo "${HS}  h.zip" | sha256sum -c -; \
    unzip -q h.zip -d /opt/hayabusa; mv "/opt/hayabusa/hayabusa-${HAYABUSA_VERSION}-${H}" /opt/hayabusa/hayabusa; \
    curl -fsSL -o c.tgz "https://github.com/WithSecureLabs/chainsaw/releases/download/v${CHAINSAW_VERSION}/chainsaw_${C}.tar.gz"; \
    echo "${CS}  c.tgz" | sha256sum -c -; \
    tar xzf c.tgz; mv chainsaw/chainsaw /opt/chainsaw/chainsaw; \
    curl -fsSL -o src.tgz "https://github.com/WithSecureLabs/chainsaw/archive/refs/tags/v${CHAINSAW_VERSION}.tar.gz"; \
    echo "${CHAINSAW_SRC_SHA256}  src.tgz" | sha256sum -c -; \
    tar xzf src.tgz; mv "chainsaw-${CHAINSAW_VERSION}/rules" /opt/chainsaw/rules; cp "chainsaw-${CHAINSAW_VERSION}/LICENCE" /opt/chainsaw/; \
    chmod -R a+rX /opt/hayabusa /opt/chainsaw; rm -rf /tmp/*; \
    printf 'hayabusa %s\nchainsaw %s\nmasstin 1.5.1\n' "$HAYABUSA_VERSION" "$CHAINSAW_VERSION" > /opt/TOOL_VERSIONS

# Reference lists (refreshed on every rebuild; LISTS_DATE busts the cache).
ARG LISTS_DATE=2026-12-09
RUN set -eux; mkdir -p /opt/lists; cd /opt/lists; \
    curl -fsSL -o lolrmm.json https://lolrmm.io/api/rmm_tools.json; \
    curl -fsSL -o loldrivers.json https://www.loldrivers.io/api/drivers.json; \
    curl -fsSL -o filename-iocs.txt https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/filename-iocs.txt; \
    curl -fsSL -o offensive_tool_keyword.csv https://raw.githubusercontent.com/mthcht/ThreatHunting-Keywords/main/offensive_tool_keyword_endpoint_detection.csv; \
    curl -fsSL -o greyware_tool_keyword.csv https://raw.githubusercontent.com/mthcht/ThreatHunting-Keywords/main/greyware_tool_keyword_endpoint_detection.csv; \
    echo "$LISTS_DATE" > VERSION; chmod -R a+rX /opt/lists

COPY --from=masstin /out/ /opt/masstin/

# CyberChef (Apache-2.0, GCHQ): served at /cyberchef/ behind Sungur's login, offline. Pinned release + SHA-256;
# the pre-compressed .gz/.br copies are dropped (StaticFiles does not use them).
ARG CYBERCHEF_VERSION=11.7.0
ARG CYBERCHEF_ZIP=CyberChef_2380912b8dc8bff57db7bee5826f03ce1ea9cbba.zip
ARG CYBERCHEF_SHA256=8860c4eea8b35e6a1d2ab1ad34a207494787fdce4141f7b60b8b3837fb3a7acd
RUN set -eux; cd /tmp; \
    curl -fsSL -o cc.zip "https://github.com/gchq/CyberChef/releases/download/v${CYBERCHEF_VERSION}/${CYBERCHEF_ZIP}"; \
    echo "${CYBERCHEF_SHA256}  cc.zip" | sha256sum -c -; \
    mkdir -p /opt/cyberchef; unzip -q cc.zip -d /opt/cyberchef; rm cc.zip; cd /opt/cyberchef; \
    mv "CyberChef_v${CYBERCHEF_VERSION}.html" index.html; find . \( -name '*.gz' -o -name '*.br' \) -delete; \
    curl -fsSL -o LICENSE "https://raw.githubusercontent.com/gchq/CyberChef/v${CYBERCHEF_VERSION}/LICENSE"; \
    chmod -R a+rX /opt/cyberchef; echo "cyberchef ${CYBERCHEF_VERSION}" >> /opt/TOOL_VERSIONS

# 7-Zip: event logs often arrive as .7z (separate layer so the heavy layers above stay cached)
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends 7zip && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
# --system-site-packages: the venv sees the PPA's plaso Python package
RUN python3 -m venv --system-site-packages /opt/venv \
 && /opt/venv/bin/pip install -q --no-cache-dir -r /tmp/requirements.txt

# Volatility 3 symbol packs (Windows, Linux, Mac): the worker runs with no network (compose
# network_mode: none), so vol cannot download PDBs/ISF at runtime. The packs are rolling releases with
# no stable checksum, so they are pinned by date (SYMBOLS_DATE busts the cache) rather than SHA-256.
# vol reads *.zip in its symbols dir directly, so they are dropped in unextracted. Windows is ~GBs and
# dominates image size. A Linux image whose kernel is not in linux.zip still needs a per-kernel ISF.
ARG SYMBOLS_DATE=2026-12-29
RUN set -eux; \
    SYMDIR="$(/opt/venv/bin/python -c 'import os, volatility3; print(os.path.join(os.path.dirname(volatility3.__file__), "symbols"))')"; \
    mkdir -p "$SYMDIR"; cd "$SYMDIR"; \
    for pack in windows linux mac; do \
      curl -fsSL -o "$pack.zip" "https://downloads.volatilityfoundation.org/volatility3/symbols/$pack.zip"; \
    done; \
    echo "$SYMBOLS_DATE" > SYMBOLS_VERSION; chmod -R a+rX "$SYMDIR"; \
    /opt/venv/bin/vol --help >/dev/null; echo "volatility3 2.28.2 (symbols $SYMBOLS_DATE)" >> /opt/TOOL_VERSIONS
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 SUNGUR_DATA=/data
COPY app /srv/app
WORKDIR /srv
USER 1000:1000
# web: the sign-in page answers over HTTPS (app/health.py). worker, hxsync and tisync turn it off in compose.
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 CMD ["python", "-m", "app.health"]
