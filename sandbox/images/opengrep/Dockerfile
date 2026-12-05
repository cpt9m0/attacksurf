# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Sandbox analyzer for curated SAST checks using Opengrep (ADR 0016, ADR 0018, #94).
# Same digest-pinned base as the root Dockerfile; Dependabot watches both.

FROM python:3.15-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928
LABEL org.opencontainers.image.title="attacksurf opengrep SAST analyzer" \
      org.opencontainers.image.description="Networkless Opengrep SAST scanner with curated rules for codebases."

ARG TARGETARCH
ARG OPENGREP_VERSION=2.0.0
ARG OPENGREP_SHA256_AMD64=37e93f4da5fd04a18c5c1febbdd12f7e98dfccd4d0c9cf2593bcb25eeb462da0
ARG OPENGREP_SHA256_ARM64=6257b65423a744b704af2ff9beeb8f222c2f6925236af386b56b031d4c06d6d8

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/scratch

RUN python -c "\
import hashlib, pathlib, platform, urllib.request; \
arch = '${TARGETARCH}' or {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]; \
targets = { \
    'amd64': ('opengrep_linux_x86', '${OPENGREP_SHA256_AMD64}'), \
    'arm64': ('opengrep_linux_aarch64', '${OPENGREP_SHA256_ARM64}'), \
}; \
assert arch in targets, f'unsupported arch: {arch}'; \
asset, expected = targets[arch]; \
url = f'https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/{asset}'; \
tmp = pathlib.Path('/tmp/opengrep'); \
urllib.request.urlretrieve(url, tmp); \
digest = hashlib.sha256(tmp.read_bytes()).hexdigest(); \
assert digest == expected, f'sha256 mismatch for {arch}: {digest}'; \
tmp.rename('/usr/local/bin/opengrep')" && \
    chmod 0755 /usr/local/bin/opengrep && \
    mkdir -p -m 0755 /opt/opengrep/rules /usr/share/licenses/opengrep

# 0755 keeps /opt/tools and subdirectories traversable for non-root USER 65532.
COPY --chmod=0755 src/attacksurf/sandbox_tools/ /opt/tools/attacksurf/sandbox_tools/
RUN : > /opt/tools/attacksurf/__init__.py && \
    chmod 0644 /opt/tools/attacksurf/__init__.py /opt/tools/attacksurf/sandbox_tools/*.py && \
    purelib=$(python -c "import sysconfig; print(sysconfig.get_path('purelib'))") && \
    ln -s /opt/tools/attacksurf "${purelib}/attacksurf"

COPY --chmod=0755 sandbox/images/opengrep/rules/ /opt/opengrep/rules/
COPY --chmod=0755 sandbox/images/opengrep/LICENSE-OPENGREP.txt /usr/share/licenses/opengrep/LICENSE
RUN chmod 0644 /opt/opengrep/rules/*.yaml /usr/share/licenses/opengrep/LICENSE

USER 65532:65532
