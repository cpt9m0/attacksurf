# syntax=docker/dockerfile:1
# Sandbox analyzer for CI/CD, Dockerfile, and IaC config checks using trivy (ADR 0016, ADR 0018, #95).
# Same digest-pinned base as the root Dockerfile; Dependabot watches both.

FROM python:3.15-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928
LABEL org.opencontainers.image.title="attacksurf trivy config analyzer" \
      org.opencontainers.image.description="Networkless CI/CD, Dockerfile, and Trivy IaC config scanner for codebases."

ARG TARGETARCH
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SHA256_AMD64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG TRIVY_SHA256_ARM64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/scratch

RUN python -c "\
import hashlib, pathlib, platform, tarfile, urllib.request; \
arch = '${TARGETARCH}' or {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]; \
targets = { \
    'amd64': ('Linux-64bit', '${TRIVY_SHA256_AMD64}'), \
    'arm64': ('Linux-ARM64', '${TRIVY_SHA256_ARM64}'), \
}; \
assert arch in targets, f'unsupported arch: {arch}'; \
suffix, expected = targets[arch]; \
url = f'https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_{suffix}.tar.gz'; \
tgz = pathlib.Path('/tmp/trivy.tar.gz'); \
urllib.request.urlretrieve(url, tgz); \
digest = hashlib.sha256(tgz.read_bytes()).hexdigest(); \
assert digest == expected, f'sha256 mismatch for {arch}: {digest}'; \
tarfile.open(tgz, 'r:gz').extract('trivy', '/usr/local/bin', filter='data'); \
tgz.unlink()" && \
    chmod 0755 /usr/local/bin/trivy && \
    mkdir -p -m 0755 /usr/share/licenses/trivy

# 0755 keeps /opt/tools and subdirectories traversable for non-root USER 65532.
COPY --chmod=0755 src/attacksurf/sandbox_tools/ /opt/tools/attacksurf/sandbox_tools/
RUN : > /opt/tools/attacksurf/__init__.py && \
    chmod 0644 /opt/tools/attacksurf/__init__.py /opt/tools/attacksurf/sandbox_tools/*.py && \
    purelib=$(python -c "import sysconfig; print(sysconfig.get_path('purelib'))") && \
    ln -s /opt/tools/attacksurf "${purelib}/attacksurf"

COPY --chmod=0755 sandbox/images/trivy/LICENSE-TRIVY.txt /usr/share/licenses/trivy/LICENSE
RUN chmod 0644 /usr/share/licenses/trivy/LICENSE

USER 65532:65532
