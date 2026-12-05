# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Sandbox analyzer for vulnerable dependencies using osv-scanner offline (ADR 0016, ADR 0018, #93).
# Same digest-pinned multi-arch base as the root Dockerfile; Dependabot watches both.

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
LABEL org.opencontainers.image.title="attacksurf osv-scanner analyzer" \
      org.opencontainers.image.description="Networkless offline osv-scanner dependency vulnerability analyzer for repositories."

ARG OSV_SCANNER_VERSION=2.7.1
ARG OSV_SCANNER_SHA256_AMD64=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG OSV_SCANNER_SHA256_ARM64=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/scratch

RUN python -c "\
import hashlib, pathlib, platform, urllib.request; \
arch_map = { \
    'x86_64': ('amd64', '${OSV_SCANNER_SHA256_AMD64}'), \
    'amd64': ('amd64', '${OSV_SCANNER_SHA256_AMD64}'), \
    'aarch64': ('arm64', '${OSV_SCANNER_SHA256_ARM64}'), \
    'arm64': ('arm64', '${OSV_SCANNER_SHA256_ARM64}'), \
}; \
machine = platform.machine().lower(); \
assert machine in arch_map, f'unsupported arch: {machine}'; \
arch, expected = arch_map[machine]; \
url = f'https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_{arch}'; \
dst = pathlib.Path('/usr/local/bin/osv-scanner'); \
urllib.request.urlretrieve(url, dst); \
digest = hashlib.sha256(dst.read_bytes()).hexdigest(); \
assert digest == expected, f'sha256 mismatch for {arch}: {digest}'; \
dst.chmod(0o755)" && \
    mkdir -p -m 0755 /usr/share/licenses/osv-scanner

# 0755 keeps /opt/tools and subdirectories traversable for non-root USER 65532.
COPY --chmod=0755 src/attacksurf/sandbox_tools/ /opt/tools/attacksurf/sandbox_tools/
RUN : > /opt/tools/attacksurf/__init__.py && \
    chmod 0644 /opt/tools/attacksurf/__init__.py /opt/tools/attacksurf/sandbox_tools/*.py && \
    purelib=$(python -c "import sysconfig; print(sysconfig.get_path('purelib'))") && \
    ln -s /opt/tools/attacksurf "${purelib}/attacksurf"

COPY --chmod=0755 sandbox/images/osv-scanner/LICENSE-OSV-SCANNER.txt /usr/share/licenses/osv-scanner/LICENSE
RUN chmod 0644 /usr/share/licenses/osv-scanner/LICENSE

USER 65532:65532
