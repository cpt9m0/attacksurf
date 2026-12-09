# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Sandbox analyzer for hardcoded secrets in repository trees and fetched history (ADR 0018, #216).
# Same digest-pinned base as the root Dockerfile; Dependabot watches both.

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
LABEL org.opencontainers.image.title="attacksurf gitleaks analyzer" \
      org.opencontainers.image.description="Networkless gitleaks secret scanner for repository trees and fetched history."

ARG TARGETARCH
ARG GITLEAKS_VERSION=8.30.1
ARG GIT_VERSION=1:2.47.3-0+deb13u1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/scratch

# Date the signed package indexes as well as the Git package for stable image digests.
ARG DEBIAN_SNAPSHOT=20261209T000000Z
RUN sed -e "s|http://deb.debian.org/debian|https://snapshot.debian.org/archive/debian|" \
        -e "s|URIs: \(.*\)$|URIs: \1/${DEBIAN_SNAPSHOT}/|" \
        /etc/apt/sources.list.d/debian.sources > /tmp/git.sources && \
    apt-get -o Dir::Etc::sourcelist=/tmp/git.sources -o Dir::Etc::sourceparts=- \
        -o Acquire::Check-Valid-Until=false update && \
    apt-get -o Dir::Etc::sourcelist=/tmp/git.sources -o Dir::Etc::sourceparts=- \
        install -y --no-install-recommends "git=${GIT_VERSION}" && \
    rm -rf /tmp/git.sources /var/lib/apt/lists/* /var/log/apt/* /var/log/dpkg.log \
        /var/cache/ldconfig/aux-cache

RUN python -c "\
import hashlib, pathlib, tarfile, urllib.request; \
arch, expected = { \
    'amd64': ('x64', '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb'), \
    'arm64': ('arm64', 'e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080'), \
}['${TARGETARCH}']; \
url = 'https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_' + arch + '.tar.gz'; \
tgz = pathlib.Path('/tmp/gitleaks.tar.gz'); \
urllib.request.urlretrieve(url, tgz); \
digest = hashlib.sha256(tgz.read_bytes()).hexdigest(); \
assert digest == expected, f'sha256 mismatch: {digest}'; \
tarfile.open(tgz, 'r:gz').extract('gitleaks', '/usr/local/bin', filter='data'); \
tgz.unlink()" && \
    chmod 0755 /usr/local/bin/gitleaks && \
    mkdir -p -m 0755 /opt/gitleaks /usr/share/licenses/gitleaks

# 0755 keeps /opt/tools and subdirectories traversable for non-root USER 65532.
COPY --chmod=0755 src/attacksurf/sandbox_tools/ /opt/tools/attacksurf/sandbox_tools/
RUN : > /opt/tools/attacksurf/__init__.py && \
    chmod 0644 /opt/tools/attacksurf/__init__.py /opt/tools/attacksurf/sandbox_tools/*.py && \
    purelib=$(python -c "import sysconfig; print(sysconfig.get_path('purelib'))") && \
    ln -s /opt/tools/attacksurf "${purelib}/attacksurf"

COPY --chmod=0755 sandbox/images/gitleaks/gitleaks.toml /opt/gitleaks/gitleaks.toml
COPY --chmod=0755 sandbox/images/gitleaks/gitleaksignore /opt/gitleaks/gitleaksignore
COPY --chmod=0755 sandbox/images/gitleaks/LICENSE-GITLEAKS.txt /usr/share/licenses/gitleaks/LICENSE
RUN chmod 0644 /opt/gitleaks/gitleaks.toml /opt/gitleaks/gitleaksignore /usr/share/licenses/gitleaks/LICENSE

USER 65532:65532
