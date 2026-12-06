# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Sandbox step that reads the ownership proof file from a fetched Git pack (ADR 0016, ADR 0017, #89).
# Only the standard-library tools: no third-party program, so nothing else to license or pin.
# Same digest-pinned base as the root Dockerfile; Dependabot watches both.

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
LABEL org.opencontainers.image.title="attacksurf repo-verify step" \
      org.opencontainers.image.description="Networkless reader of the ownership proof file in a fetched Git pack."

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/scratch

# 0755 keeps /opt/tools and subdirectories traversable for non-root USER 65532.
COPY --chmod=0755 src/attacksurf/sandbox_tools/ /opt/tools/attacksurf/sandbox_tools/
RUN : > /opt/tools/attacksurf/__init__.py && \
    chmod 0644 /opt/tools/attacksurf/__init__.py /opt/tools/attacksurf/sandbox_tools/*.py && \
    purelib=$(python -c "import sysconfig; print(sysconfig.get_path('purelib'))") && \
    ln -s /opt/tools/attacksurf "${purelib}/attacksurf"

USER 65532:65532
