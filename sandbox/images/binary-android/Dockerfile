# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Sandbox analyzer for Android APK packages (ADR 0016, ADR 0018, #105).
# Same digest-pinned base as the root Dockerfile; Dependabot watches both.

FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
LABEL org.opencontainers.image.title="attacksurf binary-android analyzer" \
      org.opencontainers.image.description="Networkless androguard static analyzer for Android APK manifests, signing, and network security config."

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/scratch

# Normalize the mode on checkout-independent OCI builds (including group-writable worktrees).
COPY --chmod=0644 sandbox/images/binary-android/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-deps --no-compile --require-hashes --only-binary=:all: -r /tmp/requirements.txt && \
    rm -f /tmp/requirements.txt && \
    mkdir -p -m 0755 /usr/share/licenses/androguard /usr/share/licenses/apkinspector /opt/binary-android

COPY --chmod=0644 sandbox/images/binary-android/LICENSE-ANDROGUARD.txt /usr/share/licenses/androguard/LICENSE
COPY --chmod=0644 sandbox/images/binary-android/LICENSE-APKINSPECTOR.txt /usr/share/licenses/apkinspector/LICENSE
COPY --chmod=0755 sandbox/images/binary-android/analyze.py /opt/binary-android/analyze.py

USER 65532:65532
