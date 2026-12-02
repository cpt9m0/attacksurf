# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Sandbox analyzer for native executables: ELF, PE, and Mach-O (ADR 0016, ADR 0018, #102).
# Same digest-pinned base as the root Dockerfile; Dependabot watches both.

FROM python:3.15-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928
LABEL org.opencontainers.image.title="attacksurf binary-native analyzer" \
      org.opencontainers.image.description="Networkless LIEF static analyzer for ELF, PE, and Mach-O binaries."

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/scratch

# Normalize the mode on checkout-independent OCI builds (including group-writable worktrees).
COPY --chmod=0644 sandbox/images/binary-native/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --no-deps --no-compile --require-hashes --only-binary=:all: -r /tmp/requirements.txt && \
    rm -f /tmp/requirements.txt && \
    mkdir -p -m 0755 /usr/share/licenses/lief /opt/binary-native

COPY --chmod=0644 sandbox/images/binary-native/LICENSE-LIEF.txt /usr/share/licenses/lief/LICENSE
COPY --chmod=0644 sandbox/images/binary-native/signatures.py /opt/binary-native/signatures.py
COPY --chmod=0755 sandbox/images/binary-native/analyze.py /opt/binary-native/analyze.py

USER 65532:65532
