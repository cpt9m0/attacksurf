#!/usr/bin/env bash
# Install the pinned gVisor release (runsc) and register it with Docker, on a
# production VPS or a sandbox CI runner (ADR 0016, 0018). Docker reloads its config.
#
# To upgrade: pick a release at least two weeks old, update both architecture checksums and
# the publish date (gvisor.tar.zstd.sha512 beside each tarball), and send through review.
#
# Usage: scripts/install-runsc.sh    (amd64 or arm64 Linux with Docker and sudo)
set -euo pipefail

# Tag release-20261109.0, published 2026-11-11.
GVISOR_RELEASE=20261109
TARBALL=gvisor.tar.zstd
INSTALL_DIR=/usr/local/bin

die() {
  printf 'install-runsc: %s\n' "$*" >&2
  exit 1
}

arch=$(uname -m)
case "$arch" in
  x86_64) GVISOR_SHA512=0a0041fd862f4ea3042a9db8d41c742f48a01f909699adc2a0256e46d85e53f97b82b9fd154b3dce636f62b8d557677639f91c77d13f3f875ff9fa535275393c ;;
  aarch64) GVISOR_SHA512=a0b5d911512ef5fe70e833821e653a90c4d06c7027246ee49423f1d2fe2b2a509389a637797248958b90e49a069bb079ecde860efe1871b1d980ec0fe17e18ac ;;
  *) die "no pinned build for $arch" ;;
esac
URL=https://storage.googleapis.com/gvisor/releases/release/$GVISOR_RELEASE/$arch/$TARBALL

version_matches() {
  local version
  version=$("$INSTALL_DIR/runsc" --version 2>/dev/null) || return 1
  [[ $version == *"release-$GVISOR_RELEASE.0"* ]]
}
registered() {
  local runtime
  runtime=$(sudo docker info --format '{{with index .Runtimes "runsc"}}{{.Path}}{{end}}') || return 1
  [[ $runtime == "$INSTALL_DIR/runsc" ]]
}
if version_matches && registered; then
  printf 'install-runsc: pinned runsc already installed and registered\n'
  exit 0
fi

for tool in curl sha512sum tar zstd sudo docker systemctl; do
  command -v "$tool" >/dev/null || die "missing tool: $tool"
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 \
  --output "$work/$TARBALL" "$URL"

# Checked against the pinned value, not a downloaded .sha512 file: whoever could replace the
# tarball could replace that too. Nothing is unpacked or installed before this passes.
printf '%s  %s\n' "$GVISOR_SHA512" "$work/$TARBALL" | sha512sum --check --strict --status ||
  die "checksum mismatch for $TARBALL: nothing was installed"

mkdir "$work/release"
tar --zstd --extract --file "$work/$TARBALL" --directory "$work/release"
# runsc looks for its sidecar binaries in gvisor-bin/ next to itself.
sudo install -m 0755 "$work/release/runsc" "$work/release/containerd-shim-runsc-v1" "$INSTALL_DIR/"
sudo cp -R "$work/release/gvisor-bin" "$INSTALL_DIR/"

version_matches || die "installed runsc is not the pinned version"

# By default `runsc install` downloads any missing sidecar, outside the pinned checksum.
sudo "$INSTALL_DIR/runsc" install --download-sidecars=NEVER --require-sidecars=ALWAYS
sudo systemctl reload docker

for ((attempt=0; attempt<10; attempt++)); do
  if registered; then
    printf 'install-runsc: runsc release-%s.0 is registered with Docker\n' "$GVISOR_RELEASE"
    exit 0
  fi
  sleep 1
done
die "Docker did not register $INSTALL_DIR/runsc after reload"
