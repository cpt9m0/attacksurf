#!/usr/bin/env bash
# Print the candidate production lock, verify the committed lock, or publish the verified images.
# Use the digest-pinned BuildKit container from .github/workflows/ci.yml for identical digests.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mode=${1:---verify}
case "$mode" in --verify|--print-lock|--push) ;; *) exit 2 ;; esac
if [[ "$mode" == --push ]] && [[ ${GITHUB_EVENT_NAME:-} != push || ${GITHUB_REF:-} != refs/heads/main ]]; then
  echo 'Publishing is reserved for pushes to main.' >&2
  exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
registry=ghcr.io/cpt9m0/attacksurf-sandbox
analyzers=(binary-android binary-native gitleaks opengrep osv-scanner repo-verify trivy)

build() {
  local analyzer=$1 ref=$2 push=$3
  # Stable timestamps and no per-build attestations in the OCI index addressed by the lock.
  docker buildx build --platform linux/amd64,linux/arm64 --provenance=false --sbom=false \
    --build-arg SOURCE_DATE_EPOCH=0 \
    --output "type=image,push=$push,store=false,rewrite-timestamp=true,oci-mediatypes=true" \
    --metadata-file "$work/metadata.json" --tag "$ref" \
    -f "sandbox/images/$analyzer/Dockerfile" . >&2
  jq -er '."containerimage.digest" | select(test("^sha256:[0-9a-f]{64}$"))' "$work/metadata.json"
}

for analyzer in "${analyzers[@]}"; do
  repo=$registry-$analyzer
  digest=$(build "$analyzer" "$repo" false)
  jq -n --arg name "$analyzer" --arg ref "$repo@$digest" '{($name): $ref}'
done > "$work/refs.jsonl"
jq -s 'add' "$work/refs.jsonl" > "$work/sandbox-images.lock"

if [[ "$mode" == --print-lock ]]; then
  cat "$work/sandbox-images.lock"
  exit 0
fi
diff -u sandbox-images.lock "$work/sandbox-images.lock"
if [[ "$mode" == --push ]]; then
  for analyzer in "${analyzers[@]}"; do
    pinned=$(jq -er --arg name "$analyzer" '.[$name]' sandbox-images.lock)
    digest=${pinned#*@}
    # Retain the immutable index in GHCR without relying on a moving tag.
    actual=$(build "$analyzer" "${pinned%@*}:${digest/:/-}" true)
    [[ "$actual" == "$digest" ]] || { echo "Published digest differs for $analyzer" >&2; exit 1; }
  done
fi
