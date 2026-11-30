#!/usr/bin/env bash
# Build the sandbox analyzer images locally or in CI (ADR 0016, 0018, 0035).
#
# Every directory under sandbox/images/ holding a Dockerfile is one image. Each is built from the
# repository root with `docker build -f <Dockerfile> .` (each Dockerfile has an allow-list
# Dockerfile.dockerignore so secrets and unrelated files stay out of the build context) and
# tagged attacksurf-sandbox-<name>:ci. The tag is only a handle: the sandbox proxy accepts the bare
# image ID, so nothing is pushed and no registry is needed.
#
# Usage: scripts/build-sandbox-images.sh [--write-lock <path>] [name ...]
#
# Output: one "<name> <image id>" line per image on stdout; Docker's build output goes to stderr.
set -euo pipefail

CALLER_PWD="$PWD"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

IMAGES_DIR=sandbox/images
TAG_PREFIX=attacksurf-sandbox-

die() {
  printf 'build-sandbox-images: %s\n' "$*" >&2
  exit 1
}

write_lock=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --write-lock)
      [ "$#" -ge 2 ] || die "--write-lock requires a path"
      [ -n "$2" ] || die "--write-lock path must not be empty"
      if [[ "$2" == /* ]]; then
        write_lock="$2"
      else
        write_lock="$CALLER_PWD/$2"
      fi
      shift 2
      ;;
    --)
      shift
      break
      ;;
    -*)
      die "unknown option: $1"
      ;;
    *)
      break
      ;;
  esac
done

available=()
for dockerfile in "$IMAGES_DIR"/*/Dockerfile; do
  [ -f "$dockerfile" ] || continue
  dir=${dockerfile%/Dockerfile}
  available+=("${dir##*/}")
done
[ "${#available[@]}" -gt 0 ] || die "no images under $IMAGES_DIR"

if [ "$#" -gt 0 ]; then
  names=("$@")
else
  names=("${available[@]}")
fi

# Check every name before building anything, so a typo fails fast and builds nothing.
for name in "${names[@]}"; do
  found=
  for candidate in "${available[@]}"; do
    [ "$candidate" = "$name" ] && found=1
  done
  [ -n "$found" ] || die "unknown image: $name (available: ${available[*]})"
done

lock_entries=()
for name in "${names[@]}"; do
  tag=$TAG_PREFIX$name:ci
  docker build --tag "$tag" -f "$IMAGES_DIR/$name/Dockerfile" . >&2
  image_id=$(docker image inspect --format '{{.Id}}' "$tag")
  # A different shape (say a tag or a name) would be refused later by the proxy policy.
  [[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || die "unexpected image ID for $name"
  printf '%s %s\n' "$name" "$image_id"
  lock_entries+=("$(printf '  "%s": "%s"' "$name" "$image_id")")
done

if [ -n "$write_lock" ]; then
  lock_dir=$(dirname "$write_lock")
  mkdir -p "$lock_dir"
  tmp_lock=$(mktemp "$lock_dir/.images.lock.XXXXXX")
  trap 'rm -f "$tmp_lock"' EXIT
  {
    printf '{\n'
    for i in "${!lock_entries[@]}"; do
      if [ "$i" -gt 0 ]; then
        printf ',\n'
      fi
      printf '%s' "${lock_entries[$i]}"
    done
    printf '\n}\n'
  } > "$tmp_lock"
  mv "$tmp_lock" "$write_lock"
  trap - EXIT
fi
