#!/usr/bin/env bash
# Deploy attacksurf to production from a fetched, clean checkout.
#
# This is the single entry point for pull-based CD: `attacksurf-deploy.timer` runs
# `attacksurf-deploy.service`, which runs this script as root, and humans run
# `sudo make deploy`. Mutually exclusive runs are guaranteed by the systemd unit's flock;
# do not add a second lock here (a nested flock on the same file would deadlock).
#
# Sequence:
#   1. bootstrap/refresh a git checkout in APP_DIR (/opt/attacksurf is a copied tree, not a
#      clone, so the first run turns it into a real checkout in place and keeps ignored files
#      such as deploy/attacksurf.env)
#   2. refuse to deploy from a dirty tree, from a commit that is not on origin/main, or from a
#      checkout that is stale relative to both origin/main and what production runs
#   3. hand over to the target commit's own copy of this script if it differs, then checkout the
#      target and build its images tagged with the short SHA
#   4. run the one-off `migrate` service, which uses the new code, before `web` is replaced
#   5. replace the long-running services (`up -d --wait`: no `down`, no `-v`, so postgres/redis
#      keep running with their pgdata volume intact)
#   6. smoke-test /healthz through the ingress; on failure roll back to the previously
#      deployed SHA (rebuild + up -d --wait) and exit non-zero
#   7. record the deployed SHA in /var/lib/attacksurf/deployed-sha and log it to stdout/journal
#
# Usage: sudo scripts/deploy.sh [SHA]        (default: origin/main)
#
# Environment overrides (all optional):
#   APP_DIR        checkout to deploy from            /opt/attacksurf
#   REPO_URL       upstream repository                https://github.com/cpt9m0/attacksurf.git
#   BRANCH         branch that may be deployed        main
#   COMPOSE_FILE   production compose file            compose.prod.yaml
#   STATE_DIR      deployed-SHA bookkeeping           /var/lib/attacksurf
#   HEALTH_ATTEMPTS / HEALTH_DELAY   smoke-test retries and pause in seconds (15 / 2)
set -eEuo pipefail

APP_DIR=${APP_DIR:-/opt/attacksurf}
REPO_URL=${REPO_URL:-https://github.com/cpt9m0/attacksurf.git}
BRANCH=${BRANCH:-main}
COMPOSE_FILE=${COMPOSE_FILE:-compose.prod.yaml}
STATE_DIR=${STATE_DIR:-/var/lib/attacksurf}
DEPLOYED_SHA_FILE=$STATE_DIR/deployed-sha
HEALTH_ATTEMPTS=${HEALTH_ATTEMPTS:-15}
HEALTH_DELAY=${HEALTH_DELAY:-2}

# Long-running services, derived from the compose file so a new worker needs no script
# edit. `migrate` is deliberately excluded: it is a one-off that runs before the stack is
# replaced, and `up -d` must never start it as a background service.
long_running_services() {
  compose config --services | grep -vx migrate
}

case "$COMPOSE_FILE" in
  /*) COMPOSE_PATH=$COMPOSE_FILE ;;
  *) COMPOSE_PATH=$APP_DIR/$COMPOSE_FILE ;;
esac

log() { printf '[deploy] %s\n' "$*"; }
die() {
  printf '[deploy] ERROR: %s\n' "$*" >&2
  exit 1
}

# The checkout may be owned by a different user than the one running the deploy: a fresh host is
# cloned or copied by a person while the timer runs as root, and git then refuses every command
# with "detected dubious ownership". Trust exactly APP_DIR for these calls, nothing else.
git_() { git -c safe.directory="$APP_DIR" -C "$APP_DIR" "$@"; }
compose() { docker compose --project-directory "$APP_DIR" -f "$COMPOSE_PATH" "$@"; }

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed 's/^# \{0,1\}//; /^set -euo/d'
}

# --- preconditions -----------------------------------------------------------

require_root() {
  [ "$(id -u)" -eq 0 ] || die "must run as root (sudo make deploy): it reads /etc/attacksurf and drives docker"
}

require_docker() {
  command -v docker >/dev/null 2>&1 || die "docker not found in PATH"
  docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not available"
}

# --- repository state --------------------------------------------------------

# /opt/attacksurf is a copied tree without .git, so a deploy has to create the checkout
# itself. `git init` + fetch + `checkout -f` converges the tree in place: tracked files that
# drifted are overwritten, ignored files (deploy/attacksurf.env) and untracked files are left
# alone. Nothing is ever cleaned, so a local file can never be deleted by a deploy.
prepare_repo() {
  if [ ! -d "$APP_DIR/.git" ]; then
    log "no git checkout in $APP_DIR; initializing one (first run)"
    mkdir -p "$APP_DIR"
    git init --quiet "$APP_DIR"
  fi

  local url
  if url=$(git_ remote get-url origin 2>/dev/null); then
    [ "$url" = "$REPO_URL" ] || { log "origin was $url; switching to $REPO_URL"; git_ remote set-url origin "$REPO_URL"; }
  else
    git_ remote add origin "$REPO_URL"
  fi

  log "fetching origin/$BRANCH"
  git_ fetch --quiet --prune origin "+refs/heads/$BRANCH:refs/remotes/origin/$BRANCH"
}

# Resolve the commit to deploy and refuse anything that is not merged into the deploy branch.
resolve_target() {
  local requested=${1:-} target
  if [ -n "$requested" ]; then
    target=$(git_ rev-parse --verify --quiet "$requested^{commit}") ||
      die "cannot resolve '$requested' to a commit in $APP_DIR"
  else
    target=$(git_ rev-parse --verify "refs/remotes/origin/$BRANCH^{commit}")
  fi
  git_ merge-base --is-ancestor "$target" "origin/$BRANCH" ||
    die "commit $target is not on origin/$BRANCH; only merged commits can be deployed"
  printf '%s' "$target"
}

# A deploy never discards work: a dirty tracked tree, local commits, or a checkout that is
# stale relative to what production runs are all refused. HEAD being behind origin/main is the
# *normal* state between two timer runs (the deploy itself moves it forward), so that alone is
# not an error. It is one when the checkout is strictly older than the deployed commit — the
# case where someone left the tree on an old commit — or when nothing is deployed yet and the
# checkout is not the tip.
check_checkout() {
  local head_sha=$1 main_sha=$2 deployed=$3
  [ -n "$head_sha" ] || return 0

  if [ -n "$(git_ status --porcelain --untracked-files=no)" ]; then
    git_ status --short --untracked-files=no >&2
    die "working tree in $APP_DIR is dirty; commit, stash or discard the changes first"
  fi

  git_ merge-base --is-ancestor "$head_sha" "$main_sha" ||
    die "HEAD ($head_sha) has commits that are not on origin/$BRANCH; refusing to discard them"

  [ "$head_sha" = "$main_sha" ] && return 0
  [ "$head_sha" = "$deployed" ] && return 0

  if [ -z "$deployed" ]; then
    die "HEAD ($head_sha) is behind origin/$BRANCH ($main_sha) and no deploy is recorded; refusing to deploy from a stale checkout"
  fi
  if git_ merge-base --is-ancestor "$head_sha" "$deployed"; then
    die "HEAD ($head_sha) is older than the deployed commit ($deployed); refusing to deploy from a stale checkout"
  fi
  # Newer than what prod runs but not the tip: an interrupted earlier deploy. The checkout
  # below fixes it, so this is not a reason to refuse.
  log "note: HEAD ($head_sha) is not the tip; moving to $main_sha"
}

# The script on disk belongs to whatever commit is checked out, and a rollback leaves the
# previous one there. An older script can miss host preparation that the target's compose file
# needs, so the target commit's own script does the deploy. Nothing is checked out first: that
# script runs its safety checks against the tree as it is. DEPLOY_HANDOFF limits this to once.
hand_off_to_target() {
  local target=$1 script next=$STATE_DIR/target-deploy.sh
  [ -z "${DEPLOY_HANDOFF:-}" ] || return 0
  script=$(git_ show "$target:scripts/deploy.sh") ||
    die "cannot read scripts/deploy.sh at $target; nothing was changed"
  [ "$script" != "$(cat "$0")" ] || return 0

  log "handing over to scripts/deploy.sh from $target"
  install -d -m 0755 "$STATE_DIR"
  # Renamed into place so that a script being executed is never rewritten under bash.
  printf '%s\n' "$script" >"$next.tmp"
  mv -f "$next.tmp" "$next"
  DEPLOY_HANDOFF=1 exec bash "$next" "$target"
}

# --- deployment steps --------------------------------------------------------

prepare_sandbox() {
  # Older rollback targets and alternate stacks need neither runsc nor analyzer images.
  local services staging=/var/lib/attacksurf/sandbox-staging refs ref
  services=$(compose config --services) || return 1
  grep -Fxq sandbox-proxy <<< "$services" || return 0
  if [[ -L "$staging" || ! -d "$staging" || $(stat -c '%u:%a' "$staging") != 10001:755 ]]; then
    log "ERROR: $staging must be a real directory owned by uid 10001 with mode 0755 (see docs/deployment.md)"
    return 1
  fi
  [ -S /var/run/docker.sock ] || { log 'ERROR: /var/run/docker.sock is missing'; return 1; }
  SANDBOX_DOCKER_GID=$(stat -Lc '%g' /var/run/docker.sock) || return 1
  export SANDBOX_DOCKER_GID
  if [ -z "$(docker info --format '{{with index .Runtimes "runsc"}}{{.Path}}{{end}}')" ]; then
    log 'ERROR: runsc is not registered; run scripts/install-runsc.sh before deploying'
    return 1
  fi
  refs=$(jq -er '
    if type == "object" and length > 0 and all(.[];
        type == "string" and test("^ghcr[.]io/cpt9m0/attacksurf-sandbox-[a-z0-9-]+@sha256:[0-9a-f]{64}$"))
    then .[] else error("expected a non-empty analyzer digest lock") end
  ' "$APP_DIR/sandbox-images.lock") || return 1
  while IFS= read -r ref; do
    docker image inspect "$ref" >/dev/null 2>&1 || docker pull "$ref" || return 1
    # Retain digest-only pulls when the deploy prunes dangling images.
    docker image tag "$ref" "${ref%@*}:${ref##*:}" || return 1
  done <<< "$refs"
}

seed_osv_snapshot() {
  # On a fresh deployment, attacksurf_osv starts empty until the daily 03:45 UTC beat task;
  # seed it on worker-passive before replacing services so code.deps never fails on first boot
  # (ADR 0018 keeps all OSV downloads on the passive worker).
  local rendered
  rendered=$(compose config) || return 1
  grep -Fq '/var/lib/attacksurf/osv' <<< "$rendered" || return 0
  if compose run --rm -T --no-deps --entrypoint test worker-passive \
      -f /var/lib/attacksurf/osv/current/snapshot.json; then
    return 0
  fi
  log "seeding initial OSV vulnerability snapshot on worker-passive"
  compose run --rm -T worker-passive \
    python -c "from attacksurf.workers.tasks.system import osv_sync; osv_sync()"
}

smoke() {
  local attempt
  for ((attempt = 1; attempt <= HEALTH_ATTEMPTS; attempt++)); do
    # Through Caddy, not loopback: this also proves the ingress can still reach the new web.
    if compose exec -T caddy wget -q -T 5 -O /dev/null "http://web:5000/healthz" 2>/dev/null; then
      log "smoke test passed (/healthz via caddy, attempt $attempt)"
      return 0
    fi
    sleep "$HEALTH_DELAY"
  done
  log "smoke test FAILED: /healthz was not reachable through caddy after $HEALTH_ATTEMPTS attempts"
  return 1
}

# Restore the previous version: rebuild the recorded SHA and put it back. Without a recorded
# SHA (the first CD deploy) fall back to the image the running container used, so the very
# first deploy is not a one-way door. Migrations are not reversed: schema changes are
# forward-only, and the previous code is expected to run against a migrated database.
rollback() {
  local reason=$1 prev_sha=$2 prev_image=$3 prev_short

  log "ROLLBACK: $reason"

  if [ -n "$prev_sha" ]; then
    prev_short=$(git_ rev-parse --short=12 "$prev_sha") || {
      log "CRITICAL: cannot resolve previous SHA $prev_sha; manual intervention required"
      return 1
    }
    log "rebuilding $prev_sha ($prev_short)"
    git_ checkout --quiet --force --detach "$prev_sha" || {
      log "CRITICAL: cannot check out $prev_sha; manual intervention required"
      return 1
    }
    export WEB_IMAGE="attacksurf-web:$prev_short"
    export SENTRY_RELEASE="$prev_short"
    compose build web || {
      log "CRITICAL: rebuild of $prev_sha failed; manual intervention required"
      return 1
    }
  elif [ -n "$prev_image" ] && docker image inspect "$prev_image" >/dev/null 2>&1; then
    log "no previous SHA recorded; restoring the pre-deploy image $prev_image"
    export WEB_IMAGE="$prev_image"
    export SENTRY_RELEASE=""
  else
    log "CRITICAL: no rollback target (no recorded SHA, no pre-deploy image); prod may be broken"
    return 1
  fi

  if ! prepare_sandbox; then
    log 'CRITICAL: rollback analyzer prerequisites failed; manual intervention required'
    return 1
  fi
  # The list comes from the file just checked out, so a rollback to a commit that predates a
  # service does not ask for a service that file does not define ("no such service"); orphan
  # containers from the failed release are removed.
  if ! compose up -d --wait --wait-timeout 300 --remove-orphans $(long_running_services); then
    log "CRITICAL: rollback to $WEB_IMAGE did not come up; manual intervention required"
    return 1
  fi

  if smoke; then
    log "rollback complete: $WEB_IMAGE is live again"
    return 0
  fi

  log "CRITICAL: rollback target $WEB_IMAGE also fails /healthz; manual intervention required"
  return 1
}

write_deployed_sha() {
  install -d -m 0755 "$STATE_DIR"
  printf '%s\n' "$1" >"$DEPLOYED_SHA_FILE.tmp"
  chmod 0644 "$DEPLOYED_SHA_FILE.tmp"
  mv -f "$DEPLOYED_SHA_FILE.tmp" "$DEPLOYED_SHA_FILE"
}

prune_old_images() {
  local current_image=$1 prev_image=${2:-} img
  while IFS= read -r img; do
    [ -n "$img" ] || continue
    [ "$img" = "$current_image" ] && continue
    [ -n "$prev_image" ] && [ "$img" = "$prev_image" ] && continue
    docker image rm "$img" >/dev/null 2>&1 || true
  done < <(docker image ls --format '{{.Repository}}:{{.Tag}}' 'attacksurf-web' 2>/dev/null || true)
  docker image prune -f >/dev/null 2>&1 || true
}

# --- main --------------------------------------------------------------------

main() {
  case "${1:-}" in
    -h | --help)
      usage
      exit 0
      ;;
  esac
  [ $# -le 1 ] || die "usage: deploy.sh [SHA]"

  require_root
  require_docker

  prepare_repo

  local main_sha target target_short deployed prev_sha prev_image web_container web_image=""
  main_sha=$(git_ rev-parse --verify "refs/remotes/origin/$BRANCH^{commit}")
  target=$(resolve_target "${1:-}")
  target_short=$(git_ rev-parse --short=12 "$target")
  export WEB_IMAGE="attacksurf-web:$target_short"
  export SENTRY_RELEASE="$target_short"

  deployed=$(cat "$DEPLOYED_SHA_FILE" 2>/dev/null || true)
  web_container=$(compose ps -q web 2>/dev/null | head -n1 || true)
  if [ -n "$web_container" ]; then
    prev_image=$(docker inspect --format '{{.Config.Image}}' "$web_container" 2>/dev/null || true)
    web_image=$prev_image
  fi
  prev_sha=$deployed

  check_checkout "$(git_ rev-parse --verify HEAD 2>/dev/null || true)" "$main_sha" "$deployed"
  hand_off_to_target "$target"

  log "deploying $target ($target_short), previously ${prev_sha:-none}"

  git_ checkout --quiet --force --detach "$target"
  [ "$(git_ rev-parse HEAD)" = "$target" ] || die "checkout did not land on $target"

  local untracked
  untracked=$(git_ ls-files --others --exclude-standard | tr '\n' ' ')
  [ -z "$untracked" ] || log "note: untracked files left in place: $untracked"

  [ -e "$APP_DIR/deploy/attacksurf.env" ] ||
    die "$APP_DIR/deploy/attacksurf.env is missing; it must be a symlink into /etc/attacksurf"
  compose config --quiet || die "$COMPOSE_PATH is not a valid compose file"

  # Idempotent: the target is what prod already runs, so there is nothing to build or replace.
  # Every long-running service must be up, not just web: a stopped worker would otherwise make
  # the timer report success forever while jobs stay queued (#174).
  if [ "$target" = "$deployed" ] && [ "$web_image" = "$WEB_IMAGE" ]; then
    expected=$(long_running_services | sort)
    running=$(compose ps --services --status running 2>/dev/null | sort || true)
    if [ -z "$(comm -23 <(printf '%s\n' "$expected") <(printf '%s\n' "$running"))" ]; then
      log "already deployed: $target ($WEB_IMAGE) is live; nothing to do"
      exit 0
    fi
    log "target $target is deployed but some services are not running; converging"
  fi

  prepare_sandbox || die 'sandbox prerequisites failed; the running stack was not replaced'

  log "building $WEB_IMAGE"
  compose build web
  # The Caddyfile is baked into its image, so a deploy that changes it has to rebuild Caddy.
  # Docker's cache makes this a no-op when nothing changed, and Compose then leaves the
  # running caddy container alone.
  compose build caddy

  # Migrate first, with the new code, while the old web is still serving. A failure here has
  # not touched web at all, so the previous version simply keeps running.
  log "running migrations (one-off migrate service)"
  if ! compose run --rm -T migrate; then
    log "ERROR: migration failed; web was not replaced, ${deployed:-the previous version} is still live"
    # Leave the checkout on what prod runs, so the next attempt starts from a known state.
    if [ -n "$prev_sha" ]; then
      git_ checkout --quiet --force --detach "$prev_sha" || log "WARNING: could not restore $prev_sha in $APP_DIR"
    fi
    exit 1
  fi

  if ! seed_osv_snapshot; then
    log "ERROR: initial OSV snapshot sync failed; web was not replaced, ${deployed:-the previous version} is still live"
    if [ -n "$prev_sha" ]; then
      git_ checkout --quiet --force --detach "$prev_sha" || log "WARNING: could not restore $prev_sha in $APP_DIR"
    fi
    exit 1
  fi

  log "replacing long-running services"
  if ! compose up -d --wait --wait-timeout 300 $(long_running_services); then
    rollback "compose up -d --wait failed" "$prev_sha" "$prev_image" || true
    exit 1
  fi

  if ! smoke; then
    rollback "post-deploy smoke test failed" "$prev_sha" "$prev_image" || true
    exit 1
  fi

  write_deployed_sha "$target"
  prune_old_images "$WEB_IMAGE" "$prev_image"
  log "deployed $target ($WEB_IMAGE) — recorded in $DEPLOYED_SHA_FILE"
}

# Unexpected failures (set -e) would otherwise leave only the failing command's own message in
# the journal; this names the line so the systemd log is actionable.
trap 'log "ERROR: deploy failed at line $LINENO"' ERR

main "$@"
