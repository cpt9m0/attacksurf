# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-12-04 · **Branch:** `95-ci-iac` · **Issue:** #95

## Status
PR #230 (#95) adds CI/CD, Dockerfile, and IaC config scanning, addresses the final two Codex findings (non-IaC exclusion in `incomplete_coverage` and adjacent colons after quoted flow-mapping keys), and refreshes `sandbox-images.lock` to match the final `sandbox_tools` tree.

## Last task
- Excluded known non-IaC lockfiles/tooling manifests and non-Kubernetes JSON files from `incomplete_coverage` rejection in `sandbox_tools/config.py`.
- Supported adjacent colons after quoted keys in YAML flow mappings (plus top-level JSON workflows and multiline flow comments/escapes) in `sandbox_tools/ci_checks.py`.
- Refreshed `gitleaks` and `trivy` digests in `sandbox-images.lock` from CI `analyzer-lock` output and resolved the two open Codex review threads.

## Next step
Confirm CI green and a clean hosted Codex review on the final PR #230 head, then squash-merge to `main` and move on to the next roadmap issue (#90 / #216).

## Open threads
- First production rollout needs `runsc`, an owned staging root, and pull access to the GHCR
  packages, including Trivy. See `docs/deployment.md`.
- Fetched Git packs still can't be analyzed or rescanned until #216.

## Notes for the next agent
- GitHub write/`gh` for this repo is on `ubuntu@lili` (`100.107.90.84`); put
  `/home/ubuntu/.local/bin` on PATH before remote pre-commit/pre-push hooks (`uv`).
- Lili has no local Postgres for pre-push; publish via a fresh temp clone + `gh` credentials
  after focused tests pass on the authoring host.
