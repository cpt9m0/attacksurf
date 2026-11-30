# STATE

> Handoff for the next session. Overwritten at the end of every task; not a history log.

**Updated:** 2026-11-29 · **Branch:** `104-native-binary-components` · **Issue:** #104 (Identify third-party components in native binaries and flag CVEs)

## Status
Implemented #104 (`signatures.py` in `binary-native`, `Asset.details["components"]`, `binary.components.known_vulnerable` backed by #74 vuln intel, `elf_openssl_1_0_2k` fixture, tests, and docs); running verification gates before opening PR.

## Last task
- Merged #102 (`38827d2`, PR #220, ADR 0036) after CI + `@codex review` pass.
- Added `sandbox/images/binary-native/signatures.py`, shared `src/attacksurf/scanners/vuln_matching.py`, `src/attacksurf/scanners/binary/components.py`, `binary.components.known_vulnerable` rule, `BinaryNative` component extraction & CVE matching, and `elf_openssl_1_0_2k` fixture.

## Next step
Open PR for #104 (`Closes #104`), confirm all CI checks + `@codex review` pass, squash-merge, then report remaining Epic #68 issues blocked on Epic #67 (`#92`, `#93`, `#96`, `#98`, `#100`).

## Open threads
- Epic #68 issues #103, #105–#111 remain blocked on open Epic #67 issues (#92, #93, #96, #98, #100).
- `sandbox-images.lock` remains `{}` and `compose.prod.yaml` runs no sandbox services until #215.

## Notes for the next agent
- Committed #102/#104 fixtures live in `tests/fixtures/binary_native/` (`tests/fixtures/binaries/` is guarded separately by `tests/binary_fixtures.py`).
- Use `SCALE_BUDGET_SECONDS=180` for the full test suite on this 2-core dev machine.
