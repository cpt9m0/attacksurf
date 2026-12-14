# 0043. Embedded secrets and endpoint extraction for binaries

- Status: accepted; amends [0018](0018-analysis-tool-images.md),
  [0035](0035-repository-secret-scanning.md), and
  [0036](0036-binary-static-analysis.md)
- Date: 2026-12-13

## Context
Uploaded native executables (ELF, PE, Mach-O) and mobile bundles (APK, IPA) share the
`binary_static` analysis profile (#101, #102, ADR 0036). Hardcoded credentials and backend
endpoints embedded in compiled binaries or mobile configuration resources leak access to APIs and
cloud infrastructure, and endpoints belonging to an organization's verified domains should feed into
the asset graph (`RelationKind.REFERENCES`, #96).

Running secret detection and endpoint extraction for binaries requires two decisions:
1. Whether to build and publish a separate gitleaks container image solely for binaries or reuse
   the existing pinned `gitleaks` analyzer image.
2. How to extract bounded strings safely across ELF, PE, Mach-O (thin and fat), APK, and IPA
   formats inside the networkless sandbox without running native disassembly or exceeding memory/CPU
   caps.

## Decision

### Reusing the `gitleaks` image via `AnalyzerSpec.image_key`
- `AnalyzerSpec` gains an optional `image_key: str | None = None` field (`sandbox_launcher/catalog.py`).
  When set, `load_catalog` resolves the image digest from `sandbox-images.lock` under `image_key`
  while preserving the analyzer's distinct `name` and fixed command.
- `CATALOG` adds `binary-secrets` with `image_key="gitleaks"`, `wall_time_seconds=180`, and
  command `("/usr/local/bin/python", "-I", "-m", "attacksurf.sandbox_tools.binary_secrets", "/input/artifact")`.
- This guarantees identical `gitleaks` v8.30.1 binary and `/opt/gitleaks/gitleaks.toml` rule
  definitions as `code.secrets` (#92, ADR 0035), requires no extra Dockerfile or `sandbox_proxy`
  policy changes, and maintains `ScopeGuard` separation (`binary.secrets` is granted only
  `{"binary-secrets"}`, never `"gitleaks"`).

### Bounded stdlib-only string extraction (`sandbox_tools/binary_strings.py`)
- Input files are opened with `O_NOFOLLOW | O_NONBLOCK`, verified as regular files under
  `MAX_INPUT_BYTES` (512 MiB), and classified by `sandbox_tools/detect.py`.
- **Native formats (`elf`, `pe`, `macho`, `macho_fat`)**: Pure-`struct` section parsers prioritize
  data/string sections (`.rodata*`, `.data*`, `.comment`, `.rdata`, `.rsrc`, `__TEXT,__cstring`,
  `__DATA,__cfstring`, `__TEXT,__ustring`, `__TEXT,__const`, `__DATA,__const`, `__DATA,__data`)
  and skip symbol/relocation tables (`SHT_NOBITS`, `SHT_SYMTAB`, `SHT_DYNSYM`, `SHT_REL*`,
  `.shstrtab`, `.note.*`), falling back to a bounded `"raw"` scan when section headers are absent.
  Each section is streamed in 1 MiB chunks with bounded trailing-run carry so ASCII and UTF-16LE
  secrets spanning chunk boundaries are neither split nor duplicated.
- **APK (`apk`)**: Bounded ZIP streaming rejects symlinks, unsafe paths, encrypted entries, and
  compression ratios exceeding `MAX_COMPRESSION_RATIO` (100:1 after 1 MiB). Extracts `classes*.dex`
  MUTF-8 string pools (skipping pure JVM class/method descriptors), `res/values*/strings.xml`
  (plain XML rejecting `<!DOCTYPE`/`<!ENTITY`, and binary `RES_XML_TYPE` string pools), and
  compiled `resources.arsc` (`RES_TABLE_TYPE` global string pool and `RES_TABLE_PACKAGE_TYPE`
  key/value string entries).
- **IPA (`ipa`)**: Bounded ZIP streaming extracts `Payload/*.app/**/*.plist` (XML rejecting
  `<!ENTITY` while permitting Apple `<!DOCTYPE plist ...>`, plus binary `bplist00` via stdlib
  `plistlib.loads`) and `Payload/*.app/**/*.json`, flattened with depth (32) and node (50,000)
  bounds.
- Extraction caps: 128 native sections, 16 MiB read / 2 MiB text output per section, 64 MiB total
  read / 8 MiB total text output, and 4,096 characters per extracted string. Text is written to
  opaque `/scratch/extracted/sNNNN.txt` files mapped back to `(source, encoding, in_config)`.

### Redaction, secret rules, and endpoint filtering
- `binary_secrets.py` runs `gitleaks dir /scratch/extracted` with the image's fixed config, empty
  ignore file, `--ignore-gitleaks-allow`, and scrubbed environment.
- Secret previews and source names use ADR 0035 redaction (`redact_preview`, `redact_path`), and
  raw secrets never leave `/scratch`. The worker key-hashes each unkeyed `sha256` with
  per-organization `HMAC-SHA256` (`SecretHasher`), producing `binary.secrets.<type>` findings
  sharing the canonical mapping in `scanners/secrets_rules.py`.
- `extract_binary_references` (`sandbox_tools/references.py`) extracts up to 100 static endpoints
  (scrubbed of any detected secret), prioritizing `in_config=True` sources (`strings.xml`,
  `resources.arsc`, IPA `.plist`/`.json`), excluding XML namespace hosts and RFC 2606 example
  domains, and filtering bare filenames and reverse-DNS package identifiers from native/DEX text.
- `binary.secrets` emits `binary.references.internal_host` (`INFO`, up to 20 internal hosts/private
  IPs) and `binary.network.cleartext_endpoint` (`INFO`, up to 20 non-loopback `http://` origins),
  and returns `static_references` so `persist_scan_output` / `record_static_references` creates
  `SUBDOMAIN`/`URL` assets and `RelationKind.REFERENCES` edges exclusively under the org's verified
  root domains.

### Pipeline integration
- `BINARY_STATIC_PROFILE` (`binary_static`) and `services/binaries.py` queue both `binary.native`
  and `binary.secrets` in `analysis.binary_static -> passive.diff -> passive.finalize`.
  `analysis_scans.py` retains the artifact until the final `analysis` job completes when
  `ARTIFACT_RETENTION_HOURS == 0`.

## Consequences
- Native executables and mobile packages automatically receive secret and endpoint analysis on
  upload without adding a separate analyzer container image.
- `sandbox-images.lock` requires a digest refresh whenever modules in `src/attacksurf/sandbox_tools/`
  change, since `gitleaks` and the other Go/tool images bundle `sandbox_tools/`.
- Encrypted IPAs (`cryptid=1`) and custom obfuscated string tables are not decrypted or emulated
  (epic #68 boundary).
