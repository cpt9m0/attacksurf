# Security model

attacksurf is a defensive tool that sends traffic to the internet on behalf of users and handles
their security data. Both make it a target. These rules apply to all code.

## Responsible use

See the full [Responsible Use Policy and Terms](responsible-use.md). In short:

- **Passive checks** (public DNS, read-only authoritative SOA/DNSKEY probes, Certificate
  Transparency, RDAP) may run on any registered domain.
- **Active checks** (zone transfer now; TLS inspection and fixed-request website checks per
  [ADR 0033](adr/0033-website-network-grants.md)) run **only on assets whose ownership is
  verified** (DNS TXT token, ADR 0014). ScopeGuard enforces this; scanners cannot bypass it.
  Website checks use `GET`/`HEAD`/`OPTIONS` only, reviewed path allowlists (never payloads,
  fuzzing, crawling, or auth attempts), per-target rate limits, an identifying `User-Agent`, and
  a global `ACTIVE_SCANS_ENABLED` kill switch (default `false`). A proof is a
  `_attacksurf-verify.<root>` TXT record with a random per-asset token; it is due for re-check
  after 20 hours, revoked if the record is absent after its expiry, and expires for the gate
  after a day without a successful check (ADR 0015). Zone-discovery failures trigger retries
  rather than falling back to an unconfirmed parent zone.
- **Takeover detection (#18)** only *observes*: dangling CNAME/NS candidates come from public
  DNS answers, and the one confirmation probe is a single passive GET of the scanned asset
  itself, classified as an active (`TARGET`) check so it too runs only on verified assets.
  The response is matched against known "unclaimed instance" signatures; nothing is ever
  registered, claimed or written to a third-party service.
- **DNS hygiene (#19)** only *observes*. The authoritative probes are single read-only
  SOA/DNSKEY queries to the scanned zone's own nameservers (validated public addresses); the
  only active check is one AXFR request per nameserver of a **verified** zone apex, and only the
  number of records in the first response is kept — zone content is never stored. RDAP is
  queried only for the scanned domain's registration, through IANA's bootstrap registry.
- **Scheduled rescans (#27)** run only the internal `dns_scheduled` profile: read-only
  `dns.resolve`, `dns.email` and `dns.dnssec` through ScopeGuard. There is no CT discovery, no
  target HTTP, no zone transfer and no sandbox analysis, and resolution still obeys the same
  per-root `MAX_DISCOVERED_ASSETS` cap as `dns_passive`. The profile is absent from the
  user-selectable `PROFILES`, so neither the UI nor `/api/v1` can ask for it. Schedules are
  tenant-scoped and only an org admin can change one.
- **Out of scope, always:** exploitation, brute forcing, credential attacks, DoS, actually
  claiming takeover-able resources, and scanning of third-party targets.

## Protecting the platform

| Threat | Control |
|---|---|
| SSRF via user targets, redirects, custom LLM `base_url` | ScopeGuard (ADR 0013) validates every scanner target: public Suffix only (bundled PSL, no fetch), no single-label or internal names (`localhost`, `.local`, `.corp`, `.internal`, …), no IP literals. Resolved answers must all be public (RFC1918, loopback, link-local incl. `169.254.169.254`, CGNAT, multicast, reserved, ULA, IPv6 mapped/6to4/NAT64 equivalents). The safe HTTP client pins the validated address, keeps `Host`/SNI, re-checks the scanner's grant before the first request and every redirect hop, ignores env proxies, and caps time and body size — the ceiling applies to the *decoded* body, so a compressed response can't expand past it, and a plugin-supplied limit cannot raise it. Custom org LLM `base_url` values go through `infra.scope_guard.validate_llm_base_url` both on save and before connecting: embedded `user:pass@` credentials, queries, fragments, private/internal hostnames and resolved private/metadata IPs are rejected, and `https` is required unless a hostname is explicitly allowlisted via `LLM_ALLOWED_BASE_HOSTS`. Both `AnthropicProvider` and `OpenAICompatProvider` instantiate `DefaultHttpxClient` with `follow_redirects=False` and `trust_env=False` (no redirect hops or env proxy overrides), and `_DeadlineBackend.connect_tcp` re-checks all resolved socket addresses with `domain.scope.check_addresses` immediately before dialing unless `allow_private_base_url=True` (instance config or an allowlisted org host). A `TARGET` HTTP grant always requires verified ownership, whatever the plugin declares. Scanners may only contact declared public data services; active checks (target HTTP) require a verified, unexpired ownership proof |
| SSRF via authoritative probes or RDAP | Nameservers come from the resolver, and every one of their addresses is validated with the scan-target policy before a query; answers are read, never followed, and AXFR only targets a name that owns NS records itself. RDAP base URLs come from IANA's bootstrap, must be `https`, and are reached through the same pinned client; only the scanned domain's registration is requested (ADR 0026) |
| Website active checks & TLS inspection *(ADR 0033, planned #70–#79)* | Verified targets only (root DNS TXT proof, ADR 0014); global `ACTIVE_SCANS_ENABLED=false` default; dedicated `worker-active` on an isolated egress network; `GET`/`HEAD`/`OPTIONS` only, curated web-port allowlist, code-reviewed `http_paths` allowlist (≤ 50), bounded redirects, and guarded `ctx.runtime.tls` (`ssl` banned in scanners); per-target Redis rate & concurrency limits and identifying `User-Agent`; never payloads, fuzzing, crawling, auth attempts, or raw `.env` secret values |
| SSRF via the ownership check | The check follows a zone's nameservers, which the domain's owner controls. Every nameserver address is validated with the scan-target policy (no private, loopback, link-local/metadata, multicast or reserved ranges) and an internal-only delegation simply fails; replies are read, never followed, and only a direct TXT record for the exact name counts. Bounded: 3 nameservers, 2 s each, 64 KiB responses (ADR 0014) |
| Cross-tenant data access | `org_id` on every tenant row, scoped queries, an isolation test per endpoint; links between tenant rows (asset parent and relations, scans, jobs, findings, evidence) use composite foreign keys `(id, org_id)`, so the database itself rejects a link to another org's row; Postgres RLS later. Global reference tables `vuln_cves`, `vuln_cpe_ranges`, and `vuln_sync_state` (#74) are explicitly non-tenant and read-only to tenants (public CVE/KEV/EPSS catalog only, no org data); `NVD_API_KEY` is a `SecretStr`, never logged, and stripped cleanly by `SafeHttpClient` on cross-origin redirects; `passive.vulnintel_sync` restricts HTTPS egress to `services.nvd.nist.gov`, `www.cisa.gov`, and `api.first.org` with DNS public-address validation before dialing, `16 MiB` response caps, truncated-payload rejection, and NVD quota pacing |
| XSS from scan data (TXT records, HTML, banners) | Jinja autoescape, never `|safe` on scan data; CSP `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'` (no `unsafe-inline`/`unsafe-eval`; Alpine CSP build; a test rejects inline script/style/handlers in rendered pages) |
| CSRF | Flask-WTF `CSRFProtect` on every POST/PUT/PATCH/DELETE: hidden `csrf_token` in forms, `X-CSRFToken` header for HTMX via `<body hx-headers>`; `SameSite=Lax` session cookie; logout is POST-only |
| Clickjacking, sniffing, downgrade | `X-Frame-Options: DENY` + `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, HSTS in prod (`web/security.py`) |
| Tampered front-end dependencies | HTMX/Alpine vendored from verified npm tarballs, pinned by `static/vendor/SHA256SUMS` (checked by a test) |
| Oversized or disguised uploads | every request body is capped at 2 MiB by the app (`MAX_CONTENT_LENGTH`) and at 2 MB by Caddy; only `POST /assets/upload`, `POST /assets/upload-binary`, and `POST /binaries/<id>/versions` get `ARTIFACT_MAX_BYTES` plus 64 KiB of multipart framing, set before CSRF reads the form, so Werkzeug stops reading at the cap (413) and `store_artifact` enforces the exact artifact size and org quota again while encrypting; the upload must start with zip, gzip, bzip2, xz or tar magic bytes (415 otherwise) and is never parsed or extracted outside the sandbox; the file name only yields a slug (`[a-z0-9._-]`, 64 chars) for the asset value and is otherwise kept for display without path or control characters (255 chars) and shown escaped; CSRF, login and 20 uploads per user per hour (one allowance shared by all upload endpoints) apply; without `APP_ENCRYPTION_KEY` uploads are refused; the rate limit and the missing-key refusal are decided from the request headers, before the body ceiling is raised, so a refused request never gets a large body read; `analysis.code_scan` (`services.code_scans.run_code_scan`, ADR 0035, #93, #94, #95) verifies tenant, asset, and `ArtifactKind.REPO` before staging, runs the sequential code scanners (`code.secrets` via the networkless `gitleaks` sandbox, `code.config` via the networkless `trivy` sandbox with pure-Python GitHub Actions/Dockerfile checks and offline `trivy config` ignoring repo `.trivyignore`, `code.deps` via the networkless `osv-scanner` sandbox against a fresh read-only OSV snapshot, and `code.sast` via the networkless `opengrep` sandbox with curated first-party rules, vendored/minified/generated/large skips, per-rule/per-repo caps, and secret-redacted ≤ 10-line snippets), drops raw secrets inside the sandbox (including `ENV`/`ARG` secret values in Dockerfiles) while returning only bounded previews and unkeyed SHA-256 digests that the worker keys with per-org HMAC (`HmacSecretHasher`), unstages in `finally`, and deletes the artifact once the last analysis job succeeds when `ARTIFACT_RETENTION_HOURS=0`; code findings stay excluded from AI triage/summary until #98/#99/#100. Known gaps: Werkzeug spools an accepted upload to a temp file in the web container (plaintext, removed when the request ends) before it is encrypted; an upload that fails in storage (too large, quota) leaves its empty repo asset (#87) |
| Uploaded binaries and mobile apps (#101, #102, #104) | same route gates as archives (body ceiling, CSRF, login, rate limit, encryption key); the upload must start with ELF, `MZ`, Mach-O, universal Mach-O or zip magic bytes (415 otherwise, before anything is stored or any asset exists); the app and workers never execute, emulate, parse, unpack or decrypt it: the web process only hashes it, and the asset value is that SHA-256, so no attacker-chosen text becomes an identifier; the file name is kept for display only (last path component, no control characters, 255 chars) and always rendered escaped; the stored artifact's digest must equal the hashed one or it is deleted; `analysis.binary_static` (`services.binary_scans.run_binary_scan`, ADR 0036) verifies tenant, asset, and `ArtifactKind.BINARY` before staging, passes the staged artifact to the networkless `binary-native` LIEF + `signatures.py` sandbox (with bounded overlapping chunk scans and anchor evaluation limits; `ScopeGuard` refuses non-`analysis` or networked scanners on `binary` assets), matches extracted component versions in-process against the local read-only NVD/KEV/EPSS catalog, unstages in `finally`, and deletes the artifact on success when `ARTIFACT_RETENTION_HOURS=0`; binary findings enter AI triage (`triage/v4`, #109) and binary risk summaries (`binary_summary/v1`, #110) with normalized metadata and findings only (never bytes, disassembly, or full strings dumps); the org quota is checked before the asset is created. Known gaps: the leading-bytes gate lets through anything with a matching magic (a Java class file, any zip, a DOS program), which the sandbox rejects cleanly (`unsupported_format`/`corrupt_binary`) and fails the scan without partial results; the same file uploaded twice is stored twice (two artifacts, both counted against the quota); an upload that fails after the quota check (storage unavailable, digest mismatch, a concurrent upload taking the last of the quota) leaves its binary asset without an artifact, and for a re-upload the newer file name |
| Information leaks in errors | error pages show static text only; 500s show the request ID, details go to logs |
| Credentials in asset values | URL assets with `user:pass@` are rejected, never stored; error messages don't echo them |
| Endpoints embedded in uploaded code or binaries (#96, #103, #105, #107, #108) | Extracted without network access. URL userinfo, paths, queries, fragments and source snippets are not exported; matches containing detected secrets are dropped inside the sandbox. Only the upload's org can provide the live DNS proof that allows a discovered hostname or origin to enter its asset graph. IP literals and out-of-scope endpoints stay informational and render as escaped plain text on `/binaries/<id>`. Normal ScopeGuard checks still apply to any later scan. |
| Prompt injection via scan data | scan data enters prompts only through `ai/untrusted.scan_data_block`: one JSON document in `<scan_data>` tags with `<`, `>`, `&` and non-ASCII escaped (no value can close the block or hide invisible characters) and strings, collections and nesting capped; output is schema-validated (extra fields rejected); AI cannot take actions |
| Secret leakage / forged sessions | env vars and connection URLs typed as `SecretStr` (masked in repr); `ENV=prod` refuses to start unless `SECRET_KEY` is ≥ 32 chars and not a placeholder such as `change-me`; org API keys are encrypted in the DB via `infra.crypto.SecretCipher` (AES-256-GCM under `APP_ENCRYPTION_KEY`, bound with `org_id` AAD, supporting decryption via `APP_ENCRYPTION_OLD_KEYS` for key rotation, with `api_key_last4` stored separately); settings errors never print the rejected value; structlog redacts secret-looking keys (`api_key`, `base_url`, URL credentials, `encryption_key`, `old_keys`, etc.); stored keys are never returned or rendered back in full |
| Stored artifacts read from disk, a backup or the sandbox mount | every uploaded/fetched artifact is encrypted in chunks with AES-256-GCM under its own random key, which is wrapped by `APP_ENCRYPTION_KEY` (bound to org and artifact ID) and kept in the `artifacts` row, never on disk; a changed, truncated, reordered or swapped file fails authentication; deleting an artifact, or the asset/org it belongs to, removes that key, so a leftover file can't be decrypted; ciphertext lives in `ARTIFACT_STORE_ROOT`, which may not overlap the sandbox-mounted `SANDBOX_ARTIFACT_ROOT`; plaintext exists only while staged for one run (stale copies swept after 1 h); per-artifact size and per-org quota are enforced while reading; without the key storage refuses to store or read but still deletes; retention defaults to delete-after-analysis with a 24 h ceiling. Known gaps: `APP_ENCRYPTION_KEY` is not required at boot and artifact keys do not yet rotate via `APP_ENCRYPTION_OLD_KEYS` (org API keys do); prod runs `beat`, `worker-passive`, and `worker-ai`; prod keeps ciphertext in the `artifact-store` volume, which is not backed up (ADR 0028) |
| Malicious archive | `sandbox_tools.extract` runs only inside the sandbox (via `sandbox_tools.secrets` for `#212`), never in a worker: its own loop over zip and tar(.gz/.bz2/.xz) entries (format by magic bytes) that never creates links and writes files `0600`, directories `0700`, so setuid/setgid/sticky bits don't survive; symlinks, hard links, device nodes and FIFOs are skipped with a reason in the manifest; absolute paths, `..`, NUL, backslash or undecodable names, duplicate paths (including a file under an earlier link or file), corrupt or truncated archives, a tar that doesn't end in zero blocks up to the end of its stream, a zip entry whose deflate stream ends before or after its declared size, a zip directory entry that carries data, old-GNU sparse tar members, zip local headers that differ from the central directory, encrypted zip entries and compression methods other than stored/deflate reject the whole artifact and remove what was written, because a partial tree would read as clean; caps (512 MiB total, 64 MiB per file, 100,000 entries counting files, skipped entries and every directory created, depth 32, 200 bytes written per archive byte) count bytes as they are written, never declared sizes, and for tar the same size budget (plus 4 KiB of header room per entry) covers every decompressed byte the parser reads, including members it skips; a zip entry is a directory only if its name ends in `/`, so a directory mode can't hide a file; any other parser failure is a rejection; nested archives stay files. Known gaps: zip data not listed in the central directory is ignored; a tar extension header is held in memory up to that size budget and a huge zip central directory has no cap, so the sandbox memory limit is what stops them (ADR 0017) |
| Repository fetch abuse (SSRF, `git` transports) *(later)* | no `git` binary with network access: smart HTTP in Python over the pinned safe client; exact-match forge allowlist in code; URLs rebuilt from a validated `host/path`; no redirects; dumb HTTP refused; size and time caps; the pack is stored unparsed; analysis waits for ownership proof (ADR 0017) |
| GitHub push rescan authorization (#91, ADR 0040) | Schedules only signed, deduplicated default-branch pushes matched to an active tenant installation and imported repository ID. Tokens are restricted to one immutable repository ID and sent only to its canonical `github.com` smart-HTTP URL through ScopeGuard. Installation proof is checked again before analysis. |
| GitHub App tokens, callback forgery & webhooks (#90) | `GITHUB_APP_PRIVATE_KEY`, `GITHUB_APP_CLIENT_SECRET`, and `GITHUB_WEBHOOK_SECRET` are `SecretStr` (validated at startup without echoing secrets); RS256 App JWTs (PyJWT) are signed per call with a 9 min expiry; outbound GitHub calls use an explicit `services` grant locked to `https://api.github.com` and `https://github.com/login/oauth/access_token` on port 443 through the DNS-pinned `SafeHttpClient` with zero redirects (`allow_post=True` stays off on all scanner clients); installation tokens are minted on demand per job (`services.github_app.mint_repo_fetch_token`, single-repo `contents: read`), masked in `__repr__`/`__str__`, and never persisted to DB, cache, session, or logs; admin connect binds a single-use 32-byte `state` token to `(org_id, user_id, issued_at)` in the signed session cookie (15 min TTL, constant-time check), exchanges GitHub's one-time OAuth `code` for an ephemeral user token (never stored), verifies `installation_id` is in the caller's `GET /user/installations`, and requires installation-wide authority (`GET /user` owner match for personal accounts; active `admin` role in `GET /user/memberships/orgs/{org}` for organizations) before binding `org_id` (403 otherwise); connect redirects via `HX-Redirect` to keep CSP `form-action 'self'` strict; `installation_id` is globally unique so one org cannot claim another org's installation; HTTP 403 rate limits are distinguished from explicit suspension responses; repo import verifies every selected repo against the installation's live accessible list from GitHub; `POST /webhooks/github` fails closed when `GITHUB_WEBHOOK_SECRET` is unset and verifies `X-Hub-Signature-256` in constant time |
| Log injection | client `X-Request-ID` accepted only if it matches `[A-Za-z0-9-]{1,64}`, otherwise replaced; structured (JSON) logs |
| Malicious uploads | never executed or built; static analysis only, in a fresh gVisor container per job started by `sandbox-launcher` through `sandbox-proxy`, the only holder of the Docker socket, which rejects any create request outside the sandbox policy, acts only on containers it created, and turns off container logging so tool output never lands on the host (ADR 0016); its only read call, `GET /info`, returns runtime names and nothing else from the daemon (ADR 0023); the Celery worker holding DB/Redis credentials never opens artifact bytes |
| Parser exploit in an analysis tool | the sandbox has no network (`--network=none`), no credentials or Docker socket, a read-only root and input, `/tmp` locked read-only so `runsc` can't add a writable one (ADR 0034), non-root UID, all capabilities dropped, `no-new-privileges`; output is JSON on stdout, capped at 2 MiB (checked on each frame's declared size before the payload is read) and validated strictly before use; a cut-off or unknown frame fails the run, so partial output is never used; stderr is discarded (it can echo found secrets) |
| Resource exhaustion by an artifact | per-run CPU, memory (no swap), pids, open files, `tmpfs` scratch size and a wall-time kill enforced by the launcher; worker concurrency caps parallel sandboxes; prod refuses to run without `runsc` |
| Account attacks | argon2id hashing (`infra/crypto.py`, argon2-cffi defaults, rehash on login when parameters change); passwords 12–1024 chars (upper bound limits hashing DoS), never logged or echoed in errors; emails normalized to lowercase and unique; login passwords over 1024 chars are rejected without hashing the submitted value (a fixed dummy value is hashed instead, so the path costs the same argon2 work for known and unknown accounts; known accounts are audited with reason `password_too_long`); one generic "Invalid email or password" for every failure and equal argon2 work for unknown emails (no account enumeration via login or timing); inactive users can't log in and lose access on their next request; audit log of `user.login`, `user.login_failed` (with reason), `user.logout`, `asset.root_added` / `asset.root_restored` / `asset.root_archived` and `scan.cancelled` (archiving a root cancels its in-flight scans; `details` never holds secrets) |
| Brute force | Flask-Limiter (Redis, in-memory fallback): login 5/min and 20/h per IP plus 10/h per email across IPs, signup 5/h per IP, 429 with `Retry-After`; real client IP behind the proxy via `PROXY_COUNT` (`ProxyFix`) |
| Session theft / fixation | signed cookie session cleared on login and logout; `HttpOnly`, `SameSite=Lax`, prod: `Secure` + `__Host-` prefix; absolute lifetime `SESSION_LIFETIME_HOURS` (12h) counted from login and checked server-side (`auth_at` in the session), so activity can't extend it; cookie not re-issued on every request; no remember-me. Known limit: a stolen cookie stays valid until it expires (server-side revocation later) |
| Open redirect | login `next` accepts only same-site paths (`/…`, not `//…`, no scheme/host) |
| Unauthenticated access | default deny (the login gate runs before CSRF validation, so anonymous writes get 401/redirect): every route needs login except `/login`, `/signup`, `/healthz`, static; HTML redirects to login, HTMX gets `HX-Redirect`, `/api/` gets 401 JSON; roles via `@require_role` |
| Job errors and worker logs | `Job.error` and worker logs keep the exception type and stack frames; messages only for our own `JobError`s (third-party messages can embed tokens, authenticated URLs or response bodies); Celery's tracer logger is silenced in workers |
| Optional Sentry error tracking (#29) | Off unless `SENTRY_DSN` is set; `send_default_pii=False`, `include_local_variables=False`, `max_request_body_size="never"`, and `auto_enabling_integrations=False` (disabling automatic OpenAI/Anthropic/HTTPX/SQLAlchemy hooks); both `before_send` and `before_send_transaction` (plus `before_breadcrumb`) strip request bodies, cookies, `user` PII, sensitive headers (`Authorization`, `Cookie`, `X-CSRFToken`, `X-Api-Key`), secret-looking keys, spans, and URL credentials (`user:pass@` and `:pass@`), and replace all non-`JobError` exception messages with `***` |
| Production container & backup hardening (#29) | `compose.prod.yaml` publishes zero ports, isolates `postgres`/`redis`/`caddy`/`migrate` on an `internal: true` network, enforces `read_only: true`, `no-new-privileges:true`, `cap_drop: [ALL]`, PID/CPU/memory caps, and bounded `json-file` log rotation; `scripts/backup.sh` requires `0600`/`0400` on `/etc/attacksurf/backup.env`, verifies dumps via `pg_restore --list`, and supports client-side `age` encryption before uploading off-box |
| Supply chain | locked deps (`uv.lock`), only releases at least two weeks old (transitive ones pinned via `[tool.uv] constraint-dependencies`), `pip-audit` in CI, pinned MCP server versions, minimal dependencies; analysis images *(later)* are built in CI and allowed only by digest, with base images, tool checksums and CI actions pinned, the same two-week rule for tool versions, rules baked in, and nothing fetched inside the sandbox; OSV data comes from a read-only volume synced by a passive task, with each snapshot's date and hash recorded (ADR 0018) |

## Scanner execution boundary

Repository `.gitleaksignore` is untrusted input (#217, ADR 0038). It never configures gitleaks:
the sandbox labels matches after detection, including them in the redacted output with a fixed
reason and a count. An over-limit ignore file is not applied and the scan view warns about it.

A fetched pack enters the code analysis workflow only for the authorized artifact and commit.
The tree writer refuses Git administrative paths, applies extraction caps and skips symbolic
links and gitlinks. The gitleaks image uses a bare repository assembled in scratch space
with service-owned configuration and network disabled. Historical evidence includes commit SHAs
and the same redacted data as tree findings. A clean shallow scan does not prove a previously
exposed credential was rotated (ADR 0039).

Scanners never touch the network directly. Every run passes `ScopeGuard` first
(`infra/scope_guard.py`, ADR 0013): the target is validated, ownership is required for active
checks, and the plugin receives only DNS/HTTP adapters bounded by its frozen `ScannerGrant`
(allowlisted public data services, or the target after verification; a DNS budget; the
sandbox analyzers it may name, none by default; and the #19 capabilities below), plus a
namespaced run cache and optional offline IP intel. DNS queries go to operator-configured
public resolvers only
(`DNS_RESOLVERS`, validated as public IPs), with no search domains; a query to a nameserver
found in an answer is never sent. The cache is not
network access and is not grant-controlled: it stores only public source data (CT names today,
RDAP later), never findings, evidence, tenant data or credentials; keys are namespaced beside
Celery's, values and TTLs are bounded, and every Redis error is a miss rather than a job failure
(ADR 0022). Declared
services are re-checked and resolved before the run starts; every DNS answer and HTTP host
(each request, including every redirect hop) is validated again when used. `lookup_many`
returns raw records as data and deliberately does not validate addresses, so private A/AAAA
answers can be reported by `dns.resolve`; the connection paths (`resolve_ipv4`/`resolve_name`)
still validate every address, and only those feed the pinned HTTP client. A scan profile's
`max_discovered_assets` caps what one root can add, counting against the scan root under a row
lock so overlapping scans can't each claim the full allowance and a check on a discovered
subdomain cannot claim a fresh one; a policy error fails only its job.

The `active` queue is consumed by `worker-active` on an isolated egress network (#70,
[ADR 0033](adr/0033-website-network-grants.md)), while analysis scanners stay out of every
profile until #92 (ADR 0031). Active checks (`requires_verification`, `queue="active"`,
`HttpPermission.TARGET`, or `zone_transfer`) require `ACTIVE_SCANS_ENABLED=true` (default
`false`) and a root domain with a verified DNS TXT ownership proof (ADR 0014); otherwise
`ScopeGuard` skips the job. Target HTTP requests carry an identifying `User-Agent`
(`attacksurf/<version> (+<contact_url>)`, from `SCANNER_CONTACT_URL` / `APP_BASE_URL`) and
pass through the Redis-backed per-`(org_id, host)` rate and concurrency limiter
(`infra/rate_limit.py`) inside `SafeHttpClient`, failing closed with `TransientJobError` if
Redis is unavailable or the limit is exhausted. Guarded TLS inspection (`ctx.runtime.tls.inspect`,
`infra/tls.py`, #71) requires `tls=True` on the active queue, restricts ports to `grant.tls_ports`
within the curated web-port allowlist (`{80, 443, 8000, 8080, 8443, 8888}`), pins the guarded DNS
resolution with SNI, bounds handshakes (`5 s`) and certificate chains (`10` certs / `64 KiB` DER),
shares the per-`(org_id, host)` rate limiter, and reports certificate validation failures in data
rather than raising (`ssl` is banned in scanner modules). Legacy-protocol probing (`probe_legacy`)
depends on the worker's OpenSSL 3.x build: TLS 1.2/1.3 are always supported, TLS 1.0/1.1 are
attempted best-effort via `DEFAULT:@SECLEVEL=0` and recorded in `legacy_protocols_untested` when
compiled out or blocked by system crypto policy, SSLv2/SSLv3 are absent, and Python 3.12 reads
only the leaf certificate when inspecting unverified/verified chains while Python 3.13+ reads the
full peer chain. `web.probe` (#72, `web_active` profile on `worker-active`) extends
`ScannerGrant` with `http_ports` (validated within `ALLOWED_WEB_PORTS`, defaulting to `{80, 443}`)
and `follow_redirects` (bounded same-root redirects up to 4 hops, stopping before dialing
out-of-scope `Location` targets when `stop_on_out_of_scope_redirect=True`); `DbOwnershipChecker`
verifies `URL` assets only when recorded under a verified active root domain whose hostname
contains the URL host, and response `Set-Cookie` values are always redacted to `<redacted>`.
Technology fingerprinting (`scanners/web/fingerprint.py`, #73) inspects only the response
already captured by `web.probe` (zero extra network requests, cookie names only, ReDoS-audited
subset of GPL-3.0 `enthec/webappanalyzer` rules). Known-vulnerable component matching
(`web.components`, #75) runs passively with `ScannerGrant()` (no outbound network) against the
local global `vuln_cves` / `vuln_cpe_ranges` catalog via `VulnIntelLookup`. Offline dependency
vulnerability scanning (`code.deps`, #93, ADR 0018) runs `osv-scanner` inside the networkless
sandbox against a daily snapshot synced by `passive.osv_sync` (streaming, unparsed, pinned to
`osv-vulnerabilities.storage.googleapis.com` with no redirects or content encoding, swapped
atomically into `attacksurf_osv`, mounted read-only at `/data/osv` for `osv-scanner` only, and
failing closed if older than 7 days), enriching CVE aliases with KEV/EPSS via `VulnIntelLookup`.
`web.tls` (#76)
inspects verified HTTPS URLs via `ctx.runtime.tls.inspect(..., probe_legacy=True)` on the
allowlisted web ports and records only parsed chain-summary metadata (never private keys).
`web.headers` (#77) runs passively on `Asset.details["web"]` captured by `web.probe` with
redacted `<redacted>` cookie attributes only, while `web.cors` (#77) issues a single verified
`GET` request carrying a fixed `Origin: https://cors-probe.invalid` header through
`SafeHttpClient` (`ScopeGuard`). `web.exposures` (#78) enforces ADR 0033's strict
`http_methods` (`GET`/`HEAD` only, `SafeHttpClient.head` skips bodies while retaining
`Content-Length`), code-reviewed `http_paths` (≤ 50 normalized paths), `soft_404_probe`
(one random `/attacksurf-not-found-<hex>` sentinel per host), and `follow_redirects=False`
through `ScopeGuard`; backups and `/actuator/heapdump` use `HEAD` only, `.git/config` records
allowlisted section/core-key metadata only (no raw values, headers, or URLs),
`/actuator/env` records source/profile names only, and `.env*` evidence stores key names
only (never values across DB, evidence, or logs). `web.wordpress` (#79) runs only when `#73`
detects WordPress, reuses ADR 0033's strict `GET`-only 6-path allowlist (`ScopeGuard`, zero
plugin path guessing or XML-RPC/login auth attempts), extracts plugin/theme `?ver=` tokens
only from page assets already rendered in HTML, matches against the local NVD catalog (#74,
avoiding non-commercial WPScan API terms), stores only `user_count` for REST user listing
(never usernames/slugs/emails), and records only structural counts/levels for
`/wp-content/debug.log` (never log contents). CT discovery's
random-label wildcard probes use the same guarded DNS adapter and DNS budget; a wildcard marker
(`Asset.details["wildcard"] = true`) is data for later resolution, never a finding or a claim
that a name exists. `dns.resolve` records A/AAAA/CNAME/MX/NS/TXT/CAA/SOA in capped
`Asset.details`, creates IP assets/edges, and emits the info finding
`dns.records.private_ip_exposed` for private or special-purpose addresses; it never contacts
those addresses. A missing ip2asn file disables ASN/organisation enrichment only.
`dns.email` evaluates SPF/DMARC/DKIM/MTA-STS publication from TXT answers through the
same guarded DNS adapter and DNS budget; it performs no HTTP fetch (MTA-STS is the DNS
signal only) and emits findings with raw-record evidence, never new assets.

The #19 capabilities are separate, grant-declared adapters, never raw clients. The
authoritative adapter resolves a zone's nameservers through the guarded resolver, requires
every address to be public, and sends at most three read-only SOA/DNSKEY queries (2 s each,
64 KiB answers); unreachable servers are not reported as findings. `zone_transfer` is an active
check: the registry rejects it without `requires_verification`, the gate requires a verified
asset, and the adapter only attempts a transfer when the scanned name owns NS records itself
(so a parent zone is never transferred), reads only the first message and keeps only its record
count. RDAP resolves the TLD's base URL from the fixed `data.iana.org` bootstrap, requires
`https`, allows redirects only to the bootstrap/RDAP host, and may look up only the run's target
or its registrable domain; trimmed registration data (never findings, evidence or tenant data)
is cached for 24 hours (ADR 0026). Only the DS -> DNSKEY linkage is checked for DNSSEC, not
RRSIG signatures.

Repository fetches (ADR 0017) pass the same gate through `check_fetch` and are
not scanners: `worker-fetch` reaches only allowlisted forges, using a streaming transport
limited to the two smart-HTTP requests. Scanners keep the GET-only client with its 1 MiB cap.
The fetcher stores packs unparsed, so hostile objects are first parsed inside the sandbox.
For public-URL repositories (#89), `fetch.repository` chains `analysis.verify_repo` in the
networkless `repo-verify` sandbox (`sandbox_tools.verify_repo` + `sandbox_tools.git_pack`) to
read `.attacksurf-verify` from the default branch root without exposing the expected token to the
sandbox. Unverified and non-default-ref fetches delete the pack and mark analysis jobs `skipped`.
Only a check of the default branch can renew or revoke the stored proof. A terminal verifier
failure fails the scan and deletes the pack.
Verification applies observations in ref advertisement order. A fetch that predates the latest
applied observation, has aged beyond the proof lifetime, or lacks a timestamp leaves the proof
unchanged, skips analysis, and discards the pack.
`ScopeGuard.check` refuses `analysis` scanners on remote `repo` assets without verified
ownership (`repo_file` proof or an active GitHub App installation; uploaded archives remain
implicitly owned).

Plugins receive immutable context/value objects, never sessions or ORM rows. Threads cannot
write results: services validate normalized `ScanOutput` again, select tenant-scoped assets,
and commit data together with terminal job state. Output is limited to 2 MiB and individual
evidence objects to 64 KiB of JSON UTF-8; invalid/oversize results fail the check. No scan
output/evidence is carried through Celery results; exceptions are sanitized before Redis sees
them, including retry failures. Evidence itself must not contain credentials or tokens.

A scanner budget timeout **does not kill its Python thread**. Late results are discarded;
unfinished work is capped at four threads per child, and prefork children recycle after 100
tasks. Future network adapters must enforce their own timeouts and response-size caps. This
is error isolation, not a sandbox for executing user-supplied scanner code.

### Sandbox launcher

`sandbox-launcher` turns "run analyzer X on artifact Y" into one proxy-approved container
(ADR 0016). It is reachable only on the internal network and has no authentication, so the worker
must confirm the artifact belongs to the org before asking. What it guarantees:

- **Fixed menu.** The request is exactly `{analyzer, artifact_id}`; image, command, mount and
  limits come from the catalog and the artifact root. Malformed bodies are 400 before any sandbox
  exists; an unknown analyzer or artifact is the same 404.
- **Limits it enforces itself.** Wall time (at most 840 s, below the proxy's 900 s) is decided by
  the launcher's own deadline, then it kills; stdout over 2 MiB kills the run. Either way partial
  output is dropped. Stderr is never returned.
- **Cleanup on every path.** After a successful create the container is killed and removed before
  the call returns, falling back to a forced delete; `sandbox_cleanup_failed` (error level) means
  a container may be left behind and should alert. `sandbox-proxy` also persists created container
  IDs and proxy-generated `attacksurf-<32-hex>` names to `SANDBOX_PROXY_STATE_PATH` (`0600` atomic
  writes, mounted on `sandbox-proxy` only), removes stray sandboxes from prior runs on startup
  without touching app containers, kills hung/unstarted sandboxes past their deadlines, and reaps
  auto-removed containers periodically (#213).
- **No content in logs or errors.** One `sandbox_run` line per run with analyzer, runtime,
  duration, outcome, exit code and byte count; replies and request values never reach a log or
  an exception message.
- **Start-up rule.** In prod it exits unless `runsc` is a registered runtime; `runc` is allowed
  only outside prod with `SANDBOX_ALLOW_RUNC=true`, and logs `sandbox_launcher_runc_fallback`. If
  the proxy can't be asked, it exits rather than retry. Dev Compose defaults to
  `SANDBOX_ALLOW_RUNC=true` (weaker isolation than `runsc`); prod refuses it.
- **Compose topology (dev and prod).** The unauthenticated proxy and launcher share an
  internal link with no other members. The launcher and `worker-analysis` communicate over a
  separate internal link. Only the worker shares a network with Postgres and Redis, and only the
  proxy mounts the Docker socket. The launcher and proxy have neither app secrets nor access to
  the ciphertext store; both mount the plaintext staging root read-only. Only the worker writes
  there. Dev keeps the stack behind the opt-in `sandbox` profile.
- **Known limit.** A container that exits and is removed before Docker registers the removed-wait
  makes the wait fail, so the run fails (503) instead of reporting an unconfirmed exit code.

#### Checks on the sandbox

- **At run time.** `tests/integration/sandbox/` runs a harmless fixture image through the real
  client, launcher, proxy and Docker, and checks: no network; read-only input and root
  filesystem; only `/scratch` and Docker's `/dev` mounts writable, none executable; non-root with
  no capabilities and `no-new-privileges`; no Docker socket or added environment variables; the
  wall-time and output-cap kills leave no container behind; unknown and symlinked artifacts are
  refused; and a prod launcher won't start without `runsc`. CI's `sandbox (runsc)` job runs them
  under gVisor, with `runc` not allowed.
- **Fixtures never run in prod.** `SANDBOX_FIXTURE_ANALYZERS` is refused when `ENV=prod`, the
  launcher's own selection ignores it there, and tests keep fixture names out of `CATALOG` and
  the committed `sandbox-images.lock`.
- **Compose isolation.** `tests/unit/test_sandbox_compose.py` renders both Compose files and checks
  the sandbox networks, mounts, secrets, ports and profiles. In prod, the exact allowlist of host
  binds also catches socket aliases or a parent mount such as `/run` or `/var/run`. The gVisor CI
  job starts the production services and checks that a worker cannot connect directly to the proxy.

#### Worker-side client and tenant safety

The launcher knows nothing about orgs: any caller that can reach it can name any artifact ID. The
worker is the only barrier, so **the caller of `SandboxRunner.run` must confirm that the artifact
belongs to the job's org (`get_scoped`) before calling it.** `LauncherSandboxRunner` and the scope
guard don't check this (the guard only limits which analyzers a scanner may name); the analysis
scanner that first calls `run` must, with a tenant-isolation test.

- The launcher URL is operator config (`SANDBOX_LAUNCHER_URL`, a `SecretStr`, plain
  `http://host[:port]` only), so the client skips the SSRF guard that would refuse an internal
  address. It ignores proxy environment variables and `.netrc` and never follows a redirect.
- The reply is untrusted: size-capped at 3 MiB, never inflated, exact keys and types, strict
  decoding. No reply text, URL or artifact ID reaches a log line or a stored `JobError`.
- Unset, the workers refuse every sandbox request.

## Accounts

Signup is open by default (`ALLOW_SIGNUP=true`). With `ALLOW_SIGNUP=false` only the first user
can sign up (the instance admin); everyone else gets 404. The first-user check runs under a
Postgres advisory lock inside the signup transaction, so concurrent bootstrap signups can't both win. Signup reveals whether an email is
already registered (rate-limited); login never does.

## Data sent to LLM providers

Only normalized findings (rule, severity, asset name, trimmed evidence) and aggregate stats.
Code findings may additionally carry a short, redacted snippet when the org's admin turns on
`ai_code_snippets`; the default is off (ADR 0037). When an admin clicks "Test connection" on
`/settings`, a minimal structured health-check probe
(`{"ok": true}`) is sent with no tenant data. Never sent: credentials, API keys, raw uploads.
Each AI feature documents its payload here as it is added:

- **Triage** (#25, #81, ADR 0029, prompt `triage/v2`; `triage/v1` kept for stored cache keys),
  one call per asset batch of at most 20 findings: the asset's name and type; for `url` assets
  its optional `web_context` (host name, derived host-role hints, status code, title capped at
  200 characters, content-type capped at 128 characters, up to 15 headers capped at
  256 characters with `authorization`/`proxy-authorization`/`cookie`/`set-cookie` stripped and
  volatile headers such as `date`, `etag`, and request/trace IDs excluded, up to
  25 detected technologies, and up to 25 sibling active `other_findings` rule/title/severity/location
  summaries on the same URL); per finding a batch-local reference (`F1`, `F2`, ...), the rule ID,
  title, description, scanner severity and confidence, location, and up to 5 evidence items with
  sensitive headers stripped, titles capped at 200 characters, banners/headers capped at 256
  characters, file excerpts capped at 500 characters, and other strings capped at 2,000
  characters. All of it goes inside one escaped `<scan_data>` block. Never sent: database IDs,
  org or user data, other assets' or other organizations' data, or raw `.env` secret values.
- **Exposure summary** (#26, #82, ADR 0030, prompt `summary/v2`; `summary/v1` stored summaries
  remain compatible), one call per completed scan after triage: the root domain, aggregate scan
  change stats from `Scan.stats` (new, fixed, regressed, and total finding counts by severity; new
  and disappeared asset counts and up to 25 names), up to 25 active findings observed by this scan
  under batch-local refs (`F1`..`F25`, with rule ID, title, scanner severity, asset name, and for
  non-stale triages the priority, adjusted severity, false-positive likelihood, and rationale
  capped at 300 characters), and up to 200 active assets under the scan's root (`A1`..`A200`, name
  and type, prioritizing up to 50 URLs with status code, title capped at 120 characters, up to 10
  detected technologies, and active exposure severity counts + up to 8 rule IDs). Output returns
  `web_exposure` (capped at 600 chars) and validated `risk_chains` (2–5 existing finding refs and
  optional known asset ref; chains with unknown refs are dropped before storage). All input goes
  inside one escaped `<scan_data>` block. Never sent: raw evidence, HTTP headers/cookies, database
  IDs, org or user data, other roots' assets, or other organizations' data.
- **Code triage** (#99, [ADR 0037](adr/0037-code-content-to-llms.md),
  [ADR 0041](adr/0041-code-triage-payload.md), prompt `triage/v3`), per repository asset batch
  like triage: paths are capped at 200 characters, `secret_hash`, `commit_sha`, and `sha256` fields
  are dropped, and every string (paths, titles, descriptions, scanner evidence) passes through
  `ai/redaction.py`. With `ai_code_snippets` **off** (default), `snippet` and `snippet_truncated`
  fields are stripped so only normalized finding metadata and the scanner's masked previews leave
  the process. With it on, stored SAST evidence snippets are included (up to 5 per finding, ≤10
  lines and ≤2,000 characters each, ≤40,000 snippet characters per call) after passing through
  `ai/redaction.py`: known secret patterns, `key = value` assignments, bearer tokens, private-key
  blocks, mixed letter/digit non-identifier tokens of ≥20 characters with Shannon entropy ≥3.5
  bits/char, home paths, and email addresses are replaced with `<redacted:kind>`, and an ambiguous
  token (3.0–3.5 bits/char) drops the whole snippet. Binary findings never carry bytes, disassembly
  or decompiled output — only the analyzer's metadata, library versions, bounded banner strings and
  findings (ADR 0036). All of it goes inside one escaped `<scan_data>` block, delimited as
  untrusted data.
- **Binary triage** (#109, [ADR 0036](adr/0036-binary-static-analysis.md),
  [ADR 0037](adr/0037-code-content-to-llms.md), prompt `triage/v4`), per binary asset batch
  (`TriageReply` schema, no `ai.code_snippets_sent` audit row): sends normalized scanner facts in
  `BinaryContext` (format, platform, filename, package/bundle ID, version, derived `app_hints` and
  `build_hints`, up to 16 slice summaries with compact hardening flags, up to 40 libraries
  prioritizing network/crypto, up to 30 components with bounded banner strings, up to 40 permissions
  prioritizing `INTERNET`/dangerous, up to 30 SDKs/frameworks prioritizing Firebase/Google,
  boolean-only signing/provisioning summaries without certificate subject/issuer/email PII or
  profile UUIDs, mobile flags, and up to 25 sibling `other_findings`). `secret_hash`, `sha256`,
  `vuln_set_sha256`, `subject`, `issuer`, `bytes`, `raw_bytes`, `binary_bytes`, `content_b64`,
  `base64`, `disassembly`, `decompiled`, `strings_dump`, and `raw_strings` keys are dropped
  recursively (covering certificate identities in finding evidence as well as `BinaryContext`); raw `bytes` values
  and NUL-byte strings are omitted; `secret:<hex>` locations become `secret:<redacted>`; valid
  `sha256:<64-hex>` asset names are preserved verbatim; and every remaining string passes through
  `ai/redaction.py` (with `llm_usage.redaction_count` recorded when redactions occur). Stored
  binary artifacts are never read during triage. All payload data enters one escaped `<scan_data>`
  block delimited as untrusted data.
- **Repository summary** (#100, ADR 0037): scanner facts only — manifests/languages, frameworks,
  entrypoints, deploy targets from CI, and the scan's findings under `F1..Fn` refs; it cites
  finding refs and adds no new code content beyond what code triage already sends.
- **Binary summary** (#110, [ADR 0036](adr/0036-binary-static-analysis.md),
  [ADR 0037](adr/0037-code-content-to-llms.md), [ADR 0047](adr/0047-ai-binary-risk-summary.md),
  prompt `binary_summary/v1`), one call per completed binary/app scan after triage
  (`BinarySummary` schema, no `ai.code_snippets_sent` audit row): sends normalized scanner facts
  (platform, format, display name, filename, package/bundle ID, version, arch summary, size,
  12-char short SHA-256, slice file types, derived `app_hints` / `build_hints`, boolean/enum-only
  `signing_summary` without certificate subject/issuer/email PII or provisioning profile
  names/teams/UUIDs, compact `hardening_summary`, `build_metadata`, up to 30 `frameworks`, up to 30
  `components`, up to 30 `privacy_sdks` + `tracker_categories`, and structured `capabilities`:
  up to 30 network/crypto libraries, up to 20 IPC/exported signals, up to 40 dangerous and 40
  other permissions, up to 30 linked owned assets and 30 `info_only` external references, and
  boolean/int/enum `mobile_posture`), an optional deterministic `version_diff` against the previous
  build of the same app (up to 30 added/removed permissions, endpoints, components/SDKs, exported
  components, privacy SDKs, and up to 15 new/resolved finding rules), optional same-build
  `rescan_changes`, and up to 25 active non-suppressed findings (`F1`..`F25`, with current
  `triage/v4` priority/adjusted severity/FP likelihood/rationale capped at 300 chars). Drops
  `secret_hash`, `sha256`, `vuln_set_sha256`, `subject`, `issuer`, `bytes`, `raw_bytes`,
  `binary_bytes`, `content_b64`, `base64`, `disassembly`, `decompiled`, `strings_dump`, and
  `raw_strings` recursively; omits raw `bytes` values and NUL-byte strings; rewrites
  `secret:<hex>` locations to `secret:<redacted>`; passes every untrusted string through
  `ai/redaction.py` (recording `llm_usage.redaction_count` when non-zero); and wraps everything in
  one escaped `<scan_data>` block. Never sent: stored binary bytes, disassembly, decompiled
  output, certificate identities, database IDs, or other organizations' data.
- **Cross-module risk chains & org-level exposure summary** (#111,
  [ADR 0048](adr/0048-ai-cross-module-risk-chains.md), prompt `risk_chains/v1`), one coalesced
  `ai.org_risk_chains` call per organization after domain/repo/binary summaries (or on manual
  refresh; `OrgExposureSummary` schema, zero tokens when 0 candidates or unchanged `graph_digest`):
  sends up to 10 deterministically grouped connected components over `{references, serves,
  resolves_to}` (CDN/proxy IP hubs with >20 `resolves_to` edges and 0 findings excluded; global
  caps of 60 assets and 40 active non-suppressed findings across `A1..A60` and `F1..F40`), with
  safe asset display names (no certificate subject/issuer/team/profile UUIDs), up to 10 detected
  web technologies per URL, edge lists, and per-finding module, rule ID, title, severity, masked
  location (`secret:<hex>` → `secret:<redacted>`), and current non-stale triage context (priority,
  adjusted severity, FP likelihood, rationale capped at 300 chars). Every untrusted string passes
  through `ai/redaction.py` (recording `llm_usage.redaction_count` when non-zero) and enters one
  escaped `<scan_data>` block. Unknown, duplicate, and cross-component refs are dropped before
  storage in `org_exposure_summaries`. Never sent: raw evidence, code snippets, binary bytes,
  disassembly, certificate identities, database UUIDs, or other organizations' data.
Orgs can disable AI or bring their own
provider key; monthly UTC token budgets (`LLM_MONTHLY_INSTANCE_TOKEN_BUDGET` for the instance key
and optional per-org caps) skip AI triage and summaries gracefully once reached.

What is stored about each call (`llm_usage`): provider, model, purpose, whose key paid, token
counts, estimated cost, latency, and on failure the error's class name. Never the prompt, the
reply, the error message, the API key or the base URL (which can embed credentials). A call that
included code snippets additionally records how many snippets and characters were sent
(`code_snippet_count`, `code_snippet_chars`, `redaction_count`) and one `ai.code_snippets_sent`
audit row naming the finding IDs and a SHA-256 of the `<scan_data>` block — never the content
(ADR 0037).

## Reporting a vulnerability

Open a private security advisory on GitHub rather than a public issue.
