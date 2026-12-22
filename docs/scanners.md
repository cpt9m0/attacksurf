# Scanners and Rules

Every security check in **attacksurf** is a plugin registered with `@register_scanner` and bounded
by `ScopeGuard` ([security model](security.md)). Plugins emit normalized findings referencing rules
in this catalog (`src/attacksurf/domain/rules/`).

---

## Scan Profiles

| Profile | Availability | Discovery plugins | Check plugins | Discovery cap |
|---|---|---|---|---|
| `dns_passive` | UI, API, CLI | `dns.discovery.ct` | `dns.resolve`, `dns.email`, `dns.takeover`, `dns.takeover.http`, `dns.dnssec`, `dns.ns`, `dns.mx`, `dns.caa`, `dns.whois`, `dns.axfr` | `1000` assets / root |
| `web_active` | UI, API, CLI | `web.probe` | `web.components`, `web.tls`, `web.headers`, `web.cors`, `web.exposures`, `web.wordpress` | `1000` assets / root |
| `dns_scheduled` | Scheduled rescans only (internal) | — | `dns.resolve`, `dns.email`, `dns.dnssec` | `1000` assets / root |
| `binary_static` | Binary upload (`POST /assets/upload-binary`, internal) | — | `binary.native`, `binary.secrets`, `binary.android`, `binary.android.sdks` | — |
| `code` | Codebase upload (`POST /assets/upload`, internal) | — | `code.secrets`, `code.config`, `code.deps`, `code.sast` | — |

> [!NOTE]
> `dns_scheduled` is absent from user-selectable `PROFILES` so scheduled rescans run read-only DNS
> checks without triggering CT discovery, target HTTP requests, or zone transfers.

---

## Registered Scanners

Passive scanners run on the `passive` queue (`worker-passive`); verified active checks
(`dns.takeover.http`, `dns.axfr`, and upcoming website checks) run on the `active` queue
(`worker-active`, isolated egress) and require `ACTIVE_SCANS_ENABLED=true` plus an unexpired
DNS TXT ownership proof (`_attacksurf-verify.<root>`). `ScopeGuard` skips them with a `skipped`
job status when active scans are disabled or the target is unverified.

| Scanner | Target types | Ownership required | Timeout | Network / capability grant | What it does |
|---|---|---|---|---|---|
| `dns.discovery.ct` | `domain` | No | 180 s | `SERVICES` (`crt.sh`, `api.certspotter.com`), 20 DNS lookups | Enumerates subdomains from Certificate Transparency logs (6 h Redis cache) and probes random labels to mark wildcard DNS zones. |
| `dns.resolve` | `domain`, `subdomain` | No | 60 s | DNS only (40 lookups), offline `ip2asn` | Queries `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `CAA`, `SOA`; follows CNAME chains (≤ 5 hops); builds IP assets, `resolves_to`/`cname_to` edges, PTR/ASN details; flags non-public IP answers; marks unreachable discovered subdomains inactive. |
| `dns.email` | `domain` | No | 60 s | DNS only (10 lookups) | Reads TXT records at apex, `_dmarc` (with organizational domain fallback), `_mta-sts`, and common DKIM selectors (`default`, `google`, `selector1`, `selector2`, `k1`, `mail`) to detect spoofing gaps. |
| `dns.takeover` | `domain`, `subdomain` | No | 60 s | DNS only (16 lookups) | Follows CNAME chains and checks NS delegations against pinned takeover signatures for NXDOMAIN dangling resources. |
| `dns.takeover.http` | `domain`, `subdomain` | **Yes** (`TARGET`) | 60 s | `TARGET` HTTP (64 KiB GET), 16 DNS lookups | Confirms resolving CNAME takeover candidates by issuing one passive HTTP GET to the scanned host and matching unclaimed-service body/status signatures. |
| `dns.dnssec` | `domain` | No | 60 s | Authoritative DNS (18 lookups) | Compares the parent delegation's `DS` records against authoritative `DNSKEY` answers from the zone's nameservers (key tag, algorithm, digest). |
| `dns.ns` | `domain` | No | 60 s | Authoritative DNS (16 lookups) | Queries each authoritative nameserver directly for `SOA` to catch single-NS setups, lame delegations, and split-brain SOA serial mismatches. |
| `dns.mx` | `domain` | No | 60 s | DNS only (20 lookups) | Checks `MX` exchange targets (excluding RFC 7505 null MX) for CNAME targets and missing `A`/`AAAA` address records. |
| `dns.caa` | `domain` | No | 30 s | DNS only (6 lookups) | Walks up to the registrable domain checking for `CAA` records that restrict certificate issuance. |
| `dns.whois` | `domain` | No | 60 s | RDAP via IANA bootstrap (4 DNS lookups, 24 h cache) | Fetches registration metadata for the domain via IANA RDAP bootstrap (`https`) to flag imminent expiry (< 30 / < 7 days) and missing transfer locks. |
| `dns.axfr` | `domain` | **Yes** (`zone_transfer`) | 60 s | Authoritative `AXFR` (16 lookups) | Sends one zone-transfer request per nameserver when the scanned domain owns `NS` records itself; records only whether AXFR succeeded and the record count (never stores zone contents). |
| `web.probe` | `domain`, `subdomain`, `url` | **Yes** (`TARGET`) | 60 s | `TARGET` HTTP (256 KiB GET on ports `80`/`443`, verified same-root redirects ≤ 4 hops), 16 DNS lookups | Probes `https://` then `http://` on active verified hosts, creates `url` assets and `serves` relations with capped metadata (`headers`, redacted `Set-Cookie`, trimmed title, body SHA-256), passively fingerprints `technologies` from the captured response (`scanners/web/fingerprint.py`), flags versioned `Server`/`X-Powered-By` headers (`web.disclosure.version_banner`), stops cleanly before out-of-scope redirects, and deactivates non-responding discovered `url` assets on rescan. |
| `web.components` | `url` | No | 30 s | None (`VulnIntelLookup` read-only DB catalog) | Matches fingerprinted `Asset.details["technologies"]` with concrete versions against the local NVD/KEV/EPSS store using a curated technology → CPE mapping, emitting CVSS-scored `web.components.known_vulnerable` findings bumped on CISA KEV. |
| `web.tls` | `domain`, `subdomain`, `url` (`https://`) | **Yes** (`tls`) | 30 s | Guarded TLS on ports `443`, `8000`, `8080`, `8443`, `8888`, 4 DNS lookups | Inspects TLS certificate chains, hostname match, expiry, key strength, signature algorithms, and legacy TLS 1.0/1.1 acceptance via `ctx.runtime.tls`, storing `Asset.details["tls"]` and chain-summary evidence. |
| `web.headers` | `url` | No | 10 s | None (`Asset.details["web"]` captured by `web.probe`) | Checks HSTS presence/max-age (`≥ 180` days), HTML CSP presence & unsafe script directives without nonces/hashes, clickjacking (`X-Frame-Options` / `frame-ancestors`), `X-Content-Type-Options: nosniff`, redacted session cookie hardening flags, and unredirected HTTP port 80 responses. |
| `web.cors` | `url` | **Yes** (`TARGET`) | 15 s | `TARGET` HTTP (16 KiB GET, `follow_redirects=False`, allowed web ports), 4 DNS lookups | Issues one `GET` with `Origin: https://cors-probe.invalid` and flags reflected foreign `Access-Control-Allow-Origin` paired with `Access-Control-Allow-Credentials: true`. |
| `web.exposures` | `url` | **Yes** (`TARGET`) | 120 s | `TARGET` HTTP (`GET`/`HEAD` on fixed `http_paths` allowlist + 1 soft-404 baseline, `follow_redirects=False`, allowed web ports), 40 DNS lookups | Calibrates a random soft-404 baseline and probes a fixed set of 33 sensitive/admin/API/security.txt paths with strict content validators (`HEAD`-only on backups & `/actuator/heapdump`, key names only on `.env*`, credential redaction on `.git/config`). |
| `web.wordpress` | `url` | **Yes** (`TARGET`) | 60 s | `TARGET` HTTP (`GET` on fixed 6-path WP allowlist + 1 soft-404 baseline, `follow_redirects=False`, allowed web ports), 16 DNS lookups | Runs only when `web.probe` detects WordPress: matches core (`/feed/` / generator) and passive `?ver=` plugins/themes against local NVD intel, and checks XML-RPC, REST user enumeration (count only), `/wp-content/debug.log` (structural metadata only), and `/wp-content/uploads/` indexing. |
| `binary.native` | `binary` | No | 180 s | Networkless sandbox analyzer `binary-native` (120 s wall time, no HTTP/DNS/TLS/RDAP grants) | Runs LIEF and signature extraction statically inside the isolated sandbox to extract ELF, PE, and Mach-O (incl. universal/fat and APK `lib/<abi>/*.so` per ABI) metadata, linked libraries, exploit mitigations (PIE, NX/DEP, RELRO, stack canary, FORTIFY_SOURCE, RPATH/RUNPATH, ASLR/HIGHENTROPYVA, CFG, signatures, Hardened Runtime, `get-task-allow`), and third-party components (`embedded_string`/`soname`/`import`) matched against local #74 CVE/KEV/EPSS intel. |
| `binary.secrets` | `binary` | No | 240 s | Networkless sandbox analyzer `binary-secrets` (runs in `gitleaks` image, 180 s wall time, no HTTP/DNS/TLS/RDAP grants) | Extracts bounded ASCII/UTF-16LE strings per section (ELF, PE, Mach-O) and mobile resources (`classes*.dex`, `strings.xml`, `resources.arsc`, IPA `.plist`/`.json`) inside the isolated sandbox, runs `gitleaks dir` with ADR 0035 redaction and per-org HMAC-SHA256 keying (`binary.secrets.*`), emits `binary.references.internal_host` and `binary.network.cleartext_endpoint` findings, and feeds verified-root endpoints into `RelationKind.REFERENCES`. |
| `binary.android` | `binary` | No | 180 s | Networkless sandbox analyzer `binary-android` (`androguard`, 120 s wall time, no HTTP/DNS/TLS/RDAP grants) | Parses Android `.apk` manifests, Network Security Config (`network_security_config.xml`), permissions, exported components, deep-link/app-link hosts, and v1/v2/v3/v3.1 signing certificates statically inside the isolated sandbox, emits `binary.android.*` findings, and feeds deep-link hosts into `RelationKind.REFERENCES`. |
| `binary.android.sdks` | `binary` | No | 240 s | Networkless sandbox analyzer `binary-android-sdks` (runs in `osv-scanner` image, 180 s wall time, read-only `/data/osv` volume, local `VulnIntelLookup`) | Inventories third-party Android SDKs and privacy trackers from `META-INF/*.version`, Gradle `dependencies.pb`, Play/Firebase `.properties`, Maven `pom.properties`, and `classes*.dex` `type_ids` prefixes (preserving exact Maven coordinate case and failing closed with `input_too_large` / `too_many_packages` if extraction or query bounds are exceeded), matches versioned Maven libraries against the offline OSV snapshot (`binary.android.vulnerable_library`, enriched with KEV/EPSS), and stores `Asset.details["android_sdks"]`. |
| `code.secrets` | `repo` | No | 240 s | Networkless sandbox analyzer `gitleaks` (180 s wall time, no HTTP/DNS/TLS/RDAP grants) | Safely unpacks an uploaded archive inside the isolated sandbox, runs `gitleaks dir` with the image's fixed config and empty ignore file, drops raw secrets in the sandbox, keys SHA-256 digests with per-org HMAC, and groups redacted previews/locations into deduped findings. Matches named in the repository’s `.gitleaksignore` remain visible with a reason; `secrets_scan` reports their count. |
| `code.config` | `repo` | No | 240 s | Networkless sandbox analyzer `trivy` (180 s wall time, no HTTP/DNS/TLS/RDAP grants) | Safely unpacks an uploaded archive inside the isolated sandbox, skips vendored files, runs pure-Python GitHub Actions (`code.ci.*`) and Dockerfile (`code.docker.*`) checks plus offline pinned `trivy config` for Terraform and Kubernetes (`code.iac.*`), ignores repository `.trivyignore`, redacts `ENV`/`ARG` secrets (never emitting raw values), and rejects both capped results (`too_many_findings`) and non-vendored skips of Dockerfile/workflow/IaC candidates (`incomplete_coverage`) so finding lifecycle cannot treat a partial tree as full coverage. |
| `code.deps` | `repo` | No | 240 s | Networkless sandbox analyzer `osv-scanner` (180 s wall time, read-only `/data/osv` volume, local `VulnIntelLookup`) | Safely unpacks an uploaded archive inside the isolated sandbox, runs `osv-scanner` offline against the daily OSV snapshot (failing closed if missing or older than 7 days) across PyPI, npm, Go, Maven, Cargo (`crates.io`), RubyGems, Packagist, and NuGet, enriches CVE aliases with CISA KEV and FIRST EPSS from `vuln_cves`, marks manifest-only matches `low` confidence, and emits one `code.deps.vulnerable` finding per `(ecosystem, package, version)`. |
| `code.sast` | `repo` | No | 240 s | Networkless sandbox analyzer `opengrep` (180 s wall time, no HTTP/DNS/TLS/RDAP grants) | Safely unpacks an uploaded archive inside the isolated sandbox, removes repo ignore files and skips vendored/minified/generated/large files, runs pinned offline Opengrep 2.0.0 with curated first-party rules for Python, JS/TS, Go, Java, and PHP, redacts secrets from ≤ 10-line snippets and paths (inside the sandbox and again on ingest), and enforces per-rule (50) and per-repo (200) caps. |

---

## Detection Rules (110)

### DNS Records (`dns.resolve`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `dns.records.private_ip_exposed` | `info` | Public DNS record points to a non-public address | [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918), [RFC 6890](https://www.rfc-editor.org/rfc/rfc6890) |

### Email Security (`dns.email`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `dns.email.spf_missing` | `medium` | No SPF record published | [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208) |
| `dns.email.spf_multiple_records` | `medium` | More than one SPF record published | [RFC 7208 §3.2](https://www.rfc-editor.org/rfc/rfc7208#section-3.2) |
| `dns.email.spf_permissive` | `high` | SPF record ends in a permissive qualifier | [RFC 7208 §4.6.4](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4) |
| `dns.email.spf_too_many_lookups` | `medium` | SPF record needs more than ten DNS lookups | [RFC 7208 §4.6.4](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4) |
| `dns.email.dmarc_missing` | `medium` | No DMARC record published | [RFC 7489](https://www.rfc-editor.org/rfc/rfc7489) |
| `dns.email.dmarc_policy_none` | `medium` | DMARC policy is monitor-only | [RFC 7489 §6.3](https://www.rfc-editor.org/rfc/rfc7489#section-6.3) |
| `dns.email.dmarc_no_reporting` | `low` | DMARC record requests no aggregate reports | [RFC 7489 §6.2](https://www.rfc-editor.org/rfc/rfc7489#section-6.2) |
| `dns.email.dmarc_pct_partial` | `low` | DMARC policy applies to only some mail | [RFC 7489 §6.3](https://www.rfc-editor.org/rfc/rfc7489#section-6.3) |
| `dns.email.dkim_not_found` | `low` | No DKIM selector found | [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376), [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301) |
| `dns.email.mta_sts_missing` | `info` | No MTA-STS policy published | [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461) |

### Subdomain Takeover (`dns.takeover`, `dns.takeover.http`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `dns.takeover.dangling_cname` | `high` | Dangling CNAME points at a deprovisioned service | [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz), [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034) |
| `dns.takeover.fingerprint_match` | `high` | CNAME target reports an unclaimed service instance | [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) |
| `dns.takeover.dangling_ns` | `critical` | NS delegation points at a nameserver that no longer exists | [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz), [RFC 1912](https://www.rfc-editor.org/rfc/rfc1912) |

### DNSSEC & Zone Hygiene (`dns.dnssec`, `dns.ns`, `dns.mx`, `dns.caa`, `dns.axfr`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `dns.dnssec.not_enabled` | `info` | DNSSEC is not enabled for the zone | [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033), [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035) |
| `dns.dnssec.broken_chain` | `high` | DNSSEC delegation chain is broken | [RFC 4034 §5.1.4](https://www.rfc-editor.org/rfc/rfc4034#section-5.1.4), [RFC 4035 §5.2](https://www.rfc-editor.org/rfc/rfc4035#section-5.2) |
| `dns.ns.single_nameserver` | `low` | Zone is served by a single nameserver | [RFC 1034 §4.1](https://www.rfc-editor.org/rfc/rfc1034#section-4.1), [RFC 1912 §2.8](https://www.rfc-editor.org/rfc/rfc1912#section-2.8) |
| `dns.ns.lame_delegation` | `medium` | Nameserver does not answer authoritatively for the zone | [RFC 1912 §2.8](https://www.rfc-editor.org/rfc/rfc1912#section-2.8), [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034) |
| `dns.ns.inconsistent_soa` | `medium` | Nameservers disagree on the zone's SOA record | [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034), [RFC 1912 §2.8](https://www.rfc-editor.org/rfc/rfc1912#section-2.8) |
| `dns.mx.points_to_cname` | `low` | MX record points at a CNAME | [RFC 5321 §5.1](https://www.rfc-editor.org/rfc/rfc5321#section-5.1), [RFC 2181 §10.3](https://www.rfc-editor.org/rfc/rfc2181#section-10.3) |
| `dns.mx.unresolvable` | `medium` | MX target does not resolve | [RFC 5321 §5.1](https://www.rfc-editor.org/rfc/rfc5321#section-5.1) |
| `dns.caa.missing` | `info` | No CAA record published | [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659) |
| `dns.axfr.allowed` | `high` | Nameserver allows unauthenticated zone transfers | [RFC 5936](https://www.rfc-editor.org/rfc/rfc5936), [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) |

### Domain Registration (`dns.whois`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `dns.whois.expiring_soon` | `medium` *(high < 7 days)* | Domain registration expires soon | [RFC 9083](https://www.rfc-editor.org/rfc/rfc9083), [ICANN expired registration](https://www.icann.org/resources/pages/expired-registration-2013-05-03-en) |
| `dns.whois.registrar_lock_missing` | `medium` | Domain has no registrar transfer lock | [RFC 5731](https://www.rfc-editor.org/rfc/rfc5731), [RFC 9083](https://www.rfc-editor.org/rfc/rfc9083) |

### Web Disclosure (`web.probe`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `web.disclosure.version_banner` | `info` | HTTP response header discloses software version | [OWASP WSTG-INFO-02](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server), [RFC 9110 §10.2.4](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.4) |

### Web Components (`web.components`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `web.components.known_vulnerable` | `medium` *(CVSS + KEV bump)* | Web component matches known vulnerabilities | [NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/) |

### Web TLS (`web.tls`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `web.tls.cert_expired` | `high` | TLS certificate is expired | [RFC 5280 §4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5), [OWASP WSTG-CRYP-01](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security) |
| `web.tls.cert_expiring` | `medium` *(high ≤ 7 days)* | TLS certificate expires soon | [RFC 5280 §4.1.2.5](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5) |
| `web.tls.hostname_mismatch` | `high` | TLS certificate does not match the hostname | [RFC 6125](https://www.rfc-editor.org/rfc/rfc6125), [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) |
| `web.tls.untrusted_chain` | `high` | TLS certificate chain is not trusted | [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), [OWASP WSTG-CRYP-01](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/01-Testing_for_Weak_Transport_Layer_Security) |
| `web.tls.weak_key` | `high` | TLS certificate uses a weak public key | [NIST SP 800-52r2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r2.pdf) |
| `web.tls.weak_signature` | `high` | TLS certificate uses a weak signature algorithm | [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996), [CA/B Forum BRs](https://cabforum.org/working-groups/server/baseline-requirements/documents/) |
| `web.tls.legacy_protocol` | `medium` | Server accepts deprecated legacy TLS protocol | [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996) |

### Web Headers, Cookies & CORS (`web.headers`, `web.cors`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `web.headers.hsts_missing` | `low` | HTTPS response lacks Strict-Transport-Security header | [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797), [OWASP Secure Headers](https://owasp.org/www-project-secure-headers/#http-strict-transport-security) |
| `web.headers.hsts_weak` | `low` | Strict-Transport-Security max-age is below 6 months | [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797) |
| `web.headers.csp_missing` | `low` | HTML response lacks Content-Security-Policy header | [CSP3](https://www.w3.org/TR/CSP3/), [OWASP Secure Headers](https://owasp.org/www-project-secure-headers/#content-security-policy) |
| `web.headers.csp_unsafe` | `low` | Content-Security-Policy permits unsafe script execution | [CSP3](https://www.w3.org/TR/CSP3/#unsafe-inline-usage) |
| `web.headers.clickjacking` | `low` | HTML response lacks framing protection | [OWASP Clickjacking](https://owasp.org/www-community/attacks/Clickjacking), [CSP3 frame-ancestors](https://www.w3.org/TR/CSP3/#directive-frame-ancestors) |
| `web.headers.nosniff_missing` | `info` | Response lacks X-Content-Type-Options: nosniff | [Fetch](https://fetch.spec.whatwg.org/#x-content-type-options-header), [OWASP Secure Headers](https://owasp.org/www-project-secure-headers/#x-content-type-options) |
| `web.cookies.insecure_flags` | `low` | Session-like cookie missing Secure, HttpOnly, or SameSite attribute | [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265), [OWASP SecureCookieAttribute](https://owasp.org/www-community/controls/SecureCookieAttribute) |
| `web.https.no_redirect` | `low` | Plain HTTP endpoint serves content without redirecting to HTTPS | [OWASP WSTG-CRYP-03](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/09-Testing_for_Weak_Cryptography/03-Testing_for_Sensitive_Information_Sent_via_Unencrypted_Channels) |
| `web.cors.wildcard_credentials` | `medium` | CORS reflects arbitrary origin with credentials allowed | [Fetch CORS](https://fetch.spec.whatwg.org/#http-cors-protocol), [OWASP WSTG-CLNT-07](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing) |

### Web Exposures (`web.exposures`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `web.exposure.git_repo` | `high` | Exposed version control metadata on web host | [OWASP WSTG-CONF-05](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces), [CWE-538](https://cwe.mitre.org/data/definitions/538.html) |
| `web.exposure.env_file` | `critical` | Exposed environment configuration file on web host | [CWE-538](https://cwe.mitre.org/data/definitions/538.html), [OWASP WSTG-CONF-04](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information) |
| `web.exposure.backup_archive` | `high` *(`low` `.DS_Store`)* | Exposed backup archive or metadata file on web host | [OWASP WSTG-CONF-04](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information), [CWE-530](https://cwe.mitre.org/data/definitions/530.html) |
| `web.exposure.debug_endpoint` | `high` *(`medium` Apache/PHP info)* | Exposed diagnostic or debug endpoint on web host | [CWE-215](https://cwe.mitre.org/data/definitions/215.html), [OWASP WSTG-CONF-05](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces) |
| `web.exposure.api_docs` | `info` | Public API documentation endpoint exposed | [OWASP API9:2023](https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/) |
| `web.exposure.admin_panel` | `info` | Publicly reachable administrative or login interface | [OWASP WSTG-CONF-05](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces) |
| `web.security.security_txt_missing` | `info` | Host lacks a valid security.txt vulnerability disclosure policy | [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) |

### WordPress Exposures (`web.wordpress`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `web.wordpress.xmlrpc_enabled` | `medium` | WordPress XML-RPC endpoint is enabled and publicly reachable | [WordPress Hardening](https://developer.wordpress.org/advanced-administration/security/hardening/), [OWASP WSTG-CONF-05](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces) |
| `web.wordpress.user_listing` | `low` | WordPress REST API publicly lists user accounts | [WordPress REST FAQ](https://developer.wordpress.org/rest-api/frequently-asked-questions/), [CWE-200](https://cwe.mitre.org/data/definitions/200.html) |
| `web.wordpress.debug_log` | `high` | WordPress debug log file is publicly accessible | [Debugging in WordPress](https://developer.wordpress.org/advanced-administration/debug/debug-wordpress/), [CWE-532](https://cwe.mitre.org/data/definitions/532.html) |
| `web.exposure.directory_listing` | `medium` | Web directory listing is enabled | [CWE-548](https://cwe.mitre.org/data/definitions/548.html), [OWASP WSTG-CONF-04](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information) |

### Binary Hardening (`binary.native`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `binary.hardening.no_pie` | `low` | Binary is not compiled as Position-Independent Executable (PIE) | [OWASP MASVS](https://owasp.org/www-project-mobile-app-security/) |
| `binary.hardening.no_nx` | `low` | Binary lacks Non-Executable Stack / DEP (NX) protection | [Executable space protection](https://en.wikipedia.org/wiki/Executable_space_protection) |
| `binary.hardening.no_relro` | `low` | ELF binary has no RELRO protection | [Hardening ELF binaries (RELRO)](https://www.redhat.com/en/blog/hardening-elf-binaries-using-relocation-read-only-relro) |
| `binary.hardening.partial_relro` | `info` | ELF binary has only partial RELRO protection | [Hardening ELF binaries (RELRO)](https://www.redhat.com/en/blog/hardening-elf-binaries-using-relocation-read-only-relro) |
| `binary.hardening.no_stack_canary` | `low` | ELF binary has no stack canary protection | [GCC Instrumentation Options](https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html) |
| `binary.hardening.no_fortify` | `info` | ELF binary does not use FORTIFY_SOURCE protections | [GNU Libc Source Fortification](https://www.gnu.org/software/libc/manual/html_node/Source-Fortification.html) |
| `binary.hardening.unsafe_rpath` | `low` | ELF binary defines an unsafe RPATH or RUNPATH | [CWE-426](https://cwe.mitre.org/data/definitions/426.html) |
| `binary.hardening.no_dynamic_base` | `low` | PE binary does not enable ASLR (DYNAMICBASE) | [MSVC /DYNAMICBASE](https://learn.microsoft.com/en-us/cpp/build/reference/dynamicbase-use-address-space-layout-randomization) |
| `binary.hardening.no_high_entropy_va` | `info` | 64-bit PE binary does not enable High-Entropy ASLR | [MSVC /HIGHENTROPYVA](https://learn.microsoft.com/en-us/cpp/build/reference/highentropyva-support-64-bit-aslr) |
| `binary.hardening.no_cfg` | `info` | PE binary does not enable Control Flow Guard (CFG) | [Control Flow Guard](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard) |
| `binary.hardening.unsigned` | `info` | Binary is not digitally signed | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) |
| `binary.hardening.no_hardened_runtime` | `low` | Mach-O binary does not enable Hardened Runtime | [Apple Hardened Runtime](https://developer.apple.com/documentation/security/hardened-runtime) |
| `binary.hardening.get_task_allow` | `low` | Mach-O binary enables `get-task-allow` entitlement | [Apple get-task-allow](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_get-task-allow) |
| `binary.components.known_vulnerable` | `medium` | Native binary embeds or links a component with known vulnerabilities | [NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/) |

### Binary Secrets & Endpoints (`binary.secrets`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `binary.secrets.aws_access_key` | `high` | Hardcoded AWS access key in binary | [AWS IAM Credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html) |
| `binary.secrets.github_token` | `high` | Hardcoded GitHub token in binary | [GitHub PATs](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) |
| `binary.secrets.gitlab_token` | `high` | Hardcoded GitLab token in binary | [GitLab Tokens](https://docs.gitlab.com/ee/security/tokens/) |
| `binary.secrets.private_key` | `high` | Private cryptographic key embedded in binary | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) |
| `binary.secrets.slack_webhook` | `high` | Hardcoded Slack incoming webhook URL in binary | [Slack Webhooks](https://api.slack.com/messaging/webhooks) |
| `binary.secrets.slack_token` | `high` | Hardcoded Slack API token in binary | [Slack Token Types](https://api.slack.com/authentication/token-types) |
| `binary.secrets.stripe_key` | `high` | Hardcoded Stripe API key in binary | [Stripe Keys](https://docs.stripe.com/keys) |
| `binary.secrets.google_api_key` | `high` | Hardcoded Google API key in binary | [GCP API Keys](https://cloud.google.com/docs/authentication/api-keys) |
| `binary.secrets.generic_api_key` | `medium` | Potential hardcoded API key or secret in binary | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |
| `binary.secrets.other` | `medium` | Hardcoded credential or secret in binary | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |
| `binary.references.internal_host` | `info` | Internal endpoint embedded in binary | — |
| `binary.network.cleartext_endpoint` | `info` | Cleartext HTTP endpoint embedded in binary | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) |

The `binary.secrets` sandbox extracts bounded ASCII and UTF-16LE strings per section from ELF, PE,
and Mach-O (thin and fat) binaries, `classes*.dex`, `res/values*/strings.xml`, and `resources.arsc`
from APKs, and `Payload/*.app/**/*.plist` (XML and binary) and `*.json` from IPAs (capped at 128
sections, 16 MiB read / 2 MiB text per section, and 64 MiB read / 8 MiB text total). It runs
`gitleaks` with the same rule set and ADR 0035 redaction/HMAC keying as `code.secrets`, extracts
up to 100 static endpoint references (filtering XML namespace hosts, RFC 2606 example domains, and
bare native filenames/reverse-DNS identifiers), links verified-root endpoints via
`RelationKind.REFERENCES`, and flags up to 20 internal hosts and 20 non-loopback `http://`
cleartext endpoints.

### Android APK Analysis (`binary.android`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `binary.android.debuggable` | `high` | Android APK has `android:debuggable` enabled | [OWASP MASTG-TEST-0039](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0039/) |
| `binary.android.allow_backup` | `low` | Android APK allows application data backup | [OWASP MASTG-TEST-0009](https://mas.owasp.org/MASTG/tests/android/MASVS-STORAGE/MASTG-TEST-0009/) |
| `binary.android.cleartext_traffic` | `medium` | Android APK permits cleartext HTTP network traffic | [Network Security Config](https://developer.android.com/privacy-and-security/security-config), [CWE-319](https://cwe.mitre.org/data/definitions/319.html) |
| `binary.android.user_cas_trusted` | `medium` | Android APK trusts user-installed CA certificates | [Trusting Additional CAs](https://developer.android.com/privacy-and-security/security-config#TrustingAdditionalCas), [OWASP MASTG-TEST-0021](https://mas.owasp.org/MASTG/tests/android/MASVS-NETWORK/MASTG-TEST-0021/) |
| `binary.android.exported_component` | `medium` *(high for `provider`)* | Android APK exports a component without permission protection | [OWASP MASTG-TEST-0029](https://mas.owasp.org/MASTG/tests/android/MASVS-PLATFORM/MASTG-TEST-0029/) |
| `binary.android.old_min_sdk` | `low` | Android APK supports legacy Android versions (`minSdkVersion < 24`) | [Network Security Config](https://developer.android.com/privacy-and-security/security-config) |
| `binary.android.v1_signature_only` | `medium` | Android APK is signed only with legacy JAR (v1) signature scheme | [APK Signature Scheme v2](https://source.android.com/docs/security/features/apksigning/v2), [CWE-345](https://cwe.mitre.org/data/definitions/345.html) |
| `binary.android.debug_certificate` | `high` | Android APK is signed with a debug or AOSP test certificate | [OWASP MASTG-TEST-0041](https://mas.owasp.org/MASTG/tests/android/MASVS-CODE/MASTG-TEST-0041/) |
| `binary.android.dangerous_permissions` | `info` | Android APK requests dangerous runtime permissions | [Android Permissions](https://developer.android.com/guide/topics/permissions/overview#runtime) |
| `binary.android.vulnerable_library` | `medium` *(CVSS + KEV bump)* | Android APK bundles a third-party library with known vulnerabilities | [OSV](https://osv.dev/), [NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/) |

### iOS IPA Analysis (`binary.ios`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `binary.ios.ats_disabled` | `medium` | iOS IPA disables App Transport Security globally (`NSAllowsArbitraryLoads`) | [Preventing Insecure Network Connections](https://developer.apple.com/documentation/security/preventing-insecure-network-connections), [OWASP MASTG-TEST-0065](https://mas.owasp.org/MASTG/tests/ios/MASVS-NETWORK/MASTG-TEST-0065/) |
| `binary.ios.ats_exceptions` | `low` | iOS IPA defines permissive App Transport Security exceptions | [NSAppTransportSecurity](https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity), [OWASP MASTG-TEST-0065](https://mas.owasp.org/MASTG/tests/ios/MASVS-NETWORK/MASTG-TEST-0065/) |
| `binary.ios.get_task_allow` | `high` | iOS IPA enables `get-task-allow` debugging entitlement | [Apple get-task-allow](https://developer.apple.com/documentation/bundleresources/entitlements/get-task-allow), [OWASP MASTG-TEST-0083](https://mas.owasp.org/MASTG/tests/ios/MASVS-RESILIENCE/MASTG-TEST-0083/) |
| `binary.ios.encrypted_binary` | `info` | iOS IPA contains FairPlay-encrypted Mach-O binary (limited analysis) | [OWASP MASTG-TECH-0059](https://mas.owasp.org/MASTG/techniques/ios/MASTG-TECH-0059/) |
| `binary.ios.url_schemes` | `info` | iOS IPA registers custom URL schemes | [Custom URL Schemes](https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app), [OWASP MASTG-TEST-0070](https://mas.owasp.org/MASTG/tests/ios/MASVS-PLATFORM/MASTG-TEST-0070/) |

The `binary-ios` analyzer runs inside the `binary-native` image (`image_key="binary-native"`),
parsing `Payload/*.app/Info.plist` via stdlib `plistlib`, Mach-O `LC_CODE_SIGNATURE` entitlements
and FairPlay `cryptid` via LIEF, and `embedded.mobileprovision` via a bounded pure-stdlib ASN.1
DER/BER CMS `SignedData` reader. Associated Domains (`com.apple.developer.associated-domains`)
feed verified-root `RelationKind.REFERENCES` asset-graph links (`#96`). `binary.native` inspects the
main Mach-O binary and bundled frameworks/dylibs (`no_pie`, `unsigned`, skipping macOS-only
`no_hardened_runtime` and duplicate `get_task_allow`), and records framework `Info.plist` versions
(`source="framework_plist"`) in `Asset.details["components"]` for CVE matching (`#104`).

### Code Analysis (`code.secrets`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `code.secrets.aws_access_key` | `high` | Hardcoded AWS access key in repository | [AWS IAM Credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html) |
| `code.secrets.github_token` | `high` | Hardcoded GitHub token in repository | [GitHub PATs](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) |
| `code.secrets.gitlab_token` | `high` | Hardcoded GitLab token in repository | [GitLab Tokens](https://docs.gitlab.com/ee/security/tokens/) |
| `code.secrets.private_key` | `high` | Private cryptographic key committed to repository | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) |
| `code.secrets.slack_webhook` | `high` | Hardcoded Slack incoming webhook URL in repository | [Slack Webhooks](https://api.slack.com/messaging/webhooks) |
| `code.secrets.slack_token` | `high` | Hardcoded Slack API token in repository | [Slack Token Types](https://api.slack.com/authentication/token-types) |
| `code.secrets.stripe_key` | `high` | Hardcoded Stripe API key in repository | [Stripe Keys](https://docs.stripe.com/keys) |
| `code.secrets.google_api_key` | `high` | Hardcoded Google API key in repository | [GCP API Keys](https://cloud.google.com/docs/authentication/api-keys) |
| `code.secrets.generic_api_key` | `medium` | Potential hardcoded API key or secret in repository | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |
| `code.secrets.other` | `medium` | Hardcoded credential or secret in repository | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |
| `code.references.internal_host` | `info` | Internal endpoint in repository configuration | — |

The `code.secrets` sandbox also extracts up to 100 distinct static references from code and
configuration, skipping tests, docs, lockfiles and examples. It scans eligible text files up to
2 MiB each and reads at most 64 MiB per archive for reference extraction. References include
hostnames, IPv4/IPv6, HTTP(S) origins, `s3://`, `gs://` and `az://`
names, and cloud endpoints such as Azure Blob hosts. Only origins are kept, not URL paths,
queries, fragments or credentials. The internal-host finding is one per repo, showing up to 20
internal hosts from configuration. Up to 50 unlinked references remain informational metadata;
only references covered by the org's live DNS proofs become graph links and discovered targets.

### Code Dependencies (`code.deps`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `code.deps.vulnerable` | `medium` *(CVSS + KEV bump)* | Repository uses a dependency with known vulnerabilities | [OSV](https://osv.dev/), [NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/) |

### CI/CD, Dockerfile & IaC Misconfigurations (`code.config`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `code.ci.pull_request_target_checkout` | `high` | GitHub Actions workflow checks out pull request head under pull_request_target | [Preventing pwn requests](https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/) |
| `code.ci.script_injection` | `high` | Untrusted GitHub event expression interpolated into workflow run script | [GitHub Actions script injections](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections) |
| `code.ci.unpinned_action` | `medium` | Third-party GitHub Action is not pinned to a full commit SHA | [Using third-party actions](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions) |
| `code.ci.excessive_permissions` | `medium` | GitHub Actions workflow grants write-all or omits permissions | [GITHUB_TOKEN permissions](https://docs.github.com/en/actions/security-for-github-actions/security-guides/automatic-token-authentication#modifying-the-permissions-for-the-github_token) |
| `code.docker.root_user` | `medium` | Dockerfile runs container as root without a non-root USER | [Dockerfile USER best practices](https://docs.docker.com/build/building/best-practices/#user) |
| `code.docker.add_remote_url` | `medium` | Dockerfile uses ADD with a remote URL | [Dockerfile ADD or COPY](https://docs.docker.com/build/building/best-practices/#add-or-copy) |
| `code.docker.secret_in_env` | `high` | Dockerfile embeds a secret or credential in ENV or ARG | [Docker build secrets](https://docs.docker.com/build/building/secrets/) |
| `code.docker.latest_tag` | `low` | Dockerfile base image uses :latest or an unpinned tag | [Dockerfile FROM best practices](https://docs.docker.com/build/building/best-practices/#from) |
| `code.iac.public_bucket` | `high` | Cloud storage bucket allows public access | [Amazon S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) |
| `code.iac.open_ingress` | `high` | Infrastructure firewall or security group allows unrestricted 0.0.0.0/0 ingress | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) |
| `code.iac.privileged_pod` | `high` | Kubernetes workload runs a privileged container | [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline) |

### Code Static Analysis (`code.sast`)

| Rule ID | Default severity | Title | References |
|---|---|---|---|
| `code.sast.sql_injection` | `high` | Potential SQL injection via dynamic query construction | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| `code.sast.command_injection` | `high` | Potential OS command injection via shell execution | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) |
| `code.sast.template_injection` | `high` | Potential server-side template or expression injection | [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html) |
| `code.sast.ssrf` | `high` | Potential server-side request forgery (SSRF) | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) |
| `code.sast.unsafe_deserialization` | `high` | Unsafe deserialization of untrusted data | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) |
| `code.sast.path_traversal` | `high` | Potential path traversal in filesystem access | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) |
| `code.sast.weak_crypto` | `medium` | Weak or deprecated cryptographic algorithm | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) |
| `code.sast.tls_verify_disabled` | `medium` | TLS certificate verification disabled in code | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |
| `code.sast.debug_mode` | `medium` | Debug mode enabled in application or production configuration | [CWE-489](https://cwe.mitre.org/data/definitions/489.html) |

---

Want to add a check? See [Writing a scanner plugin](writing-a-scanner.md).
