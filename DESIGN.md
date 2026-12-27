# DESIGN.md: attacksurf web UI design system

> **Status: foundation + visual tokens implemented (#6).** Structure, constraints, token names
> and WCAG 2.2 AA contrast-checked light/dark values live in
> `src/attacksurf/web/static/css/tokens.css` (verified by
> `tests/unit/web/test_design_tokens.py`). Agents: follow what's defined, don't invent new raw
> values in `app.css`; use existing tokens.

## 1. Principles

1. **Clarity over decoration**: security data first; every pixel helps triage.
2. **Severity is the main visual signal**: consistent everywhere (badges, charts, rows).
3. **Calm by default**: no alarm fatigue; red is reserved for high/critical.
4. **Fast and server-rendered**: HTMX partials, minimal JS, no layout shift on updates.
5. **Accessible**: WCAG 2.2 AA, keyboard-first, never color alone to convey meaning.
6. **Light and dark themes** from day one.

## 2. Tech constraints

- Jinja templates + HTMX + Alpine.js (ADR 0002). No SPA framework, no Node build step required
  at runtime.
- CSS approach (decided in #6): **plain CSS + design tokens**, no framework, no build step.
  `static/css/tokens.css` holds every value; `static/css/app.css` uses only `var(--…)`.
- Vendored assets only (no CDNs at runtime): HTMX and the **Alpine CSP build** in
  `static/vendor/` with `SHA256SUMS` (see its README). Strict CSP: no inline `<script>`, `style=`,
  `on*=` or `eval`. Alpine components are registered in `static/js/app.js` (`Alpine.data`), not
  written as inline expressions.
- Icons: Lucide (ISC) as an SVG sprite, `static/icons.svg`; use the `icon(name)` macro
  (`components/icon.html`), always next to visible text or an `aria-label`.
- Theme: `static/js/theme.js` sets `data-theme` before first paint (saved `localStorage` choice,
  else optional `<html data-default-theme="…">`, else OS preference). `static/js/app.js` keeps
  open tabs in sync via the `storage` event.

## 3. Design tokens

Defined once as CSS custom properties on `:root`, overridden under `[data-theme="dark"]`.

### Color
| Token | Purpose | Light | Dark |
|---|---|---|---|
| `--color-bg` | page background | `#f4f6f9` | `#0b0e14` |
| `--color-surface` | cards, tables | `#ffffff` | `#131822` |
| `--color-surface-2` | nested surfaces, table headers | `#edf0f5` | `#1c2331` |
| `--color-surface-hover` | interactive row/card hover | `#f8fafc` | `#181f2c` |
| `--color-border` | dividers | `#d0d7e2` | `#2a3346` |
| `--color-text` | primary text | `#111827` | `#f1f5f9` |
| `--color-text-muted` | secondary text | `#4b5563` | `#94a3b8` |
| `--color-primary` / `--color-primary-hover` | actions, links, focus | `#1d4ed8` / `#1e40af` | `#60a5fa` / `#93c5fd` |
| `--color-primary-subtle` | active nav / active bulk bar tint | `#eff6ff` | `#172554` |
| `--color-success` / `--color-warning` / `--color-danger` | status | `#166534` / `#92400e` / `#b91c1c` | `#4ade80` / `#fbbf24` / `#f87171` |
| `--pill-good-fg/-bg/-border` | positive status pill | `#166534` / `#dcfce7` / `#86efac` | `#bbf7d0` / `#052e16` / `#166534` |
| `--pill-bad-fg/-bg/-border` | negative status pill | `#991b1b` / `#fee2e2` / `#fca5a5` | `#fecaca` / `#450a0a` / `#991b1b` |
| `--pill-active-fg/-bg/-border` | in-flight status pill | `#1e40af` / `#dbeafe` / `#93c5fd` | `#bfdbfe` / `#172554` / `#1e40af` |
| `--color-backdrop` | behind modal dialogs | `rgb(15 18 24 / 50%)` | `rgb(0 0 0 / 65%)` |
| `--color-atlas-canvas` / `--color-atlas-grid` | Surface Map Atlas showcase canvas & dots (`#263`) | `#eef2f7` / `#cbd5e1` | `#0f141e` / `#1f293d` |
| `--color-hero-glow` | subtle hero radial glow (`#263`) | `rgb(29 78 216 / 7%)` | `rgb(96 165 250 / 10%)` |
| `--color-code-bg/-text/-muted/-accent/-border` | dark quickstart terminal block (`#263`) | `#0f172a` / `#f1f5f9` / `#94a3b8` / `#60a5fa` / `#1e293b` | `#090d14` / `#f1f5f9` / `#94a3b8` / `#60a5fa` / `#2a3346` |

### Severity scale (core)
| Token | Severity | Color (Light fg / bg · Dark fg / bg) | Icon/shape (non-color cue) |
|---|---|---|---|
| `--sev-critical-fg/-bg` | critical | `#991b1b` / `#fee2e2` · `#fecaca` / `#450a0a` | `octagon-alert` |
| `--sev-high-fg/-bg` | high | `#9a3412` / `#ffedd5` · `#fed7aa` / `#431407` | `triangle-alert` |
| `--sev-medium-fg/-bg` | medium | `#854d0e` / `#fef9c3` · `#fef08a` / `#422006` | `circle-alert` |
| `--sev-low-fg/-bg` | low | `#1e40af` / `#dbeafe` · `#bfdbfe` / `#172554` | `circle-arrow-down` |
| `--sev-info-fg/-bg` | info | `#334155` / `#e2e8f0` · `#e2e8f0` / `#1e293b` | `info` |

All severity colors must reach 4.5:1 contrast for text on their badge background in both themes.

### Typography
| Token | Value |
|---|---|
| `--font-sans` | TBD (system stack acceptable) |
| `--font-mono` | TBD (for DNS records, hostnames, evidence) |
| Type scale | TBD (e.g. 12 / 14 / 16 / 20 / 24 / 32) |

### Spacing, radius, elevation
| Token | Value |
|---|---|
| `--space-1 … --space-8` | TBD (4px base suggested) |
| `--radius-sm/md/lg` | TBD |
| `--shadow-sm/md` | TBD |
| Borders, focus ring, opacity | `--border-width`, `--border-width-accent`, `--focus-ring-width/-offset`, `--opacity-disabled` (placeholders) |
| Layout widths | `--nav-width`, `--auth-card-width`, `--user-menu-min-width`, `--field-min-width`, `--filter-min-width`, `--meta-column-min-width`, `--landing-max-width` |
| Line heights, weights, icons | `--line-height-body/-heading/-badge`, `--font-weight-semibold/-bold`, `--icon-size`, `--icon-size-lg`, `--measure` (placeholders) |

`app.css` uses only these variables (a test rejects raw colors); the only raw dimension is the
48rem mobile breakpoint, because CSS can't read custom properties inside `@media`.

## 4. Layout

- App shell: top bar (logo, org, user menu, theme toggle) + left nav (Dashboard, Assets,
  Repositories, Binaries, Scans, Findings, Settings) + content area. Collapses to a top menu on mobile. On
  phones (≤ 48rem) the
  top bar is two rows — brand + theme toggle, then user menu + Log out — with the email truncated
  (`title` keeps the full text), and the nav row scrolls horizontally inside itself, starting at
  the current page's item so the active tab is never hidden (`static/js/app.js`).
- Footer: "Source code" link (required by AGPL §13).
- Content width: `.content` fills the main column at every width (no max-width cap). Prose that
  needs a shorter line caps itself with `--measure` (empty-state copy, dialogs), and wide tables
  scroll inside `.table-wrap` (`.content` keeps `min-width: 0`).
- Templates: `layouts/base.html` (shell), `layouts/public.html` (public landing page at `/`,
  `data-default-theme="dark"`), `layouts/auth.html` (login/signup with brand link to `/`),
  `layouts/fragment.html` (HTMX partial), pages in `pages/`, errors in `errors/error.html`.

## 5. Components

Implemented as Jinja macros in `templates/components/`. Each entry: purpose, variants, states.
Built in #6: `button`, `severity_badge` + `status_pill` (`badges.html`), `data_table` +
`pagination` (`table.html`), `empty_state`, `flash_messages`, `icon`; #7 added `form_field`,
`form_error`, `csrf_field` (`form.html`) and `layouts/auth.html` (signed-out pages). #13 added
`select_field` and `form_field(autofocus=)` (`form.html`), `confirm_dialog` (`confirm.html`),
`relative_time` (`time.html`) and call-block cells for `data_table`. #14 added
`ownership_badge` + `ownership_card` (`verification.html`) and `Alpine.data("copyField")`.
#87 added `file_field` (`form.html`); #101 reuses it for the binary upload form. #97 added the
Repositories list and detail pages (`pages/repositories.html`, `pages/repository_detail.html`),
`category_chips`, `finding_group` + `code_finding` + `file_locations`
(`components/code_findings.html`), the `filesize` template filter, and `nav_items`' Repositories
entry (`folder-git-2` icon). #108 added the Binaries list and detail pages (`pages/binaries.html`,
`pages/binary_detail.html`), `pages/_upload_binary_version_form.html`,
`components/binary_panels.html` (`hardening_pill`, `hardening_matrix_card`, `signing_card`,
`components_card`, `endpoints_card`, `android_panel_card`, `ios_panel_card`,
`binary_finding_group`), and `nav_items`' Binaries entry (`binary` icon). #24 added
`/settings` AI provider configuration (`_ai_settings_form.html`, `Alpine.data("aiSettingsForm")`
replace-key `<dialog>`), `confirm_dialog` for removing a saved key, polled connection test status
(`_ai_test_status.html`, `.ai-test-status`), a monthly token/cost `data_table`, and `.notice-list`.
Specs (visuals) stay TBD.

| Component | Notes | Spec |
|---|---|---|
| Button | primary / secondary / danger / ghost; loading state for HTMX (`htmx-request`) | TBD |
| Severity badge | text + color + icon, never color alone | TBD |
| Source suppression | A neutral “Suppressed by `.gitleaksignore`” pill sits beside (not in place of) the finding status on the findings list and detail. Scan progress reports the number of suppressed matches, including zero, and warns if the ignore file exceeded a limit. | TBD |
| Status pill | finding: open / fixed / accepted_risk / false_positive / regressed; scan: queued / running / completed / failed / cancelled | TBD |
| Data table | sortable headers, filters bar, pagination, row selection for bulk actions, empty state. Rich cells (links, badges, `<code>`): `{% call(row, key) data_table(...) %}`, still autoescaped. Wide tables scroll inside `.table-wrap` (`.content` has `min-width: 0`) | TBD |
| Card / stat tile | dashboard counts by severity | TBD |
| Form field | label, hint, inline error (HTMX validation) | TBD |
| File field | `file_field(name, label, accept=, error=, hint=)`: a native file input with the form field's label, hint and inline error; never a `value`. The hint states accepted formats and the size limit. Set `autofocus` on a rejected upload's picker, not on initial render | TBD |
| Flash / toast | success / error / info | TBD |
| Progress | scan stage progress (`pages/_scan_progress.html`, polled via HTMX): Queued or Running while active, a "N of M jobs finished" line with `role="status"`, a native `<progress>` element, a per-job table (stage, scanner, asset, status pill, sanitized error, finished time), the new/fixed/regressed/observed finding counts by severity with new/disappeared asset links (each bucket capped at 100 rows with a "Showing N of M" notice). The section polls itself (`hx-get` to `ui.scan_progress`, `hx-trigger="every 2s"`, `hx-target="this"`, `hx-swap="outerHTML"`, `hx-sync="this:replace"`, `aria-busy`); once the scan is terminal the attributes are gone, so polling stops and the final swap reveals the diff. The same response carries out-of-band swaps (`hx-swap-oob`) for the status pill, the meta block and the cancel action outside the section; the cancel action (behind `confirm_dialog`, secondary variant) lives outside the polled subtree, so a poll never closes the dialog mid-read. The scan detail page includes the same fragment for first paint | Implemented in #21 (visual spec TBD) |
| Code / evidence block | monospace, escaped, copy button, size-capped with "show more" | TBD |
| Findings list | filter bar (severity, status, root, rule, asset substring, sort, "new since last scan") swapping only the results region; columns select / severity / finding (title + rule + location) / asset / root / status / first seen / last seen; export CSV/JSON links live in the swapped region so they always match the filters. The results region warns next to the export actions when the current filtered total exceeds the download cap. #22 | Implemented in #22 (visual spec TBD) |
| Finding detail | breadcrumb, severity + status, meta (`dl.meta`: asset, root, rule, location, confidence, scanner, dates, scan count), description, evidence cards (one per record: structured fields + `<pre class="evidence-body">`, visibly truncated when capped), remediation, references, AI panel, timeline, status form. Every scan-derived value stays autoescaped. #22 | Implemented in #22 (visual spec TBD) |
| Bulk action bar | checkbox selection inside a form wrapping the table, a "Select all" checkbox and live count (progressive enhancement in `static/js/app.js`, event delegation on `.bulk-form`; the strict CSP build does not run Alpine handlers on the swapped table), status select, comment input and submit. The server owns the 50-item cap and all-or-nothing semantics; a filter swap clears the selection. #22 | Implemented in #22 (visual spec TBD) |
| AI panel | AI triage output (`components/ai_panel.html`, ADR 0029). `ai_triage_panel(triage, scanner_severity)` on the finding page: an `.ai-label` line (AI-generated, model, prompt version, when, "a person decides"), then `dl.meta` with a `priority_pill` (P1 `bad`, P2 `active`, P3/P4 neutral, always with words), the AI's severity badge beside the scanner's, false-positive likelihood, AI confidence, and (for code findings, #99) optional "Likely test/example code" / "Dev dependency only" pills, then rationale, exploitation, reachability, advisory suggested fix (labeled "advisory, never applied"), and remediation steps. An untriaged finding keeps the muted "hasn't run" line. A judgment made before its finding last changed (`stale`) stays visible with an `.ai-stale` note and an "Outdated" `stale_marker()` (warning color, words not color alone), on the finding page and beside its priority on the scan page. On the scan page `pages/_scan_triage.html` is a card of its own (`#scan-triage`): it polls itself every 2 s from first paint while the scan is active, for a minute after it completes (until its triage job appears), and while the run is queued or running ("N of M assets done…", `role="status"`), shows skip and failure notices, then a `data_table` of the scan's judged findings, most urgent first, capped at 100 with a "Showing N of M" line. All AI text stays autoescaped. Never call an LLM in a request | Implemented in #25, #99 |
| AI exposure summary | Post-triage scan brief (ADR 0030). On the scan page `pages/_scan_summary.html` (`#scan-summary`, route `ui.scan_summary`) polls itself every 2 s while the scan is active, for a minute after completion, while triage is running, and while `ai.summarize` is queued or running (`Queued…` / `Summarizing…`, `role="status"`), shows skip or failure notices, then renders the shared `ai_label` line, the headline (`.ai-summary-headline`), ranked key risks linking to `/findings/<id>`, notable assets linking to `/assets/<id>`, changes since the last scan, and an ordered next-actions list. On the dashboard `pages/dashboard.html` renders the org-level **Organization AI exposure summary** card (`pages/_org_exposure_summary.html`, `#org-exposure-summary`, ADR 0048) with HTMX polling, CSRF-protected Refresh button, stale marker, cross-module risk chains with connected asset paths (`.ai-chain-path`, linking to repo/binary/asset detail), module pills, linked findings, and chain-breaking remediation (hidden when an org has zero candidates and no stored summary/job), followed by per-root "Latest AI summary" cards (`.ai-summary-grid`, `.ai-summary-card`). All AI text stays autoescaped and uses only `tokens.css` variables | Implemented in #26, #111 |
| Empty state | illustration/icon + one-line explanation + primary action | TBD |
| Modal / confirm | destructive actions (archive asset, accept risk): `confirm_dialog(id, trigger_label, title, message, action, confirm_label, trigger_variant="danger", confirm_variant="danger")`, a native `<dialog>` opened by `Alpine.data("confirmDialog")`; focus starts on Cancel, Escape closes, confirm POSTs with CSRF. Keep the danger variant for anything that removes data; reversible or recoverable actions (rotate a token) use `secondary` | TBD |
| DNS chain / records | monospace `asset → CNAME → IP` chain with `overflow-wrap:anywhere`, then a data table of record type → values; non-public addresses called out in muted text. All values are scan data and stay autoescaped | TBD |
| Ownership card | proof of domain control: status badge, the exact TXT record in a `.copy-field` with a copy button (`Alpine.data("copyField")`, the code block stays selectable without the Clipboard API), and admin-only actions (start / verify now / rotate behind a confirm). Subdomains show their root's record read-only. A check queued past the grace with no consumer renders `Stalled` with a queue (not record) explanation and stops polling (#174) | TBD |
| Scheduled rescans card | overview card on an active root: status line (`Weekly. Next run: <exact UTC time>` or `Scheduling is off.`), and for admins a plain POST form with a labeled `enabled` checkbox, a `Daily`/`Weekly` `select_field`, and a `Save schedule` secondary button. Members see the status only; no JS, no polling. Absolute times use `<time datetime>` plus the `exact_time` filter because a future due date reads as "just now" in the relative macro (#27) | TBD |
| URL intake & filter | tabbed Asset intake includes an "Add a URL" inline-validated HTMX panel (`_add_url_form.html`, `Alpine.data("assetIntake")`); the Assets filter bar includes a `Technology` dropdown filtering `Asset.details["technologies"]` (#80) | Implemented in #80 (visual spec TBD) |
| Overlapping root hierarchy | on `/assets`, nested active roots render `Root · inside <enclosing link>` in the Root column; on `/assets/<id>`, `dl.meta` adds `Inside root` on nested roots and `Nested roots` (direct active nested root links) on enclosing roots; adding a nested root flashes `(inside <enclosing>)` (#117, ADR 0049) | Implemented in #117 (visual spec TBD) |
| Asset tags & inline editor | `pages/_asset_tags.html` inside `dl.meta` on `pages/asset_detail.html`: clickable `.tag` filter links (`/assets?tag=`), `.tag-system` border + tooltip distinguishing AI-managed `notable` (ADR 0030), compact `Edit` toggle swapping in a CSP-safe HTMX form (`GET`/`POST /assets/<id>/tags`, non-JS `?edit_tags=1` fallback, inline 422 errors, `Saved` status region, reserved-tag note when `notable` is attached); `/assets` renders clickable tag links and native `<datalist>` suggestions from the org's existing tags (#115) | Implemented in #115 (visual spec TBD) |
| URL detail panels | overview cards on `URL` assets (`pages/asset_detail.html`, `check_pill` macro in `badges.html`): unverified notice (when covering root is missing/unverified), Web endpoint (status pill, title, content type, final URL, `.redirect-chain`), Technologies (`.tech-list` chips linked to `/assets?tech=`), TLS summary (`dl.meta` with protocol, cipher, issuer, expiry, trust/hostname `check_pill`s), and Security headers (`.header-grid` / `.header-tile` pass/fail grid). All scan-derived values stay autoescaped (#80) | Implemented in #80 (visual spec TBD) |
| Repository list | `pages/repositories.html` (`/repositories`): one row per `repo` asset — monospace link to the detail page, source pill (`Uploaded archive` / `GitHub` / `Cloned URL`), last scan (relative time + `Snapshot <12 hex>` or `Commit <12 hex>`, `Never scanned`), language chips (`.tag`), and open findings (count + severity badge + `.category-chips` with one `.category-chip` per category: `Secrets 2`, `Vulnerable dependencies 1`, …). Empty state links to `/assets` to upload a codebase. Paginates at 25 | Implemented in #97 (visual spec TBD) |
| Repository detail & code findings | `pages/repository_detail.html` (`/repositories/<id>`): breadcrumb back to the list, monospace title with archived and ownership badges, `Rescan` (POST, CSRF) or `View scan progress` while queued/running (a fetched Git pack requires a fresh fetch to recheck ownership), `dl.meta` (type, source, uploaded file, snapshot/commit with the full digest in `title`, last scan, verification, open findings, tags), an ownership notice for an unverified fetched repo, an "AI risk summary" card (`pages/_scan_summary.html`, ADR 0042: polls while queued/running, renders `ai_label`, headline, "What this repository is", "Exposed surfaces", "Secrets to rotate first" linked to `/findings/<id>`, "Top risks", "Changes since last scan", and "Next actions"), a "Repository contents" manifest card (format, files, size via the `filesize` filter, skipped entries + sample reasons, language chips, last analyzed), then one card per finding category in the fixed order Secrets → Vulnerable dependencies → Code patterns → CI/CD & infrastructure → Other. Each `.code-finding` block: severity badge, title link, status pill, rule `<code>`, confidence + last seen, and a monospace `.file-list` of `path:line` locations — linked to the forge blob at the scanned commit for `github.com`/`gitlab.com` (`rel="noreferrer noopener"`, every segment percent-encoded) and plain text for uploads — with a full SHA and a link to that revision on historical occurrences, `(test or fixture path)` markers, `Showing N of M locations`, and a "the scanner caps this list, so more may exist" note when the scanner's own occurrence cap hid the rest. Ends with the latest 5 scans. Empty states distinguish "not scanned yet", a fetch that completed without code analysis, "analysis not finished", "no code findings" after a completed scan, and a failed/cancelled last scan. The list caps at 200 findings; per-category open counts still come from the database, a note above the scan list links to the findings table, and a category the cap cut out entirely keeps its heading, count and a link instead of disappearing | Implemented in #97, #100 (visual spec TBD) |
| Binary list | `pages/binaries.html` (`/binaries`): one row per uploaded `binary` build — format, monospace name link (with `sha256` prefix and uploaded filename), version, architecture summary, uploaded time, and open findings (count + severity badge + `.category-chips` per category). Paginates at 25; empty state links to `/assets` to upload a binary or mobile app | Implemented in #108 (visual spec TBD) |
| Binary detail & hardening matrix | `pages/binary_detail.html` (`/binaries/<id>`, macros in `components/binary_panels.html`): breadcrumb back to the list, `Rescan` (POST, CSRF) or `View scan progress` while queued/running, overview & copyable file hashes (`SHA-256`, `SHA-1`, `MD5`), an "AI risk summary" card (`pages/_scan_summary.html`, ADR 0047: polls while queued/running, renders `ai_label`, headline, "What this binary is", structured "Capabilities" list omitting empty dimensions, "Privacy-relevant SDKs", "Top risks" linked to `/findings/<id>`, "Changes since previous version", and "Next actions"), app version history with inline HTMX new-version upload (`pages/_upload_binary_version_form.html`), signing & provisioning card, per-slice/ABI hardening matrix (`.hardening-table` inside focusable `role="region"` `.table-wrap` using `hardening_pill` with `.pill-warn` for partial states), conditional Android manifest/NSC/permissions/exported components/deep links panel or iOS ATS/entitlements/encryption/URL schemes/associated domains/frameworks panel, components & Android SDKs table cross-linked to CVE/advisory findings, extracted endpoints linked to in-scope assets (out-of-scope references as escaped plain text), grouped binary findings (`binary_finding_group`), and recent scans. `asset_detail.html` adds an "Open binary view" link for `binary` assets. Rendered screens live in `docs/images/108-binaries/` (`26-binaries`..`28-asset-detail-binary`, captured by `scripts/capture_screenshots.py`) | Implemented in #108, #110 (visual spec TBD) |
| Public landing page | `layouts/public.html` + `pages/landing.html` (`GET /`, #263): dark-first **Surface Map Atlas** landing page (`data-default-theme="dark"` with full light-theme parity, strict CSP, zero external CDNs). Auth- and signup-aware CTAs (`Dashboard` + CSRF `Log out` POST form when signed in; `Start free` + `Log in` when signup open; `Log in` + `Self-host` when closed), hero 2-panel Asset Surface Graph + AI Priority Queue (`AI-generated — a person always decides`), 3-column value strip, 3 alternating deep-dive previews (DNS/TLS headers, binary hardening matrix, BYO LLM budget/cache), Docker Compose quickstart terminal reusing `copyField`, and AGPL-3.0 §13 footer. Authenticated dashboard moved to `GET /dashboard` | Implemented in #263 |

Rendered screens of both pages (desktop and phone, light and dark) live in
`docs/images/97-repositories/` and are regenerated by `make screenshots` (screens
`21-repositories`, `22-repository-detail`, `23-asset-detail-repo`,
`24-repository-detail-fetched-pack`).

## 6. Interaction patterns (HTMX)

- Partial responses: routes call `web.rendering.render_page()`; pages start with
  `{% extends "layouts/fragment.html" if is_htmx else "layouts/base.html" %}`. HTMX requests get
  the fragment; boosted requests, history restores (`HX-History-Restore-Request`: Back after
  `hx-push-url` when HTMX's history cache misses, which HTMX sends with `HX-Request` and swaps
  into the whole `<body>`) and normal loads get the full page (`Vary` on all three headers).
- Long-running work: show job progress via polling (`hx-trigger="every 2s"`), stop when done.
  Give links inside the progress table stable per-job IDs so HTMX restores keyboard focus when
  it replaces the table; several jobs can point to the same asset.
  Ownership cards poll the viewed asset, including subdomains inheriting a root's proof, so
  refreshing a read-only card preserves its available actions. A verify job still queued past
  the grace stops polling and names the queue, not the record (#174).
- Forms: inline validation errors; disable the submit button during request.
- Destructive actions: confirm modal; never one-click delete.
- Lists: filters update the URL query string (`hx-push-url`) so views are shareable. The
  filter form targets only the results region (`hx-target` + `hx-select="#…-results"`), so
  inputs keep focus while typing; search fires on `input changed delay:300ms`. Without JS it
  is a plain GET form. Put `hx-sync="this:replace"` on the form: the search box sends its own
  requests and inherits it (`this` resolves to the form), so an older response can't overwrite
  newer results. Same on tab bars. The findings list's export links and bulk form live inside
  the swapped region for the same reason: they must carry the filters currently on screen.
- Bulk actions (findings): a form wraps the results table; checkboxes are `name="finding_ids"`
  with `data-bulk-item`, the bar posts one status plus an optional comment to a URL carrying the
  current filters. "Select all" and the live count are plain event delegation in
  `static/js/app.js` (not Alpine: the CSP build does not reliably run handlers on the swapped
  table), and they are only a convenience; the server enforces the cap, the required
  suppression comment and all-or-nothing application.
- Tabs on detail pages are links (`?tab=…`, `aria-current="page"`); the tab bar lives inside the
  swapped region so its state updates with the content.
- Inline-validated forms swap themselves (`hx-target="this"`, 422 with the field error) and set
  `autofocus` on the invalid field; success responds with `HX-Redirect` (and a flash).
- Upload forms are inline-validated forms with `enctype="multipart/form-data"` **and**
  `hx-encoding="multipart/form-data"` (HTMX otherwise sends no file), `csrf_field()` and
  `hx-disabled-elt="find button"`. A rejected upload re-renders the form with the error (413 /
  415 / 422 / 429 / 503), including a 413 or 429 raised before the view runs
  (`web.uploads.upload_form`); when storage isn't configured the form is replaced by one muted
  line saying so. Each upload form is its own card and partial on the Assets page (codebase,
  then binary), with its own file field name so ids and errors don't collide: an HTMX swap
  passes `upload_error`, a full-page render scopes `<field>_error` to its form. Repository archive
  validation returns focus to the re-rendered file picker. Leave `accept` off when the format
  has no dependable extension (executables); the hint lists the formats. To check updated code,
  upload a new archive; `Rescan` repeats analysis of a stored snapshot. On `/binaries/<id>`, the
  version upload form (`POST /binaries/<id>/versions`) links the new build to the previous asset
  and redirects to the new binary detail page, keeping prior versions active.
- An uploaded file's name is shown as "Uploaded file" in the asset's meta list, in monospace,
  escaped and wrapping (`overflow-wrap: anywhere`); a binary's title is its `sha256:` value.
- Dates: `relative_time(dt)` renders "3 days ago" with the exact UTC time on hover (§7).

## 7. Content and tone

- Plain language; explain *why it matters* and *how to fix*, not just jargon.
- AI-generated text always labeled as such.
- Dates: relative ("3 days ago") with exact timestamp on hover.
- Hostnames, records, and evidence in monospace, never truncated without a way to see all.

## 8. Accessibility checklist

- [x] Contrast AA in both themes (`tests/unit/web/test_design_tokens.py`)
- [x] Visible focus ring (`--color-primary`)
- [x] All interactive elements reachable by keyboard
- [x] HTMX updates announced (`aria-live` on status regions)
- [x] Tables have proper headers; icons have labels

## 9. Open items (to complete with Claude Design)

- [ ] Brand: logo, name lockup, favicon, social preview image
- [x] Color palette + severity scale (light/dark), contrast-verified
- [x] Typography and spacing scales
- [x] Component specs for the table above
- [x] Key screens: dashboard, asset list/detail, scan progress, findings list/detail, settings
  (all screens rendered & regression-checked via `scripts/capture_screenshots.py` and `tests/e2e/web/`)
- [x] Decide CSS approach (#6): plain CSS + tokens
