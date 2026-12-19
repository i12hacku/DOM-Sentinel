# Changelog

All notable changes to DOM Sentinel are documented here.
This project follows [Semantic Versioning](https://semver.org/) and the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

- **MAJOR** — breaking changes (removed features, changed permissions or stored-data format)
- **MINOR** — new features that keep working the same way for existing users
- **PATCH** — bug fixes only

## [Unreleased]

## [2.5.0] - 2026-12-19

### Added

- **PDF export** (**.pdf** next to **.html** on the Findings tab): opens the HTML report in a new extension tab and shows the print dialog. Choose **Save as PDF** as the destination; the suggested file name matches the other exports (`scan-<host>-<time>.pdf`). The report is passed through `storage.session` (memory only) under a one-time key that the print page deletes once read. The page re-strips any script, inline handler or `javascript:` URL before showing the report. No new permissions; works in Chrome, Edge and Firefox.

## [2.4.1] - 2026-12-19

### Fixed

- **Scans failing on some sites in Microsoft Edge** with "This page cannot be scanned (browser-internal page or Web Store)". `chrome.dom.openOrClosedShadowRoot()` throws on elements it does not accept (for example SVG elements), and one throw aborted the whole scan. Non-HTML elements are now skipped and a rejected element no longer stops the scan.
- **Misleading scan errors**: any error whose stack trace contained `chrome-extension://` was reported as a browser-internal page. Errors are now matched on their first line only, and each cause gets its own message: no site access (with an **Allow access to this site** button in the side panel), a browser error page, an administrator policy block, local files without "Allow access to file URLs", and real internal pages (which now include Chrome's own wording).
- Before scanning, the extension checks it has access to the tab's site, so a site whose Site access is set to "On click" or "On specific sites" gets a clear message instead of a scripting error.

## [2.4.0] - 2026-12-19

### Added

- **Firefox (MV3) support** as a separate build: `npm run build:firefox` writes `dist/firefox/` with a manifest generated from `manifest.json` (event-page background, sidebar instead of side panel, Firefox 128+). The toolbar button toggles the sidebar. See README for install steps and Firefox limitations. The Chrome manifest and its permissions are unchanged.
- `npm run check` validates the generated Firefox manifest; CI builds, lints (`web-ext lint`) and attaches `dom-sentinel-firefox-<version>.zip`.
- **Custom rule packs**: import JSON files under **Settings → Rule packs** to add your own checks without code changes. Rule kinds: regular expressions over page sources (scripts, HTML, storage, globals, console), required and forbidden response headers (page and API responses), cookie flag requirements, and regular expressions over captured API traffic (URLs, headers, bodies). Packs can be turned on and off or deleted; enabled packs run on every scan, and their findings carry the pack's name and rule ID. Packs never run code; patterns prone to catastrophic backtracking are refused, sizes and match counts are capped, and matched values are masked. See the README and `examples/rule-packs/example-pack.json`.
- **SARIF export** (**.sarif** next to **Export .md** on the Findings tab): a SARIF 2.1.0 log for code scanning tools such as GitHub. One rule per finding type, levels and `security-severity` mapped from DOM Sentinel severities, the page URL (with credential-like query values masked) and element selector as locations, stable fingerprints shared with the review workflow, suppressions for findings reviewed as false positive or accepted risk, and `baselineState` (new / unchanged) when a previous scan exists. The README shows how to upload it to GitHub code scanning.

### Changed

- **Refreshed panel UI** (side panel, Firefox sidebar and DevTools panel): design tokens for both themes, a tab bar that wraps into a compact grid below 560px instead of cutting off tabs (Firefox DevTools, narrow side panels), severity chips and badges that meet WCAG AA contrast in light and dark, clearer finding cards with an expand indicator and a highlighted fix block, segmented review buttons, dashed empty states and a loading spinner, the extension version next to the wordmark, arrow-key navigation and `aria-selected` on tabs, visible focus rings, and motion that respects reduced-motion settings. No change to scanning or findings.

## [2.3.0] - 2026-12-19

### Added

- **HTML report export** (**.html** next to **Export .md** on the Findings tab): one self-contained, printable document with the severity bar, changes since the last scan, open findings grouped by severity and category (with review and "New" labels), dismissed and fixed findings, and a recon appendix. Every page-derived string is HTML-escaped and a Content-Security-Policy blocks scripts, so a scanned page can't inject code into the report. Use **Print → Save as PDF** for a PDF.
- **Network** tab: every XHR and fetch call the tab makes since it last loaded (up to 300), newest first, with method, path, status, size and time. Filter by text, issues, failures, other origins or recorded bodies. Each request opens to its headers and a response body preview. The list refreshes live while the tab is open and starts over on a full page load (not on single-page-app route changes).
- Response bodies of fetch and XMLHttpRequest calls are recorded by the page hook: JSON and text only, up to 50 KB each and 2 MB per tab. Responses are read from a clone, so the page behaves exactly as before.
- New **API traffic** findings: bearer tokens, Basic-auth passwords and API keys sent from JavaScript; passwords, tokens, session IDs and email addresses in request URLs; API calls over plain HTTP from an HTTPS page; credentialed CORS that echoes the Origin or trusts `null`; `Access-Control-Allow-Origin: *` on authenticated calls; JSON responses without `nosniff`; and secrets in recorded response bodies. Bearer JWTs are decoded and checked like other JWTs.
- Tokens, keys, cookies, passwords and session IDs are masked in the Network tab, in findings and in exports.
- The Recon tab shows how many API calls were captured at scan time.
- Live postMessage monitor: every incoming `message` event is recorded with its origin, sender (parent, opener, iframe or other), a size-capped preview of the data and a timestamp. `message` listeners registered with `window.addEventListener` are counted with a short preview of the handler. Anything that looks like a secret is masked before it is stored.
- Console tab: **postMessage** filter that shows received messages (origin, sender, same/cross-origin) and registered listeners (whether the handler checks `event.origin`).
- Scan findings for messages received from other origins (info; low for the opaque `null` origin), and for message listeners that are active while cross-origin messages arrive (low, linked to the "postMessage listener without an origin check" code finding).
- Open-redirect hints: links, forms, form fields and the page URL carrying `redirect`, `redirect_uri`, `next`, `url`, `return`, `returnUrl`, `continue`, `dest` or `goto` with an absolute or `//` URL (low; medium on login, logout and OAuth paths), with steps to test safely. Shadow DOM and same-origin frames are covered.
- Trusted Types check: info finding when a CSP exists without `require-trusted-types-for 'script'`.


## [2.2.0] - 2026-11-07

### Added
- Review findings as **Confirmed**, **False positive** or **Accepted risk**. Reviews are saved per site and reapplied automatically on every scan.
- Review filter (Hide dismissed, Not reviewed, Confirmed, False positives, Accepted risks, All findings) and a "reviewed" progress count.
- Undo after dismissing a finding, and a "dismissed" link in the header that shows dismissed findings.
- Settings: delete all reviews saved for the current site.
- Scan comparison: each scan is compared with the previous scan of the same page. The header shows how many findings are new, fixed and unchanged.
- "New" flag on findings that appeared since the last scan, and **New since last scan** / **Fixed since last scan** options in the findings filter.
- Markdown and JSON exports include the changes since the last scan and the list of fixed findings.
- Settings: delete the scan history saved for the current site.
- DOM Sentinel logo as the extension icon (toolbar, extensions page, DevTools tab), with `icons/make-icons.ps1` to regenerate the sizes from the source logo.
- Single-page app support: route changes (`history.pushState`, `#/hash` routes) are detected without a reload. Earlier results stay visible, marked as out of date, with a **Scan this page** button.
- Optional setting to rescan automatically when the page address changes on a tab you've already scanned.
- Scans now cover open and closed shadow DOM and same-origin iframes (nested to any depth). Selectors that cross these boundaries use `host >>> inner`, and highlight, reveal, the inspector and **Show in Elements** all follow them.
- The Recon tab shows how many shadow roots and frames were scanned, and how many cross-origin frames were skipped.
- Unit tests for the rule engine and the streaming AI client (`npm test`), an extension check (`npm run check`), and GitHub Actions CI that also builds an installable zip.

### Changed
- AI answers now stream into the panel as they are written, with a live timer and a **Stop** button.
- Script generation asks the model to think less ("fast mode"), so scripts arrive much sooner. The setting each model accepts is detected automatically.
- A model that doesn't start answering within 25 s, or stops for 20 s, is abandoned for the next one. A busy (503) model is retried once instead of three times.
- The severity bar, counts and tab badge now leave out dismissed findings.
- Markdown export lists each finding's review and moves dismissed findings to their own section. JSON export adds a `review` field to each finding.
- "Explain and prioritise findings" no longer sends dismissed findings to the AI.
- Scan history is kept per route, so `/settings` and `#/billing` are each compared with their own earlier scans. Reviews still apply across the whole site.
- Scanning waits for a page that is still loading to finish first.

### Fixed
- A secret's context snippet could show a *different* secret found nearby in full. Every detected secret is now masked in all evidence and exports.
- JWTs with an issue time of `0` skipped the long-lifetime check.

## [2.1.0] - 2026-11-06

### Added
- Threat spectrum bar in the header that shows the page's severity mix and works as a severity filter.
- Light and dark themes that follow the system setting, or the DevTools theme inside DevTools.
- Empty states that explain what each tab does before the first scan.
- Keyboard and screen-reader support: visible focus outlines, expandable finding rows, and announced status messages.

### Changed
- Redesigned the panel with ruled finding rows, a "How to fix or verify" note on each finding, and plainer labels.
- Findings, hidden elements and recon data are now shown as rows on one sheet instead of separate cards.

## [2.0.1] - 2026-11-06

### Fixed
- The side panel header no longer shows "null" after the domain on root URLs such as `https://example.com/`.
- AI requests now retry when Gemini is temporarily overloaded (HTTP 503/429/500).
- AI requests now raise the token limit when a "thinking" model uses it all before answering (`MAX_TOKENS`).

## [2.0.0] - 2026-11-05

### Added
- Local rule-based scanner covering security headers, cookie flags, secrets and JWTs, DOM XSS hints, forms, mixed content, Subresource Integrity, source maps, vulnerable libraries and console errors.
- Hidden element discovery with reveal and restore on the live page.
- Recon view, JavaScript runner with snippets, element picker and editor.
- DevTools "Security" panel and Elements sidebar, alongside the side panel.
- Optional opt-in active checks for well-known sensitive paths.
- Markdown and JSON report export.

### Changed
- Gemini AI is now optional. The model is picked automatically from those your key can use.
- Replaced the popup with a side panel, so results stay visible while you browse.

[Unreleased]: https://github.com/i12hacku/DOM-Sentinel/compare/v2.5.0...HEAD
[2.5.0]: https://github.com/i12hacku/DOM-Sentinel/compare/v2.4.1...v2.5.0
[2.4.1]: https://github.com/i12hacku/DOM-Sentinel/compare/v2.4.0...v2.4.1
[2.4.0]: https://github.com/i12hacku/DOM-Sentinel/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/i12hacku/DOM-Sentinel/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/i12hacku/DOM-Sentinel/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/i12hacku/DOM-Sentinel/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/i12hacku/DOM-Sentinel/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/i12hacku/DOM-Sentinel/releases/tag/v2.0.0
