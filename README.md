<div align="center">

<img src="icons/icon-128.png" alt="DOM Sentinel logo" width="96" height="96">

# DOM Sentinel

**Client-side web security analysis, right inside your browser's DevTools.**

Find leaked secrets, hidden functionality, weak security headers, insecure cookies, risky API traffic and DOM-XSS hints on any page, locally and in seconds.

[![CI](https://github.com/i12hacku/DOM-Sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/i12hacku/DOM-Sentinel/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/tag/i12hacku/DOM-Sentinel?sort=semver&label=version)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Manifest V3](https://img.shields.io/badge/Manifest-V3-4285F4?logo=googlechrome&logoColor=white)
![Chrome 116+](https://img.shields.io/badge/Chrome-116%2B-brightgreen?logo=googlechrome&logoColor=white)
![Firefox 128+](https://img.shields.io/badge/Firefox-128%2B-FF7139?logo=firefoxbrowser&logoColor=white)
![No dependencies](https://img.shields.io/badge/dependencies-none-lightgrey)
![AI optional](https://img.shields.io/badge/AI-optional%20(Gemini)-8E75B2)

[Installation](#installation) · [Usage](#usage) · [Features](#features) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

</div>

---

> [!WARNING]
> Use DOM Sentinel only on applications you own or are explicitly authorised to test.

## Overview

DOM Sentinel is a Manifest V3 browser extension for **developers, QA engineers and security testers**. It runs a local, rule-based scan of the active tab: the DOM, response headers, cookies, Web Storage, inline and external JavaScript, API traffic and console output. Every finding comes with a severity, evidence and advice on how to fix it.

It runs in two places:

- **Side panel** (a sidebar in Firefox): stays open while you browse.
- **DevTools → Security tab:** full DevTools integration (`$0`, `inspect()`, `getEventListeners()`), plus a **Security** sidebar in the Elements panel.

**Highlights**

- 🔒 **Local and deterministic.** Scanning never leaves your browser. AI is an optional extra that uses your own Google Gemini API key.
- 🧩 **Works where modern apps live.** Shadow DOM, same-origin iframes and single-page-app routes are all covered.
- ✅ **Built for triage.** Review findings, compare scans over time and export to Markdown, JSON, HTML or SARIF.
- 🛠️ **Extensible.** Add your own checks with JSON rule packs, no code required.
- 🌐 **Cross-browser.** Chrome, Edge, Brave and other Chromium browsers, plus Firefox 128+.

## Contents

- [Features](#features)
- [Installation](#installation)
- [Usage](#usage)
- [Exports](#exports)
- [Custom rule packs](#custom-rule-packs)
- [Permissions](#permissions)
- [Privacy & security](#privacy--security)
- [Limitations](#limitations)
- [Development](#development)
- [Architecture](#architecture)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## Features

### 🔍 Security scanner
| Area | Checks |
| --- | --- |
| **Security headers** | CSP quality (`unsafe-inline`, `unsafe-eval`, wildcards, missing `object-src` / `base-uri`), HSTS, clickjacking protection, `nosniff`, Referrer-Policy, Permissions-Policy, server/version disclosure, CORS misconfiguration |
| **Cookies** | Missing `HttpOnly` / `Secure` / `SameSite` on session cookies (including HttpOnly ones, via `chrome.cookies`) |
| **Secrets & tokens** | AWS, Google, GitHub, Slack, Stripe, OpenAI, Anthropic, SendGrid, Twilio and Mailgun keys, private keys, credentials in URLs, hard-coded passwords. JWT analysis (`alg=none`, sensitive claims, lifetime) |
| **DOM XSS hints** | Reflected URL parameters (with context detection), source→sink flows, `postMessage` handlers without an origin check, inline event handlers, `javascript:` URLs |
| **Forms** | Password forms over HTTP, credentials sent via GET, missing CSRF tokens, cross-origin form actions |
| **Information disclosure** | Sensitive HTML comments, exposed source maps, suspicious `window.*` globals, credentials in console output |
| **Third-party code** | Scripts without Subresource Integrity, unsandboxed iframes, mixed content |
| **Vulnerable libraries** | jQuery, AngularJS, lodash, moment, Bootstrap, Handlebars, DOMPurify, Prototype |
| **Active checks** *(opt-in)* | `/.git/HEAD`, `/.env`, `/.DS_Store`, `/server-status`, `phpinfo.php`, Swagger/OpenAPI specs, WordPress user enumeration, `crossdomain.xml`, `robots.txt`, `security.txt`. Includes soft-404 detection |

### 👁 Hidden element discovery
- Finds elements hidden by `display:none`, `visibility`, `opacity`, the `hidden` attribute, off-screen positioning, clipping, zero size or `text-indent`.
- Ranks them by interest: hidden forms, inputs, links, and keywords like *admin*, *debug* or *internal*.
- **Reveal / restore** them on the live page, and flag tamperable hidden inputs (`role`, `price`, `user_id`…).

### 🧭 Modern apps
- **Shadow DOM and iframes:** scans inside open and closed shadow roots (web components) and same-origin iframes, nested to any depth. Selectors that cross these boundaries are written `host >>> inner`.
- **Single-page apps:** notices route changes (`history.pushState`, `#/hash` routes) without a reload, marks earlier results as out of date, and can rescan automatically.

### ✅ Review workflow
- **Triage:** mark each finding *Confirmed*, *False positive* or *Accepted risk*. Reviews are saved per site and reapplied on every scan; dismissed findings drop out of the counts.
- **Scan comparison:** every scan is compared with the previous scan of the same page, showing what's **new**, **fixed** and unchanged.

### 🧰 Developer tooling
- **Console capture** from `document_start`: errors, unhandled rejections, failed resources and CSP violations.
- **JavaScript runner** with ready-made snippets (network requests, forms, storage dump, live DOM-sink monitor, `postMessage` listeners…). Inside the DevTools panel it can still run code on pages whose CSP blocks `eval`.
- **Element inspector & editor:** point-and-click picker; read, edit, enable or unhide elements to check what the server re-validates.
- **Recon view:** response headers, cookie flags, detected libraries, endpoints pulled from JS, scripts, storage and custom globals.
- **Export** reports as Markdown, JSON, a self-contained **HTML report** (escaped, script-free, print-ready), a **PDF** of that report or **SARIF 2.1.0** for code scanning tools such as GitHub (see [SARIF export](#sarif-export-and-github-code-scanning)).

### 🤖 Optional AI assistant
- Explains and prioritises findings, with attack scenarios, likely false positives, DevTools verification steps and fixes.
- Generates read-only DevTools scripts from a plain-English task, in a fast mode that limits the model's thinking time.
- Streams answers as they are written, with a live timer and a **Stop** button.
- Picks a usable model automatically, falls back across models and API keys, and gives up on a stalled model after 20–25 seconds.
- Only the **findings summary** is sent. Page HTML and cookie values are never sent.

## Installation

| Browser | Minimum version | How to install |
| --- | --- | --- |
| Chrome, Edge, Brave and other Chromium browsers | 116 | Load the repo folder unpacked ([steps](#chrome-edge-brave)) |
| Firefox | 128 | Build `dist/firefox`, then load it as a temporary add-on ([steps](#firefox-128-or-newer)) |

```bash
git clone https://github.com/i12hacku/DOM-Sentinel.git
cd DOM-Sentinel
```

Every CI run also produces ready-to-load packages, `dom-sentinel-<version>.zip` (Chromium) and `dom-sentinel-firefox-<version>.zip`, under **Actions → CI → Artifacts**.

### Chrome, Edge, Brave

1. Open `chrome://extensions` (Edge: `edge://extensions`, Brave: `brave://extensions`) and turn on **Developer mode**.
2. Click **Load unpacked** and select the cloned folder.
3. **Reload any tabs that were already open**, so console capture starts at page load.

No build step and no dependencies.

### Firefox (128 or newer)

The Firefox package is generated from the same source; the Chrome `manifest.json` is not changed. You need [Node.js](https://nodejs.org/) 22 or newer.

```bash
npm run build:firefox
```

1. Open `about:debugging#/runtime/this-firefox` and click **Load Temporary Add-on…**.
2. Select `dist/firefox/manifest.json`.
3. Open `about:addons` → **DOM Sentinel** → **Permissions** and make sure **Access your data for all websites** is on.
4. Reload any tabs that were already open.

The toolbar icon toggles the **sidebar** (Firefox's side panel), and the **Security** tab appears in DevTools. Temporary add-ons are removed when Firefox restarts.

## Usage

1. Open the target site.
2. Click the DOM Sentinel toolbar icon (side panel), **or** press `F12` and open the **Security** tab.
3. Click **Scan page**. Turn on **Active checks** only if you are authorised.
4. Work through the **Findings**, **Hidden**, **Recon**, **Network** and **Console** tabs. Use **Inspector** to pick, read and edit elements.
5. *(Optional)* Add a Gemini API key under **⚙ Settings** and use the **AI** tab.

### Try it locally

The repo includes an intentionally insecure test page:

```bash
python -m http.server 8765
```

Open `http://localhost:8765/test/vulnerable-test-page.html?q=hello` and scan it. It also contains a web component with a hidden admin form, a same-origin iframe, and buttons that change the route without a reload.

## Exports

The Findings tab exports the current scan in four formats:

| Format | Best for |
| --- | --- |
| **Markdown** (`.md`) | Pasting into tickets, pull requests and reports |
| **HTML** (`.html`) | A self-contained, printable report. Page data is escaped and scripts are blocked |
| **PDF** (`.pdf`) | The HTML report, opened in a new tab with the print dialog. Choose **Save as PDF** as the destination; the file name is filled in. Works in Chrome, Edge and Firefox with no extra permissions |
| **JSON** (`.json`) | Scripting and archiving, with full finding details |
| **SARIF 2.1.0** (`.sarif`) | Code scanning tools such as GitHub (see below) |

All exports include the changes since the last scan, and secret values are masked in every format.

### SARIF export and GitHub code scanning

**.sarif** (next to **Export .md** on the Findings tab) saves the scan as a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log:

- one rule per finding type (`category/normalised-title`, e.g. `security-headers/no-content-security-policy`), so the same issue on different pages or with different counts shares a rule;
- levels: high → `error`, medium → `warning`, low and info → `note`, with `security-severity` 8.0 / 5.5 / 3.0 for high / medium / low so GitHub shows Critical/High/Medium/Low badges (info has none);
- the page URL as the location (credential-like query values masked), the element selector as a logical location and the masked evidence as the snippet;
- a stable `partialFingerprints` value from the same fingerprint the review workflow uses, so an alert keeps its identity across scans;
- findings reviewed as *False positive* or *Accepted risk* carry a SARIF suppression; with a previous scan to compare against, each result has `baselineState` `new` or `unchanged`.

To see the results in a repository's **Security → Code scanning** tab, commit the file and upload it from a workflow:

```yaml
# .github/workflows/dom-sentinel.yml
on: push
permissions:
  security-events: write
  contents: read
jobs:
  upload:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: security/dom-sentinel.sarif
          category: dom-sentinel
```

or with the API: `gh api repos/OWNER/REPO/code-scanning/sarifs -f commit_sha=$(git rev-parse HEAD) -f ref=refs/heads/main -f sarif=$(gzip -c scan.sarif | base64 -w0)`. Findings belong to a page, not to a source file, so GitHub lists the alerts without a code preview.

## Custom rule packs

A rule pack is a JSON file that adds your own checks to every scan, without changing any code. Import it from **Settings → Rule packs**, and turn packs on or off, or delete them, in the same place. Packs are stored in `chrome.storage.local`. They are data only: they can contain regular expressions and header and cookie requirements, never code. A full example that uses every rule kind is in [`examples/rule-packs/example-pack.json`](examples/rule-packs/example-pack.json).

```json
{
  "formatVersion": 1,
  "name": "Acme house rules",
  "version": "1.0.0",
  "description": "Optional.",
  "author": "Optional.",
  "category": "Optional default category for this pack's findings",
  "rules": [
    {
      "id": "acme-token",
      "kind": "source-regex",
      "pattern": "\\bacme_live_[A-Za-z0-9]{24}\\b",
      "severity": "high",
      "title": "Acme token shipped to the browser",
      "description": "What the finding means.",
      "recommendation": "How to fix it."
    }
  ]
}
```

Every rule has an `id` (letters, digits, `.`, `_`, `-`; unique in the pack), a `kind`, a `severity` (`high`, `medium`, `low` or `info`), and a `title`, `description` and `recommendation`. Optional on every rule: `category` (defaults to the pack's `category`, then the pack's name) and `pageUrl`, a regular expression the page URL must match for the rule to run. Findings from packs are labelled with the pack's name (the `pack` field in JSON exports) and the rule's `id` (`ruleId`).

| Kind | Fields | Reports when |
|---|---|---|
| `source-regex` | `pattern`, `flags`, `in`: any of `scripts`, `html`, `storage`, `globals`, `console` (default: all), `maskMatch` (default `true`) | The pattern matches page sources: inline and external scripts; HTML comments, hidden inputs, meta tags and data attributes; localStorage and sessionStorage; config-like globals; console output. |
| `header-required` | `header`, optional `pattern` and `flags`, `on`: `document` and/or `api` (default `document`) | The response header is missing, or its value doesn't match `pattern`. |
| `header-forbidden` | `header`, optional `pattern` and `flags`, `on` | The response header is present (and, with a `pattern`, its value matches). |
| `cookie-flags` | optional `cookie` (name pattern) and `flags`; `require`: `httpOnly`, `secure` (`true`/`false`), `sameSite` (`strict`, `lax`, `none`, `unspecified`, or a list), `maxAgeDays` | A matching cookie doesn't meet the requirements. |
| `traffic-regex` | `pattern`, `flags`, `in`: any of `url`, `requestHeaders`, `responseHeaders`, `body` (default `url`, `body`), optional `url` (pattern the request URL must match), `methods`, `maskMatch` | The pattern matches captured XHR/fetch traffic (see the Network tab). |

Matched values are masked in findings (`acme_l…K1l2 (34 chars)`). Set `maskMatch: false` for rules that match harmless text, such as hostnames; built-in secret formats in the surrounding text are masked either way.

Limits, so a pack can't slow down or hang a scan: 64 KB per pack file, 100 rules per pack, 20 packs, 300 characters per pattern, flags limited to `i`, `m`, `s` and `u`, 20 matches per rule per source, 50 findings per pack, and the first 1,000,000 characters of each source. Patterns that are prone to catastrophic backtracking are refused at import: repeated groups that contain another repetition (`(a+)+`) or alternatives (`(a|ab)*`), backreferences, lookbehind and patterns that match an empty string. Import shows every problem with the rule it belongs to, for example `rules[2] (coop-required): "pattern" is not a valid regular expression: …`.

## Permissions

| Permission | Why |
| --- | --- |
| `scripting` | Inject the scanner into the tab you are analysing |
| `webRequest` | Read main-frame response headers, including `Set-Cookie` (observe only, never blocks) |
| `cookies` | Check cookie flags, including HttpOnly cookies |
| `tabs`, `sidePanel` | Follow the active tab and show the side panel |
| `storage` | Save settings and per-tab scan results locally |
| `<all_urls>` | Scan any site you open, and fetch its scripts for analysis |

The Firefox build requests the same permissions except `sidePanel`: it uses a sidebar, which needs no permission.

## Privacy & security

- All scanning happens **locally in your browser**. Nothing is sent anywhere unless you use the AI tab.
- The API key stays in `chrome.storage.local` and is sent only to Google in a request header.
- Secret values are **masked** in findings and exports.
- The extension UI renders page data with `textContent` only, so a hostile page cannot inject into it.
- Active checks are **off by default**. They send only a few `GET` requests to the same origin.

## Limitations

- Findings are heuristic. Always confirm them manually before reporting.
- Library vulnerability detection is version-based and covers a curated set of libraries.
- Wrapping `console.*` makes DevTools show `console-hook.js` as the source line for page logs.
- Browser-internal pages (`chrome://`, `edge://`, `brave://`, the Chrome Web Store) cannot be scanned.
- Cross-origin iframes are skipped: browsers don't let extensions read into them from the parent page. Open the frame's URL in its own tab to scan it.

### Firefox

- Needs Firefox 128 or newer (the console hook runs in the page's main world). It is not signed, so it installs only as a temporary add-on for now.
- Firefox's DevTools have no `getEventListeners()`: the Elements sidebar shows no listener counts and the two "DevTools only" listener snippets in the Console tab fail.
- Firefox has no `extraHeaders` webRequest option. It passes `Cookie` and `Set-Cookie` headers to extensions without it, but if a site's `Set-Cookie` headers are missing from a scan, the cookie checks (via the cookies API) still run.
- Cookies partitioned by Total Cookie Protection (third-party cookies stored per site) are not listed by the cookies API and are not checked.
- `about:` pages and addons.mozilla.org cannot be scanned.

## Development

DOM Sentinel has no dependencies. You only need [Node.js](https://nodejs.org/) 22 or newer.

| Command | What it does |
| --- | --- |
| `npm run check` | Validates the manifest, every file it references and the icon sizes, checks that every JavaScript file parses, and validates the generated Firefox manifest (and `dist/firefox`, if built) |
| `npm test` | Runs the unit tests in `test/unit/` (rules, rule packs, SARIF, HTML report, streaming AI client, Firefox build) with Node's built-in test runner |
| `npm run verify` | Both of the above |
| `npm run build:firefox` | Writes the Firefox package to `dist/firefox/` |

GitHub Actions runs the checks and tests on every push and pull request, lints the Firefox package with `web-ext lint`, and attaches installable Chromium and Firefox zips to each run.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow, ground rules and release steps.

## Architecture

```
┌──────────────────────────┐      runtime messages      ┌─────────────────────────────┐
│  UI  (ui/panel.*)        │ ─────────────────────────▶ │  Background                 │
│  • Side panel / sidebar  │ ◀───────────────────────── │  background.js              │
│  • DevTools panel        │                            │  • scan orchestration       │
└──────────────────────────┘                            │  • webRequest header capture│
                                                        │  • cookies / script fetch   │
                                                        │  • lib/rules.js  (analysis) │
                                                        │  • lib/rulepacks.js (packs) │
                                                        │  • lib/ai.js     (optional) │
                                                        └──────────────┬──────────────┘
                                                                       │ scripting API
                                       ┌───────────────────────────────┴──────────────┐
                                       │  Page                                        │
                                       │  • injected/page-agent.js   (isolated world) │
                                       │  • injected/console-hook.js (main world)     │
                                       └──────────────────────────────────────────────┘
```

The background script runs as a service worker in Chromium and as an event page in Firefox.

| Path | Purpose |
| --- | --- |
| `manifest.json` | MV3 manifest (Chrome): side panel, DevTools page, document-start console hook |
| `background.js` | Background script: orchestration, header and traffic capture, cookie and script analysis |
| `lib/rules.js` | Pure analysis rules for headers, cookies, secrets, JWTs, libraries, endpoints and console |
| `lib/rulepacks.js` | Validation and evaluation of custom JSON rule packs |
| `lib/ai.js` | Optional Gemini client with auto model selection, retry/backoff and key failover |
| `lib/compat.js` | Feature-detected Chrome/Firefox shims (webRequest options, side panel vs sidebar) |
| `injected/page-agent.js` | On-demand DOM scanner, hidden-element engine, picker and editor |
| `injected/console-hook.js` | Captures console output, errors and CSP violations from page start |
| `ui/` | Shared UI for the side panel and the DevTools panel, plus the HTML report and SARIF builders and the PDF print page (`print.html`) |
| `devtools/` | Registers the DevTools panel and the Elements sidebar |
| `test/` | Insecure demo page and a UI preview harness |
| `test/unit/` | Unit tests (`npm test`) |
| `scripts/check-extension.mjs` | Static extension checks (`npm run check`) |
| `scripts/build-firefox.mjs` | Firefox build into `dist/firefox` (`npm run build:firefox`), manifest from `scripts/firefox-manifest.mjs` |
| `examples/rule-packs/` | Example rule pack using every rule kind |
| `icons/` | Extension icons, and `make-icons.ps1` to regenerate them from `logo.jfif` |
| `.github/workflows/ci.yml` | CI: check, test, lint and package on every push |

## Roadmap

- [x] Shadow DOM and same-origin iframe scanning *(2.2.0)*
- [x] Finding reviews and scan comparison *(2.2.0)*
- [x] Single-page app route tracking *(2.2.0)*
- [x] API traffic view (XHR / fetch headers and responses) *(2.3.0)*
- [x] Open-redirect hints and postMessage live monitor *(2.3.0)*
- [x] HTML report export *(2.3.0)*
- [x] PDF export *(2.5.0)*
- [x] Custom rule packs (JSON) *(2.4.0)*
- [x] SARIF export *(2.4.0)*
- [x] Firefox (MV3) support *(2.4.0)*

Have an idea? [Open an issue](https://github.com/i12hacku/DOM-Sentinel/issues).

## Contributing

Bug reports, new detection rules and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before you start: it covers the development setup, testing, ground rules and the release process.

## License

DOM Sentinel is released under the [MIT License](LICENSE).

## Disclaimer

This tool is for **education and authorised security testing only**. You are responsible for following all applicable laws and the terms of any system you test.
