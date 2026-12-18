// SARIF 2.1.0 export of a DOM Sentinel scan.
//
// buildSarif(report, ctx) returns a SARIF log object (JSON.stringify it to
// save). One run, one rule per finding type, one result per finding:
//
//   - ruleId: category + title with the variable parts (numbers, quoted names,
//     hostnames, file names, versions) removed, so "3 CSP violation(s)" and
//     "5 CSP violation(s)" share a rule.
//   - level: high -> error, medium -> warning, low / info -> note, plus
//     properties["security-severity"] for GitHub code scanning.
//   - location: the page URL (query secrets masked) as the artifact; the CSS
//     selector, when the finding has one, as a logical location; the already
//     masked evidence as the region snippet.
//   - partialFingerprints: a hash of the panel's review fingerprint, so the
//     same finding keeps its identity across scans and uploads.
//   - suppressions: findings reviewed as false positive or accepted risk.
//   - baselineState: new / unchanged when scan comparison data is available.
//
// Works as a classic <script> in the panel and as an ES module import in Node
// (package.json sets "type": "module"); either way it publishes
// globalThis.DomSentinelSarif and declares nothing else globally.

(() => {
  const SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
  const INFO_URI = "https://github.com/i12hacku/DOM-Sentinel";
  const SEVS = ["high", "medium", "low", "info"];
  const LEVEL = { high: "error", medium: "warning", low: "note", info: "note" };
  // GitHub buckets: >= 9 critical, 7-8.9 high, 4-6.9 medium, 0.1-3.9 low.
  // Informational findings get no score, so GitHub shows them by level (note).
  const SECURITY_SEVERITY = { high: "8.0", medium: "5.5", low: "3.0" };
  const DISMISSED = { "false-positive": "False positive", accepted: "Accepted risk" };
  const sevOf = (s) => (SEVS.includes(s) ? s : "info");
  const rank = (s) => SEVS.indexOf(sevOf(s));

  // Same definition as fingerprint() in ui/panel.js (a unit test keeps the two
  // in step). The panel passes its own through ctx.fingerprint.
  function fingerprint(f) {
    const parts = [f.category, String(f.title || "").replace(/\d+/g, "#"), f.selector || ""];
    if (f.category === "Secrets & tokens" || f.category === "Cookies") {
      parts.push(String(f.evidence || "").split("\n")[0].slice(0, 160));
    }
    return parts.join("|");
  }

  // 64-bit FNV-1a (as two 32-bit halves) over UTF-16 code units, as hex.
  // Not cryptographic: it only gives SARIF a short, stable fingerprint that
  // doesn't repeat the (already masked) evidence.
  function hash64(str) {
    let h1 = 0x811c9dc5, h2 = 0xcbf29ce4;
    for (let i = 0; i < str.length; i++) {
      const c = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ c, 0x01000193 ^ 0x5bd1e995) >>> 0;
    }
    return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
  }

  const slug = (s) => String(s || "").toLowerCase().normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60).replace(/-+$/, "");

  // Strip the parts of a title that change from page to page.
  function normaliseTitle(title) {
    return String(title || "")
      .replace(/"[^"]*"|'[^']*'|“[^”]*”|`[^`]*`/g, " ")   // quoted names
      .replace(/\S*[./:]\S*\.\S+/g, " ")                    // hostnames, file names, URLs
      .replace(/\bv?\d[\w.-]*/gi, " ")                      // numbers and versions
      .replace(/\(\s*\)/g, " ")
      .replace(/\s+(?:to|from|in|on|at|for|of|by)\s*$/i, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function ruleIdOf(f) {
    const cat = slug(f.category) || "other";
    const t = slug(normaliseTitle(f.title)) || "finding";
    return `${cat}/${t}`;
  }

  // Mask query values that look like credentials before the URL goes in the
  // log. Evidence is masked by the scanner already; the page URL is not.
  const SENSITIVE_PARAM = /pass|pwd|secret|token|key|auth|session|sess|sid|jwt|code|sig|credential|otp|nonce/i;
  const maskValue = (v) => (v.length <= 4 ? "…" : `${v.slice(0, 3)}… (${v.length} chars)`);
  function maskUrl(url) {
    let u;
    try { u = new URL(url); } catch (_) { return String(url ?? ""); }
    if (u.password) u.password = "***";
    if (!u.search) return u.href;
    const pairs = u.search.slice(1).split("&").map((pair) => {
      const i = pair.indexOf("=");
      if (i < 0) return pair;
      const name = pair.slice(0, i);
      let value = pair.slice(i + 1);
      try { value = decodeURIComponent(value.replace(/\+/g, " ")); } catch (_) { /* keep raw */ }
      const jwtish = /^eyJ[\w-]+\.[\w-]+\./.test(value);
      return SENSITIVE_PARAM.test(name) || jwtish ? `${name}=${encodeURIComponent(maskValue(value))}` : pair;
    });
    u.search = "?" + pairs.join("&");
    return u.href;
  }

  function buildSarif(report, ctx = {}) {
    const r = report || {};
    const findings = Array.isArray(r.findings) ? r.findings : [];
    const fpOf = typeof ctx.fingerprint === "function" ? ctx.fingerprint : fingerprint;
    const statusOf = typeof ctx.statusOf === "function" ? ctx.statusOf : () => null;
    const diff = ctx.diff && !ctx.diff.first ? ctx.diff : null;
    const isNew = typeof ctx.isNew === "function" ? ctx.isNew : (f) => Boolean(diff?.newFps?.has?.(fpOf(f)));
    const version = String(ctx.version || "0.0.0");
    const pageUrl = maskUrl(r.url || "about:blank");

    // ----- rules: one per finding type, in first-seen order -----
    const rules = [];
    const ruleIndex = new Map();
    for (const f of findings) {
      const id = ruleIdOf(f);
      const sev = sevOf(f.severity);
      if (ruleIndex.has(id)) {
        const rule = rules[ruleIndex.get(id)];
        if (rank(sev) < rank(rule.properties.severity)) {
          rule.properties.severity = sev;
          rule.defaultConfiguration.level = LEVEL[sev];
          if (SECURITY_SEVERITY[sev]) rule.properties["security-severity"] = SECURITY_SEVERITY[sev];
        }
        continue;
      }
      const name = normaliseTitle(f.title) || f.title || "Finding";
      const rule = {
        id,
        name: name.replace(/(?:^|[^A-Za-z0-9]+)([A-Za-z0-9])/g, (_, c) => c.toUpperCase()).slice(0, 80) || "Finding",
        shortDescription: { text: `${f.category || "Other"}: ${name}` },
        fullDescription: { text: f.description || name },
        help: { text: f.recommendation || "Confirm the finding manually, then fix it at the source." },
        helpUri: `${INFO_URI}#readme`,
        defaultConfiguration: { level: LEVEL[sev] },
        properties: { tags: ["security", "dom-sentinel", slug(f.category) || "other"], severity: sev }
      };
      if (SECURITY_SEVERITY[sev]) rule.properties["security-severity"] = SECURITY_SEVERITY[sev];
      ruleIndex.set(id, rules.length);
      rules.push(rule);
    }

    // ----- results -----
    const results = findings.map((f) => {
      const sev = sevOf(f.severity);
      const id = ruleIdOf(f);
      const fp = fpOf(f);
      const status = statusOf(f);
      const message = [f.title, f.description].filter(Boolean).join("\n\n") || "Finding";
      const physicalLocation = { artifactLocation: { uri: pageUrl }, region: { startLine: 1 } };
      if (f.evidence) physicalLocation.region.snippet = { text: String(f.evidence) };
      const location = { physicalLocation };
      if (f.selector) location.logicalLocations = [{ fullyQualifiedName: String(f.selector), kind: "element" }];
      const res = {
        ruleId: id,
        ruleIndex: ruleIndex.get(id),
        kind: "fail",
        level: LEVEL[sev],
        message: { text: message },
        locations: [location],
        partialFingerprints: { "domSentinelFingerprint/v1": hash64(fp) },
        properties: { severity: sev, category: f.category || "Other" }
      };
      if (SECURITY_SEVERITY[sev]) res.properties["security-severity"] = SECURITY_SEVERITY[sev];
      if (f.recommendation) res.properties.recommendation = String(f.recommendation);
      if (status) res.properties.review = status;
      if (DISMISSED[status]) {
        res.suppressions = [{ kind: "external", status: "accepted", justification: `Reviewed in DOM Sentinel: ${DISMISSED[status]}` }];
      }
      if (diff) res.baselineState = isNew(f) ? "new" : "unchanged";
      return res;
    });

    // ----- run -----
    let host = "page";
    try { host = new URL(r.url).host || host; } catch (_) { /* keep default */ }
    const invocation = { executionSuccessful: true };
    if (r.scannedAt) {
      const end = new Date(r.scannedAt);
      if (!Number.isNaN(end.getTime())) {
        invocation.endTimeUtc = end.toISOString();
        if (Number.isFinite(r.durationMs)) invocation.startTimeUtc = new Date(end.getTime() - r.durationMs).toISOString();
      }
    }
    const runProps = { pageTitle: String(r.title || ""), activeChecks: Boolean(r.activeChecks) };
    if (diff) {
      runProps.comparedWith = diff.baselineAt || null;
      runProps.fixedSinceLastScan = Array.isArray(diff.fixed)
        ? diff.fixed.map((i) => ({ title: i.title, category: i.category, severity: sevOf(i.severity) }))
        : [];
    }

    return {
      $schema: SCHEMA,
      version: "2.1.0",
      runs: [{
        tool: {
          driver: {
            name: "DOM Sentinel",
            version,
            semanticVersion: /^\d+\.\d+\.\d+/.test(version) ? version : undefined,
            informationUri: INFO_URI,
            rules
          }
        },
        automationDetails: { id: `dom-sentinel/${host}/` },
        invocations: [invocation],
        artifacts: [{ location: { uri: pageUrl }, roles: ["analysisTarget"] }],
        results,
        properties: runProps
      }]
    };
  }

  globalThis.DomSentinelSarif = { buildSarif, fingerprint, ruleIdOf, normaliseTitle, maskUrl, hash64 };
})();
