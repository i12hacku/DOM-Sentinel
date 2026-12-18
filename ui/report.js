// Standalone HTML report for a DOM Sentinel scan.
//
// buildHtmlReport(report, ctx) returns one self-contained HTML document:
// inline CSS only, no scripts, fonts or images, readable without JavaScript
// and clean when printed to PDF.
//
// Security: every string that comes from the scanned page (titles, evidence,
// URLs, header values, cookie names…) goes through esc() before it is placed
// in the document, and a CSP <meta> forbids scripts. A hostile page therefore
// can't inject markup or script into a report someone later opens.
//
// Works as a classic <script> in the panel and as an ES module import in Node
// (package.json sets "type": "module"); either way it publishes
// globalThis.DomSentinelReport and declares nothing else globally.

(() => {
  const SEVS = ["high", "medium", "low", "info"];
  const DEFAULT_LABELS = {
    confirmed: { label: "Confirmed" },
    "false-positive": { label: "False positive" },
    accepted: { label: "Accepted risk" }
  };
  const DEFAULT_DISMISSED = ["false-positive", "accepted"];

  const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ESC[c]);
  // Severities and review keys are used in class names; only allow known values.
  const sevOf = (s) => (SEVS.includes(s) ? s : "info");
  const cls = (s) => String(s || "").replace(/[^a-z0-9-]/gi, "");
  const plural = (n, word, many = word + "s") => `${n} ${n === 1 ? word : many}`;

  function fmtDate(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso ?? "");
    return d.toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
  }

  const CSS = `
:root {
  --paper: #FFFFFF; --sheet: #F8FAFC; --inset: #EEF2F6;
  --ink: #18212D; --ink-2: #4D5A6B; --rule: #CBD4DE; --cobalt: #2A47B8;
  --high: #BF2F29; --medium: #A86400; --low: #2C67A8; --info: #6B7787; --ok: #1F7A55;
  --display: "Bahnschrift", "DIN Alternate", "D-DIN", "Barlow Semi Condensed", "Arial Narrow", system-ui, sans-serif;
  --text: "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, sans-serif;
  --code: "Cascadia Mono", "Cascadia Code", Consolas, "SF Mono", ui-monospace, monospace;
  color-scheme: light;
}
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { margin: 0; background: #E6EBF0; color: var(--ink); font: 14px/1.55 var(--text); }
.page { max-width: 880px; margin: 0 auto; padding: 36px 40px 28px; background: var(--paper); min-height: 100vh; }
h1, h2, h3, .display { font-family: var(--display); font-stretch: 87.5%; letter-spacing: 0.01em; }
h1 { font-size: 26px; line-height: 1.2; margin: 6px 0 4px; overflow-wrap: anywhere; }
h2 { font-size: 19px; margin: 34px 0 10px; padding-bottom: 6px; border-bottom: 2px solid var(--ink); display: flex; align-items: baseline; gap: 10px; }
h2 .n { font-size: 14px; color: var(--ink-2); font-weight: 500; }
h3 { font-size: 15.5px; margin: 0; line-height: 1.3; overflow-wrap: anywhere; }
h4 { font: 600 12px/1.2 var(--display); text-transform: uppercase; letter-spacing: 0.06em; color: var(--ink-2); margin: 18px 0 6px; }
code, pre { font-family: var(--code); font-size: 12px; }
.brand { display: flex; align-items: center; gap: 8px; font: 600 13px/1 var(--display); color: var(--ink-2); text-transform: uppercase; letter-spacing: 0.08em; }
.brand .mark { width: 10px; height: 10px; background: var(--cobalt); border-radius: 2px; }
.url { font-family: var(--code); font-size: 12.5px; color: var(--ink-2); overflow-wrap: anywhere; margin: 0; }
.meta { color: var(--ink-2); font-size: 12.5px; margin: 2px 0 0; }
.spectrum { display: flex; gap: 2px; height: 14px; margin: 22px 0 8px; border-radius: 3px; overflow: hidden; }
.spectrum.empty { background: var(--ok); }
.seg { height: 100%; }
.seg.high, .flag.sev.high { background: var(--high); }
.seg.medium, .flag.sev.medium { background: var(--medium); }
.seg.low, .flag.sev.low { background: var(--low); }
.seg.info, .flag.sev.info { background: var(--info); }
.legend { display: flex; flex-wrap: wrap; gap: 4px 20px; color: var(--ink-2); font-size: 12.5px; }
.legend b { font: 600 22px/1 var(--display); margin-right: 5px; font-variant-numeric: tabular-nums; }
.legend .high b { color: var(--high); } .legend .medium b { color: var(--medium); }
.legend .low b { color: var(--low); } .legend .info b { color: var(--info); }
.verdict { margin: 0; font-size: 13px; color: var(--ink-2); }
.changes { margin: 12px 0 0; padding: 8px 12px; background: var(--inset); border-left: 3px solid var(--cobalt); font-size: 13px; }
.changes b { font-family: var(--display); }
.sev-group { break-before: page; }
.sev-group:first-of-type { break-before: auto; }
.sev-group > h2 { border-color: currentColor; }
.sev-group.high > h2 { color: var(--high); } .sev-group.medium > h2 { color: var(--medium); }
.sev-group.low > h2 { color: var(--low); } .sev-group.info > h2 { color: var(--info); }
.finding { border: 1px solid var(--rule); border-left: 4px solid var(--info); border-radius: 4px; background: var(--sheet); padding: 12px 14px; margin: 0 0 10px; break-inside: avoid; }
.finding.high { border-left-color: var(--high); } .finding.medium { border-left-color: var(--medium); }
.finding.low { border-left-color: var(--low); }
.finding .head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 8px; }
.finding .head h3 { flex: 1 1 240px; }
.finding p { margin: 8px 0 0; }
.finding .selector { margin-top: 6px; font-size: 12px; color: var(--ink-2); overflow-wrap: anywhere; }
pre.evidence { margin: 8px 0 0; padding: 8px 10px; background: var(--paper); border: 1px solid var(--rule); border-radius: 3px; white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; }
.fix { margin-top: 8px; padding-left: 10px; border-left: 2px solid var(--ok); }
.fix b { display: block; font: 600 11.5px/1.4 var(--display); text-transform: uppercase; letter-spacing: 0.05em; color: var(--ok); }
.flag { display: inline-block; padding: 1px 7px; border: 1px solid var(--rule); border-radius: 3px; font: 600 11px/1.5 var(--display); text-transform: uppercase; letter-spacing: 0.04em; color: var(--ink-2); white-space: nowrap; }
.flag.sev { color: #fff; border-color: transparent; }
.flag.new { color: var(--cobalt); border-color: var(--cobalt); }
.flag.fixed, .flag.good { color: var(--ok); border-color: var(--ok); }
.flag.warn { color: var(--medium); border-color: var(--medium); }
.flag.t-confirmed { color: var(--ink); border-color: var(--ink); }
.flag.t-accepted { color: var(--medium); border-color: var(--medium); }
.cat { margin: 18px 0 8px; font: 600 13px/1.2 var(--display); color: var(--ink-2); text-transform: uppercase; letter-spacing: 0.06em; }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin: 0 0 6px; }
th, td { text-align: left; vertical-align: top; padding: 5px 8px; border-bottom: 1px solid var(--rule); overflow-wrap: anywhere; }
th { font: 600 11.5px/1.3 var(--display); text-transform: uppercase; letter-spacing: 0.05em; color: var(--ink-2); }
td code, th code { font-size: 11.5px; }
th code { text-transform: none; letter-spacing: 0; font-weight: 400; color: var(--ink); }
tr { break-inside: avoid; }
.none { color: var(--ink-2); font-size: 13px; margin: 0; }
.appendix { break-before: page; }
footer { margin-top: 40px; padding-top: 10px; border-top: 1px solid var(--rule); font-size: 11.5px; color: var(--ink-2); display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
@media print {
  @page { margin: 16mm 14mm; }
  body { background: #fff; font-size: 11pt; }
  .page { max-width: none; padding: 0; min-height: 0; }
  .finding { background: #fff; }
  h2, h3, h4, .cat { break-after: avoid; }
  pre.evidence { max-height: none; overflow: visible; }
}`;

  function buildHtmlReport(report, ctx = {}) {
    const r = report || {};
    const findings = Array.isArray(r.findings) ? r.findings : [];
    const labels = ctx.labels || DEFAULT_LABELS;
    const dismissedSet = new Set(ctx.dismissed || DEFAULT_DISMISSED);
    const statusOf = typeof ctx.statusOf === "function" ? ctx.statusOf : () => null;
    const isNew = typeof ctx.isNew === "function" ? ctx.isNew : () => false;
    const diff = ctx.diff || null;
    const version = ctx.version ? String(ctx.version) : "";
    const generatedAt = ctx.generatedAt || new Date().toISOString();

    const reviewLabel = (st) => (st && labels[st] ? labels[st].label : st || "");
    const open = findings.filter((f) => !dismissedSet.has(statusOf(f)));
    const dismissed = findings.filter((f) => dismissedSet.has(statusOf(f)));
    const counts = { high: 0, medium: 0, low: 0, info: 0 };
    for (const f of open) counts[sevOf(f.severity)] += 1;
    const total = open.length;
    const reviewed = findings.filter((f) => statusOf(f)).length;
    const fixed = diff && !diff.first && Array.isArray(diff.fixed) ? diff.fixed : [];
    const newCount = diff && !diff.first ? (diff.newFps?.size ?? findings.filter(isNew).length) : 0;

    const out = [];
    const push = (...s) => out.push(...s);

    // ----- header -----
    push(`<header>`,
      `<div class="brand"><span class="mark"></span>DOM Sentinel security report</div>`,
      `<h1>${esc(r.title || r.url || "Untitled page")}</h1>`,
      `<p class="url">${esc(r.url)}</p>`,
      `<p class="meta">Scanned ${esc(fmtDate(r.scannedAt))}${Number.isFinite(r.durationMs) ? ` in ${esc((r.durationMs / 1000).toFixed(1))}s` : ""}${r.activeChecks ? ", active checks included" : ""}. ${reviewed} of ${plural(findings.length, "finding")} reviewed.</p>`);

    // ----- severity summary -----
    const aria = SEVS.map((s) => `${counts[s]} ${s}`).join(", ");
    if (total) {
      push(`<div class="spectrum" role="img" aria-label="${esc(aria)}">`,
        ...SEVS.filter((s) => counts[s]).map((s) => `<div class="seg ${s}" style="flex: ${counts[s]} 1 0"></div>`),
        `</div>`,
        `<div class="legend">`, ...SEVS.map((s) => `<span class="${s}"><b>${counts[s]}</b>${s}</span>`),
        dismissed.length ? `<span><b>${dismissed.length}</b>dismissed</span>` : "",
        `</div>`);
    } else {
      push(`<div class="spectrum empty" role="img" aria-label="No open findings"></div>`,
        `<p class="verdict">${dismissed.length ? "Every finding has been dismissed." : "No findings on this page."}</p>`);
    }

    // ----- changes -----
    if (diff && !diff.first) {
      push(`<p class="changes">Since last scan (${esc(fmtDate(diff.baselineAt))}): <b>${newCount} new</b>, <b>${fixed.length} fixed</b>${Number.isFinite(diff.unchanged) ? `, ${diff.unchanged} unchanged` : ""}.</p>`);
    } else if (diff && diff.first) {
      push(`<p class="changes">First scan of this page, so there is nothing to compare with yet.</p>`);
    }
    push(`</header>`);

    // ----- open findings: severity, then category -----
    const findingCard = (f, { showReview = true } = {}) => {
      const sev = sevOf(f.severity);
      const st = statusOf(f);
      const parts = [`<article class="finding ${sev}">`, `<div class="head">`,
        `<h3>${esc(f.title)}</h3>`,
        isNew(f) ? `<span class="flag new">New</span>` : "",
        showReview && st ? `<span class="flag t-${cls(st)}">${esc(reviewLabel(st))}</span>` : "",
        `<span class="flag sev ${sev}">${sev}</span>`,
        `</div>`];
      if (f.description) parts.push(`<p>${esc(f.description)}</p>`);
      if (f.selector) parts.push(`<div class="selector">Element: <code>${esc(f.selector)}</code></div>`);
      if (f.evidence) parts.push(`<pre class="evidence">${esc(f.evidence)}</pre>`);
      if (f.recommendation) parts.push(`<div class="fix"><b>How to fix or verify</b>${esc(f.recommendation)}</div>`);
      parts.push(`</article>`);
      return parts.join("");
    };

    push(`<main>`);
    if (total) {
      for (const s of SEVS) {
        const fs = open.filter((f) => sevOf(f.severity) === s);
        if (!fs.length) continue;
        const byCat = new Map();
        for (const f of fs) {
          const c = f.category || "Other";
          if (!byCat.has(c)) byCat.set(c, []);
          byCat.get(c).push(f);
        }
        push(`<section class="sev-group ${s}" data-severity="${s}">`, `<h2>${s[0].toUpperCase() + s.slice(1)} <span class="n">${esc(plural(fs.length, "finding"))}</span></h2>`);
        for (const [cat, items] of byCat) {
          push(`<div class="cat">${esc(cat)}</div>`, ...items.map((f) => findingCard(f)));
        }
        push(`</section>`);
      }
    }

    // ----- dismissed -----
    if (dismissed.length) {
      push(`<section class="dismissed">`, `<h2>Dismissed <span class="n">${esc(plural(dismissed.length, "finding"))}</span></h2>`,
        `<table><thead><tr><th>Review</th><th>Severity</th><th>Finding</th><th>Category</th></tr></thead><tbody>`,
        ...dismissed.map((f) => `<tr><td><span class="flag t-${cls(statusOf(f))}">${esc(reviewLabel(statusOf(f)))}</span></td><td>${sevOf(f.severity)}</td><td>${esc(f.title)}</td><td>${esc(f.category)}</td></tr>`),
        `</tbody></table>`, `</section>`);
    }

    // ----- fixed since last scan -----
    if (fixed.length) {
      push(`<section class="fixed">`, `<h2>Fixed since last scan <span class="n">${esc(plural(fixed.length, "finding"))}</span></h2>`,
        `<table><thead><tr><th></th><th>Severity</th><th>Finding</th><th>Category</th></tr></thead><tbody>`,
        ...fixed.map((i) => `<tr><td><span class="flag fixed">Fixed</span></td><td>${sevOf(i.severity)}</td><td>${esc(i.title)}</td><td>${esc(i.category)}</td></tr>`),
        `</tbody></table>`, `</section>`);
    }
    push(`</main>`);

    // ----- recon appendix -----
    push(`<section class="appendix">`, `<h2>Appendix: reconnaissance</h2>`);

    const roots = r.roots;
    const scope = roots
      ? `Main document, ${plural(roots.shadowRoots || 0, "shadow root")} and ${plural(roots.frames || 0, "same-origin frame")}.` +
        (roots.crossOriginFrames ? ` ${plural(roots.crossOriginFrames, "cross-origin frame")} skipped (browsers block access).` : "")
      : "Main document only.";
    const st = r.stats || {};
    push(`<h4>What was scanned</h4>`, `<table><tbody>`,
      `<tr><th>Scope</th><td>${esc(scope)}</td></tr>`,
      Number.isFinite(st.elements) ? `<tr><th>Elements</th><td>${esc(st.elements)}</td></tr>` : "",
      st.forms != null ? `<tr><th>Forms, scripts, iframes</th><td>${esc(st.forms)}, ${esc(st.scripts)}, ${esc(st.iframes)}</td></tr>` : "",
      `<tr><th>Active checks</th><td>${r.activeChecks ? "Included" : "Not run"}</td></tr>`,
      `</tbody></table>`);

    const libs = Array.isArray(r.libraries) ? r.libraries : [];
    push(`<h4>Libraries (${libs.length})</h4>`);
    push(libs.length
      ? `<table><thead><tr><th>Library</th><th>Version</th><th>Detected via</th></tr></thead><tbody>${libs.map((l) => `<tr><td>${esc(l.name)}</td><td><code>${esc(l.version || "unknown")}</code></td><td>${esc(l.how)}</td></tr>`).join("")}</tbody></table>`
      : `<p class="none">None detected.</p>`);

    const cookies = Array.isArray(r.cookies) ? r.cookies : [];
    const flag = (good, yes, no) => `<span class="flag ${good ? "good" : "warn"}">${good ? yes : no}</span>`;
    push(`<h4>Cookies (${cookies.length})</h4>`);
    push(cookies.length
      ? `<table><thead><tr><th>Name</th><th>Domain / path</th><th>Flags</th></tr></thead><tbody>${cookies.map((c) => `<tr><td><code>${esc(c.name)}</code></td><td><code>${esc(c.domain)}${esc(c.path)}</code></td><td>${flag(c.httpOnly, "HttpOnly", "Readable by JS")} ${flag(c.secure, "Secure", "Not Secure")} <span class="flag">SameSite ${esc(c.sameSite)}</span> <span class="flag">${c.session ? "Session" : "Persistent"}</span></td></tr>`).join("")}</tbody></table>`
      : `<p class="none">None.</p>`);

    const headers = Array.isArray(r.headers?.list) ? r.headers.list : [];
    push(`<h4>Response headers (${headers.length})</h4>`);
    if (r.headers?.statusCode) push(`<p class="meta">HTTP ${esc(r.headers.statusCode)}${r.headers.via ? `, captured via ${esc(r.headers.via)}` : ""}</p>`);
    push(headers.length
      ? `<table><tbody>${headers.map((x) => `<tr><th><code>${esc(x.name)}</code></th><td><code>${esc(x.value)}</code></td></tr>`).join("")}</tbody></table>`
      : `<p class="none">Not captured.</p>`);
    push(`</section>`);

    // ----- footer -----
    push(`<footer><span>Generated by DOM Sentinel${version ? ` v${esc(version)}` : ""} on ${esc(fmtDate(generatedAt))}</span><span>Findings are heuristic. Confirm them manually before reporting.</span></footer>`);

    const csp = "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src 'none'; font-src 'none'; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";
    return [
      `<!DOCTYPE html>`,
      `<html lang="en">`,
      `<head>`,
      `<meta charset="UTF-8">`,
      `<meta http-equiv="Content-Security-Policy" content="${csp}">`,
      `<meta name="referrer" content="no-referrer">`,
      `<meta name="viewport" content="width=device-width, initial-scale=1">`,
      `<title>${esc(`Security report: ${r.title || r.url || "page"}`)}</title>`,
      `<style>${CSS}</style>`,
      `</head>`,
      `<body><div class="page">`,
      ...out,
      `</div></body>`,
      `</html>`,
      ``
    ].join("\n");
  }

  globalThis.DomSentinelReport = { buildHtmlReport, escapeHtml: esc };
})();
