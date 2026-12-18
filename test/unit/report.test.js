// Unit tests for ui/report.js (standalone HTML report). Run with: npm test
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import "../../ui/report.js";

const { buildHtmlReport, escapeHtml } = globalThis.DomSentinelReport;

const XSS = `<script>alert(1)</script>`;
const ATTR = `" onerror="alert(2)`;

function sample() {
  return {
    url: `https://shop.test/search?q=${XSS}`,
    title: `Shop ${XSS}`,
    scannedAt: "2026-12-01T10:00:00.000Z",
    durationMs: 1200,
    findings: [
      { id: 0, category: "Secrets & tokens", severity: "high", title: "AWS key exposed", description: "Key in bundle.", evidence: `found ${XSS} and <img src=x${ATTR}>`, recommendation: "Rotate it." },
      { id: 1, category: "Forms", severity: "high", title: "Password over HTTP", description: "Plain text.", evidence: "<form>", selector: `form[action="${ATTR}"]`, recommendation: "Use HTTPS." },
      { id: 2, category: "Security headers", severity: "medium", title: "No CSP", description: "", evidence: "", recommendation: "" },
      { id: 3, category: "DOM XSS hints", severity: "low", title: "Reflected q", description: "", evidence: "hello", recommendation: "" },
      { id: 4, category: "Security headers", severity: "info", title: "No Permissions-Policy", description: "", evidence: "", recommendation: "" }
    ],
    cookies: [{ name: `sid${XSS}`, domain: "shop.test", path: "/", httpOnly: false, secure: true, sameSite: "Lax", session: true, size: 20 }],
    headers: { via: "webRequest", statusCode: 200, list: [{ name: "server", value: `Apache ${XSS}` }] },
    libraries: [{ name: "jQuery", version: "1.12.4", how: "jQuery.fn.jquery" }],
    roots: { shadowRoots: 2, frames: 1, crossOriginFrames: 1 },
    stats: { elements: 40, forms: 1, scripts: 3, iframes: 2 }
  };
}

const statuses = (map) => (f) => map[f.id] || null;
const sections = (html) => [...html.matchAll(/<section class="([^"]+)"/g)].map((m) => m[1]);

describe("escapeHtml", () => {
  test("escapes the five HTML-significant characters", () => {
    assert.equal(escapeHtml(`<a href="x" title='y'>&</a>`), "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;");
    assert.equal(escapeHtml(null), "");
  });
});

describe("buildHtmlReport", () => {
  test("escapes page-derived strings so the page can't inject markup", () => {
    const html = buildHtmlReport(sample());
    assert.ok(!html.includes(XSS), "raw <script> payload must not appear");
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert.ok(!html.includes(`" onerror=`), "attribute breakout must be escaped");
    assert.ok(html.includes("&quot; onerror=&quot;alert(2)"));
    assert.ok(!/<img/i.test(html));
  });

  test("contains no <script tag and forbids scripts with a CSP meta", () => {
    const html = buildHtmlReport(sample(), { statusOf: statuses({ 2: "accepted" }), diff: { first: false, baselineAt: "2026-11-30T10:00:00Z", newFps: new Set(["a"]), fixed: [{ title: XSS, category: "Forms", severity: "high" }], unchanged: 3 } });
    assert.ok(!/<script/i.test(html));
    assert.match(html, /<meta http-equiv="Content-Security-Policy" content="[^"]*script-src 'none'/);
    assert.match(html, /default-src 'none'/);
    assert.ok(!/<link|@import|url\(/i.test(html), "no external resources");
  });

  test("counts and severity groups match the input", () => {
    const html = buildHtmlReport(sample());
    for (const [sev, n] of [["high", 2], ["medium", 1], ["low", 1], ["info", 1]]) {
      assert.ok(html.includes(`<span class="${sev}"><b>${n}</b>${sev}</span>`), `${sev} count`);
      assert.ok(html.includes(`<div class="seg ${sev}" style="flex: ${n} 1 0">`), `${sev} bar segment`);
    }
    assert.deepEqual(sections(html), ["sev-group high", "sev-group medium", "sev-group low", "sev-group info", "appendix"]);
    assert.equal((html.match(/<article class="finding /g) || []).length, 5);
    assert.ok(html.includes("2 shadow roots and 1 same-origin frame"));
    assert.ok(html.includes("1 cross-origin frame skipped"));
  });

  test("groups by category inside a severity, in first-seen order", () => {
    const r = sample();
    r.findings.push({ id: 5, category: "Forms", severity: "high", title: "CSRF token missing", description: "", evidence: "", recommendation: "" });
    const html = buildHtmlReport(r);
    const high = html.slice(html.indexOf('class="sev-group high"'), html.indexOf('class="sev-group medium"'));
    assert.deepEqual([...high.matchAll(/<div class="cat">([^<]+)<\/div>/g)].map((m) => m[1]), ["Secrets &amp; tokens", "Forms"]);
  });

  test("dismissed and fixed sections appear only when relevant", () => {
    const plain = buildHtmlReport(sample());
    assert.ok(!sections(plain).includes("dismissed"));
    assert.ok(!sections(plain).includes("fixed"));

    const first = buildHtmlReport(sample(), { diff: { first: true, newFps: new Set(), fixed: [] } });
    assert.ok(!sections(first).includes("fixed"));
    assert.ok(first.includes("First scan of this page"));

    const html = buildHtmlReport(sample(), {
      statusOf: statuses({ 0: "confirmed", 2: "false-positive", 4: "accepted" }),
      isNew: (f) => f.id === 3,
      diff: { first: false, baselineAt: "2026-11-30T10:00:00Z", newFps: new Set(["x"]), fixed: [{ title: "Old issue", category: "Forms", severity: "medium" }, { title: "Gone", category: "Cookies", severity: "low" }], unchanged: 4 }
    });
    assert.deepEqual(sections(html), ["sev-group high", "sev-group low", "dismissed", "fixed", "appendix"]);
    assert.ok(html.includes("<b>1 new</b>, <b>2 fixed</b>, 4 unchanged"));
    assert.ok(html.includes(`<span class="flag new">New</span>`));
    assert.ok(html.includes(`<span class="flag t-confirmed">Confirmed</span>`));
    assert.ok(html.includes(`<span><b>2</b>dismissed</span>`));
    // Dismissed findings leave the open counts.
    assert.ok(html.includes(`<span class="medium"><b>0</b>medium</span>`));
  });

  test("an all-dismissed scan shows the verdict instead of a bar", () => {
    const html = buildHtmlReport(sample(), { statusOf: () => "accepted" });
    assert.ok(html.includes("Every finding has been dismissed."));
    assert.ok(!html.includes('class="sev-group'));
  });

  test("footer names DOM Sentinel and the version", () => {
    assert.match(buildHtmlReport(sample(), { version: "2.2.0" }), /<footer><span>Generated by DOM Sentinel v2\.2\.0 on /);
  });

  test("unknown severities and review keys can't break out of class names", () => {
    const r = sample();
    r.findings = [{ id: 0, category: "X", severity: `high" onclick="x`, title: "t", description: "", evidence: "", recommendation: "" }];
    const html = buildHtmlReport(r, { statusOf: () => `confirmed" onclick="y` });
    assert.ok(!html.includes(`onclick="`));
  });
});
