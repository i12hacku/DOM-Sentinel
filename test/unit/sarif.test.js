// Unit tests for ui/sarif.js (SARIF 2.1.0 export). Run with: npm test
//
// There is no runtime or dev dependency to pull in a JSON Schema validator, so
// the structural test below hand-checks every property the SARIF 2.1.0 schema
// marks as required for the objects the builder emits, plus the enum values
// it uses.
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import "../../ui/sarif.js";

const { buildSarif, fingerprint, ruleIdOf, maskUrl, hash64 } = globalThis.DomSentinelSarif;

const AWS_MASKED = "AKIAZZ…ZZZZ (20 chars)";
const AWS_RAW = "AKIAZZZZZZZZZZZZZZZZ";

function sample() {
  return {
    url: "https://shop.test/search?q=shoes&access_token=supersecretvalue123&page=2",
    title: "Shop",
    scannedAt: "2026-12-01T10:00:01.500Z",
    durationMs: 1500,
    activeChecks: false,
    findings: [
      { id: 0, category: "Secrets & tokens", severity: "high", title: "AWS access key ID exposed", description: "Key in bundle.", evidence: `${AWS_MASKED}\nfound in: window.config`, recommendation: "Rotate it." },
      { id: 1, category: "Forms", severity: "high", title: "Password form submitted over plain HTTP", description: "Plain text.", evidence: "<form method=POST>", selector: "form#login", recommendation: "Use HTTPS." },
      { id: 2, category: "Security headers", severity: "medium", title: "No Content-Security-Policy", description: "", evidence: "", recommendation: "" },
      { id: 3, category: "Vulnerable libraries", severity: "medium", title: "jQuery 1.12.4 has known vulnerabilities", description: "CVE-2020-11022", evidence: "jQuery 1.12.4", recommendation: "Upgrade." },
      { id: 4, category: "Vulnerable libraries", severity: "medium", title: "jQuery 3.4.0 has known vulnerabilities", description: "CVE-2020-11022", evidence: "jQuery 3.4.0", recommendation: "Upgrade." },
      { id: 5, category: "Console", severity: "low", title: "3 CSP violation(s) captured", description: "", evidence: "", recommendation: "" },
      { id: 6, category: "Console", severity: "medium", title: "12 CSP violation(s) captured", description: "", evidence: "", recommendation: "" },
      { id: 7, category: "Security headers", severity: "info", title: "No Permissions-Policy header", description: "", evidence: "", recommendation: "" }
    ]
  };
}

const sarifOf = (r = sample(), ctx = {}) => buildSarif(r, { version: "2.3.0", ...ctx });
const isStr = (v) => typeof v === "string";
const isMsg = (m) => m && isStr(m.text);

describe("buildSarif structure", () => {
  test("has every property SARIF 2.1.0 requires", () => {
    const log = JSON.parse(JSON.stringify(sarifOf()));
    // sarifLog: version, runs
    assert.equal(log.version, "2.1.0");
    assert.match(log.$schema, /sarif-schema-2\.1\.0\.json$/);
    assert.ok(Array.isArray(log.runs) && log.runs.length === 1);
    const run = log.runs[0];
    // run: tool; tool: driver; toolComponent: name
    assert.equal(run.tool.driver.name, "DOM Sentinel");
    assert.equal(run.tool.driver.version, "2.3.0");
    assert.equal(run.tool.driver.semanticVersion, "2.3.0");
    assert.match(run.tool.driver.informationUri, /^https:\/\//);
    // reportingDescriptor: id; message strings: text
    for (const rule of run.tool.driver.rules) {
      assert.ok(isStr(rule.id) && rule.id.length);
      assert.ok(isMsg(rule.shortDescription) && isMsg(rule.fullDescription) && isMsg(rule.help));
      assert.ok(["none", "note", "warning", "error"].includes(rule.defaultConfiguration.level));
    }
    // invocation: executionSuccessful
    assert.equal(run.invocations[0].executionSuccessful, true);
    assert.equal(run.invocations[0].endTimeUtc, "2026-12-01T10:00:01.500Z");
    assert.equal(run.invocations[0].startTimeUtc, "2026-12-01T10:00:00.000Z");
    // artifact location
    assert.ok(isStr(run.artifacts[0].location.uri));
    // result: message; plus the enums the builder uses
    assert.equal(run.results.length, sample().findings.length);
    for (const res of run.results) {
      assert.ok(isMsg(res.message));
      assert.equal(res.kind, "fail");
      assert.ok(["note", "warning", "error"].includes(res.level));
      assert.ok(isStr(res.ruleId));
      assert.equal(run.tool.driver.rules[res.ruleIndex].id, res.ruleId, "ruleIndex points at the rule");
      const loc = res.locations[0].physicalLocation;
      assert.ok(isStr(loc.artifactLocation.uri));
      assert.ok(Number.isInteger(loc.region.startLine) && loc.region.startLine >= 1, "region needs a start (GitHub requires startLine)");
      for (const [k, v] of Object.entries(res.partialFingerprints)) assert.ok(isStr(k) && isStr(v));
    }
  });

  test("selector goes in a logical location, evidence in the region snippet", () => {
    const run = sarifOf().runs[0];
    const form = run.results[1];
    assert.deepEqual(form.locations[0].logicalLocations, [{ fullyQualifiedName: "form#login", kind: "element" }]);
    assert.equal(form.locations[0].physicalLocation.region.snippet.text, "<form method=POST>");
    assert.equal(run.results[2].locations[0].logicalLocations, undefined);
    assert.equal(run.results[2].locations[0].physicalLocation.region.snippet, undefined);
  });

  test("handles an empty or missing report", () => {
    const log = buildSarif(null);
    assert.equal(log.runs[0].results.length, 0);
    assert.equal(log.runs[0].tool.driver.rules.length, 0);
    assert.equal(log.runs[0].tool.driver.version, "0.0.0");
  });
});

describe("levels", () => {
  test("map high/medium/low/info to error/warning/note/note with security-severity", () => {
    const r = sample();
    const run = sarifOf(r).runs[0];
    const bySev = {};
    run.results.forEach((res, i) => { bySev[r.findings[i].severity] = res; });
    assert.equal(bySev.high.level, "error");
    assert.equal(bySev.medium.level, "warning");
    assert.equal(bySev.low.level, "note");
    assert.equal(bySev.info.level, "note");
    assert.equal(bySev.high.properties["security-severity"], "8.0");
    assert.equal(bySev.medium.properties["security-severity"], "5.5");
    assert.equal(bySev.low.properties["security-severity"], "3.0");
    assert.equal(bySev.info.properties["security-severity"], undefined);
    for (const res of Object.values(bySev)) {
      const s = res.properties["security-severity"];
      if (s !== undefined) assert.ok(Number(s) > 0 && Number(s) <= 10);
    }
  });

  test("an unknown severity is treated as info", () => {
    const run = buildSarif({ url: "https://a.test/", findings: [{ category: "X", severity: "weird", title: "T" }] }).runs[0];
    assert.equal(run.results[0].level, "note");
  });
});

describe("rules", () => {
  test("one rule per finding type, with variable parts removed from the id", () => {
    const run = sarifOf().runs[0];
    const ids = run.tool.driver.rules.map((x) => x.id);
    assert.equal(new Set(ids).size, ids.length, "no duplicate rule ids");
    assert.deepEqual(ids, [
      "secrets-tokens/aws-access-key-id-exposed",
      "forms/password-form-submitted-over-plain-http",
      "security-headers/no-content-security-policy",
      "vulnerable-libraries/jquery-has-known-vulnerabilities",
      "console/csp-violation-s-captured",
      "security-headers/no-permissions-policy-header"
    ]);
    // both jQuery versions and both CSP counts share one rule
    assert.equal(run.results[3].ruleId, run.results[4].ruleId);
    assert.equal(run.results[5].ruleId, run.results[6].ruleId);
  });

  test("a shared rule takes the highest severity seen", () => {
    const rule = sarifOf().runs[0].tool.driver.rules.find((x) => x.id === "console/csp-violation-s-captured");
    assert.equal(rule.defaultConfiguration.level, "warning");
    assert.equal(rule.properties["security-severity"], "5.5");
    assert.ok(rule.properties.tags.includes("security"));
  });

  test("hostnames, quoted names and file names don't split rules", () => {
    const a = { category: "API traffic", title: "Password in API request URL to shop.example.test" };
    const b = { category: "API traffic", title: "Password in API request URL to api.other.test" };
    assert.equal(ruleIdOf(a), ruleIdOf(b));
    assert.equal(ruleIdOf(a), "api-traffic/password-in-api-request-url");
    assert.equal(ruleIdOf({ category: "Cookies", title: 'Cookie "sid" is missing HttpOnly' }), ruleIdOf({ category: "Cookies", title: 'Cookie "cart" is missing HttpOnly' }));
    assert.equal(ruleIdOf({ category: "Exposed files", title: "Source map exposed: app.js.map" }), ruleIdOf({ category: "Exposed files", title: "Source map exposed: vendor.min.js.map" }));
  });
});

describe("fingerprints", () => {
  test("match the panel's fingerprint() definition", () => {
    // Pull fingerprint() out of ui/panel.js and compare on the sample findings.
    const src = readFileSync(new URL("../../ui/panel.js", import.meta.url), "utf8");
    const m = src.match(/function fingerprint\(f\) \{[\s\S]*?\n\}/);
    assert.ok(m, "fingerprint() found in ui/panel.js");
    const panelFingerprint = new Function(`${m[0]}; return fingerprint;`)();
    for (const f of sample().findings) assert.equal(fingerprint(f), panelFingerprint(f));
  });

  test("are stable across scans, ids, order and changing counts", () => {
    const a = sarifOf().runs[0].results;
    const r = sample();
    r.findings.reverse().forEach((f, i) => { f.id = 100 + i; });
    r.findings.find((f) => f.title === "3 CSP violation(s) captured").title = "4 CSP violation(s) captured";
    const b = sarifOf(r).runs[0].results;
    const key = (res) => res.partialFingerprints["domSentinelFingerprint/v1"];
    const before = a.map(key).sort();
    const after = b.map(key).sort();
    assert.deepEqual(after, before);
    assert.match(key(a[0]), /^[0-9a-f]{16}$/);
  });

  test("differ for different findings and use the panel's function when given", () => {
    assert.notEqual(hash64("a|b|"), hash64("a|c|"));
    const log = sarifOf(sample(), { fingerprint: () => "fixed" });
    const keys = new Set(log.runs[0].results.map((x) => x.partialFingerprints["domSentinelFingerprint/v1"]));
    assert.deepEqual([...keys], [hash64("fixed")]);
  });
});

describe("reviews and comparison", () => {
  const statusOf = (f) => ({ 2: "false-positive", 3: "accepted", 1: "confirmed" })[f.id] || null;

  test("false-positive and accepted findings carry a suppression", () => {
    const res = sarifOf(sample(), { statusOf }).runs[0].results;
    assert.equal(res[0].suppressions, undefined);
    assert.equal(res[1].suppressions, undefined);
    assert.equal(res[1].properties.review, "confirmed");
    for (const i of [2, 3]) {
      assert.equal(res[i].suppressions.length, 1);
      assert.equal(res[i].suppressions[0].kind, "external");
      assert.equal(res[i].suppressions[0].status, "accepted");
    }
    assert.match(res[2].suppressions[0].justification, /False positive/);
    assert.match(res[3].suppressions[0].justification, /Accepted risk/);
  });

  test("baselineState is set only when there is something to compare with", () => {
    const r = sample();
    assert.equal(sarifOf(r).runs[0].results[0].baselineState, undefined);
    assert.equal(sarifOf(r, { diff: { first: true, newFps: new Set(), fixed: [] } }).runs[0].results[0].baselineState, undefined);

    const newFps = new Set([fingerprint(r.findings[1])]);
    const diff = { first: false, baselineAt: "2026-11-30T10:00:00.000Z", newFps, fixed: [{ title: "Old bug", category: "Forms", severity: "high" }], unchanged: 7 };
    const run = sarifOf(r, { diff }).runs[0];
    assert.equal(run.results[1].baselineState, "new");
    assert.ok(run.results.filter((_, i) => i !== 1).every((x) => x.baselineState === "unchanged"));
    assert.equal(run.properties.comparedWith, diff.baselineAt);
    assert.deepEqual(run.properties.fixedSinceLastScan, [{ title: "Old bug", category: "Forms", severity: "high" }]);

    // the panel's isNew() wins when passed
    const run2 = sarifOf(r, { diff, isNew: () => true }).runs[0];
    assert.ok(run2.results.every((x) => x.baselineState === "new"));
  });
});

describe("secrets", () => {
  test("evidence stays masked and the raw secret never appears", () => {
    const json = JSON.stringify(sarifOf());
    assert.ok(json.includes("AKIAZZ…ZZZZ (20 chars)"));
    assert.ok(!json.includes(AWS_RAW));
  });

  test("credential-like query values in the page URL are masked", () => {
    const json = JSON.stringify(sarifOf());
    assert.ok(!json.includes("supersecretvalue123"));
    const uri = sarifOf().runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
    assert.ok(uri.startsWith("https://shop.test/search?q=shoes&access_token=sup"));
    assert.ok(uri.endsWith("&page=2"));
  });

  test("maskUrl masks passwords and JWT-looking values, and leaves ordinary URLs alone", () => {
    assert.equal(maskUrl("https://a.test/x?q=1#frag"), "https://a.test/x?q=1#frag");
    assert.ok(!maskUrl("https://u:hunter2@a.test/").includes("hunter2"));
    const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";
    assert.ok(!maskUrl(`https://a.test/?state=${jwt}`).includes(jwt));
    assert.ok(!maskUrl("https://a.test/?password=hunter2").includes("hunter2"));
    assert.equal(maskUrl("not a url"), "not a url");
  });
});
