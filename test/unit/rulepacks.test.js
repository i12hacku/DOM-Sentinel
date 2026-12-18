// Unit tests for lib/rulepacks.js. Run with: npm test
// Fake secrets are built by concatenation so secret scanners don't flag this file.
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { validatePack, runPack, runPacks, checkPattern, sourceType, PACK_LIMITS } from "../../lib/rulepacks.js";

const base = { severity: "medium", title: "T", description: "D", recommendation: "R" };
const pack = (...rules) => ({ formatVersion: 1, name: "Test pack", rules: rules.map((r, i) => ({ id: `r${i}`, ...base, ...r })) });
const H = (o) => Object.entries(o).map(([name, value]) => ({ name, value }));
const TOKEN = "acme_live_" + "A1b2C3d4E5f6G7h8I9j0K1l2";

describe("validatePack", () => {
  test("accepts the shipped example pack", () => {
    const text = readFileSync(new URL("../../examples/rule-packs/example-pack.json", import.meta.url), "utf8");
    const r = validatePack(text);
    assert.deepEqual(r.errors, []);
    assert.equal(r.ok, true);
    assert.equal(r.pack.rules.length, 7);
  });

  test("rejects non-JSON, non-objects and a wrong formatVersion", () => {
    assert.match(validatePack("{nope").errors[0], /Not valid JSON/);
    assert.match(validatePack([]).errors[0], /must be a JSON object/);
    const r = validatePack({ ...pack({ kind: "source-regex", pattern: "x" }), formatVersion: 2 });
    assert.ok(r.errors.some((e) => /formatVersion/.test(e)));
  });

  test("requires a name and at least one rule", () => {
    const r = validatePack({ formatVersion: 1, rules: [] });
    assert.ok(r.errors.some((e) => /"name" is required/.test(e)));
    assert.ok(r.errors.some((e) => /"rules" must be a non-empty array/.test(e)));
  });

  test("reports unknown kinds, unknown fields, duplicate ids and bad severities with the rule path", () => {
    const r = validatePack({
      formatVersion: 1, name: "x",
      rules: [
        { id: "a", kind: "javascript", ...base },
        { id: "b", kind: "source-regex", pattern: "x", patern: "typo", ...base },
        { id: "b", kind: "source-regex", pattern: "y", ...base },
        { id: "c", kind: "source-regex", pattern: "z", ...base, severity: "critical" }
      ]
    });
    assert.equal(r.ok, false);
    assert.ok(r.errors.some((e) => /^rules\[0\] \(a\): unknown kind "javascript"/.test(e)));
    assert.ok(r.errors.some((e) => /rules\[1\] \(b\): unknown field "patern"/.test(e)));
    assert.ok(r.errors.some((e) => /duplicate id "b"/.test(e)));
    assert.ok(r.errors.some((e) => /rules\[3\].*"severity" must be one of/.test(e)));
  });

  test("rejects invalid regular expressions with the engine's message", () => {
    const r = validatePack(pack({ kind: "source-regex", pattern: "a(b" }));
    assert.match(r.errors[0], /rules\[0\] \(r0\): "pattern" is not a valid regular expression/);
  });

  test("rejects ReDoS-prone, oversized and empty-matching patterns", () => {
    assert.match(checkPattern("(a+)+$"), /repeated group/);
    assert.match(checkPattern("(\\w*x)*y"), /repeated group/);
    assert.match(checkPattern("((a+))+"), /repeated group/);
    assert.match(checkPattern("(a|ab)*c"), /alternatives/);
    assert.match(checkPattern("(a)\\1"), /backreference/);
    assert.match(checkPattern("(?<=x)y"), /lookbehind/);
    assert.match(checkPattern("a".repeat(PACK_LIMITS.maxPatternLength + 1)), /limit/);
    assert.match(checkPattern("x*"), /empty string/);
    assert.match(checkPattern("x", "g"), /flags/);
    // Safe shapes stay allowed.
    for (const ok of ["(\\d{1,3}\\.){3}\\d{1,3}", "(?:foo)?bar", "[(+]+x", "(ab){2,5}", "\\bacme_(live|test)_[A-Za-z0-9]{24}\\b"]) {
      assert.equal(checkPattern(ok), null, ok);
    }
  });

  test("rejects packs over the size and rule limits", () => {
    assert.match(validatePack("x".repeat(PACK_LIMITS.maxPackBytes + 1)).errors[0], /limited to 64 KB/);
    const many = pack(...Array.from({ length: PACK_LIMITS.maxRules + 1 }, () => ({ kind: "source-regex", pattern: "x" })));
    assert.match(validatePack(many).errors.join("\n"), /limit 100/);
  });

  test("checks kind-specific fields", () => {
    const r = validatePack(pack(
      { kind: "header-required" },
      { kind: "cookie-flags", require: { httpOnly: "yes", sameSite: "sometimes", foo: 1 } },
      { kind: "traffic-regex", pattern: "x", in: ["cookies"], methods: [""] },
      { kind: "source-regex", pattern: "x", in: ["dom"] }
    ));
    const all = r.errors.join("\n");
    assert.match(all, /rules\[0\].*"header" must be a header name/);
    assert.match(all, /"httpOnly" must be true or false/);
    assert.match(all, /"sameSite" must be one or more of/);
    assert.match(all, /unknown field "foo"/);
    assert.match(all, /rules\[2\].*"in" has unknown value\(s\) "cookies"/);
    assert.match(all, /"methods" must be/);
    assert.match(all, /rules\[3\].*"in" has unknown value\(s\) "dom"/);
  });

  test("normalises defaults", () => {
    const r = validatePack(pack({ kind: "source-regex", pattern: "x" }, { kind: "header-forbidden", header: "Server" }));
    assert.deepEqual(r.pack.rules[0].in, ["scripts", "html", "storage", "globals", "console"]);
    assert.equal(r.pack.rules[0].maskMatch, true);
    assert.equal(r.pack.rules[1].header, "server");
    assert.deepEqual(r.pack.rules[1].on, ["document"]);
  });
});

describe("sourceType", () => {
  test("maps scanTab source origins to pack source types", () => {
    assert.equal(sourceType("console"), "console");
    assert.equal(sourceType("window.config"), "globals");
    assert.equal(sourceType('localStorage["auth"]'), "storage");
    assert.equal(sourceType("inline <script> #2"), "scripts");
    assert.equal(sourceType("https://cdn.test/app.js"), "scripts");
    assert.equal(sourceType("HTML comment"), "html");
    assert.equal(sourceType('hidden input "csrf"'), "html");
  });
});

describe("runPack", () => {
  test("source-regex masks matches and limits to the chosen source types", () => {
    const p = pack({ kind: "source-regex", pattern: "acme_live_[A-Za-z0-9]{24}", in: ["storage"] });
    const data = { url: "https://app.test/", sources: [
      { origin: 'localStorage["k"]', text: `{"token":"${TOKEN}"}` },
      { origin: "inline <script> #1", text: `var t="${TOKEN}"` }
    ] };
    const [f] = runPack(p, data);
    assert.equal(f.title, "T");
    assert.equal(f.pack, "Test pack");
    assert.equal(f.ruleId, "r0");
    assert.equal(f.category, "Test pack");
    assert.ok(!f.evidence.includes(TOKEN), "token must be masked");
    assert.match(f.evidence, /acme_l…K1l2/);
    assert.match(f.evidence, /localStorage/);
    assert.doesNotMatch(f.evidence, /inline <script>/);
  });

  test("source-regex also masks built-in secret formats in context", () => {
    const aws = "AKIA" + "ABCDEFGHIJKLMNOP";
    const p = pack({ kind: "source-regex", pattern: "internal-host\\.test", maskMatch: false });
    const [f] = runPack(p, { sources: [{ origin: "inline <script> #1", text: `fetch("https://internal-host.test/?k=${aws}")` }] });
    assert.match(f.evidence, /internal-host\.test/);
    assert.ok(!f.evidence.includes(aws));
  });

  test("no match means no finding; pageUrl limits where a rule runs", () => {
    const p = pack({ kind: "source-regex", pattern: "needle", pageUrl: "^https://admin\\." });
    const sources = [{ origin: "HTML comment", text: "needle" }];
    assert.equal(runPack(p, { url: "https://www.test/", sources }).length, 0);
    assert.equal(runPack(p, { url: "https://admin.test/", sources }).length, 1);
    assert.equal(runPack(pack({ kind: "source-regex", pattern: "nothing" }), { sources }).length, 0);
  });

  test("caps matches per rule and evidence lines", () => {
    const text = Array.from({ length: 100 }, (_, i) => `id-${String(i).padStart(3, "0")}`).join(" ");
    const [f] = runPack(pack({ kind: "source-regex", pattern: "id-\\d{3}", maskMatch: false }), { sources: [{ origin: "HTML comment", text }] });
    assert.match(f.evidence, /…and 8 more$/); // 20 matches, 12 shown
  });

  test("header-required: absent and non-matching values; header-forbidden on documents and APIs", () => {
    const req = pack({ kind: "header-required", header: "Cross-Origin-Opener-Policy", pattern: "^same-origin" });
    assert.match(runPack(req, { url: "https://a.test/", headers: H({}) })[0].evidence, /\(absent\)/);
    assert.match(runPack(req, { url: "https://a.test/", headers: H({ "cross-origin-opener-policy": "unsafe-none" }) })[0].evidence, /does not match/);
    assert.equal(runPack(req, { url: "https://a.test/", headers: H({ "Cross-Origin-Opener-Policy": "same-origin" }) }).length, 0);
    assert.equal(runPack(req, { url: "https://a.test/", headers: null }).length, 0, "no capture, no finding");

    const forbid = pack({ kind: "header-forbidden", header: "X-Powered-By", on: ["document", "api"] });
    const [f] = runPack(forbid, {
      url: "https://a.test/",
      headers: H({ "X-Powered-By": "Express" }),
      traffic: [
        { method: "GET", url: "https://api.test/v1?token=" + "abcdefabcdef123456", statusCode: 200, responseHeaders: H({ "X-Powered-By": "PHP/8" }) },
        { method: "GET", url: "https://api.test/v2", statusCode: 200, responseHeaders: H({ "X-Powered-By": "PHP/8" }) },
        { method: "GET", url: "https://api.test/v3", statusCode: 0, responseHeaders: H({ "X-Powered-By": "PHP/8" }) }
      ]
    });
    assert.match(f.evidence, /x-powered-by: Express/);
    assert.match(f.evidence, /x-powered-by: PHP\/8/);
    assert.ok(!f.evidence.includes("abcdefabcdef123456"), "API URL is masked");
    assert.equal(f.evidence.match(/PHP\/8/g).length, 1, "one line per host and value");
  });

  test("header-forbidden with a pattern only flags matching values", () => {
    const p = pack({ kind: "header-forbidden", header: "Server", pattern: "\\d" });
    assert.equal(runPack(p, { url: "https://a.test/", headers: H({ Server: "nginx" }) }).length, 0);
    assert.equal(runPack(p, { url: "https://a.test/", headers: H({ Server: "nginx/1.25" }) }).length, 1);
  });

  test("cookie-flags lists failing cookies with masked values", () => {
    const p = pack({ kind: "cookie-flags", cookie: "^sid$", flags: "i", require: { httpOnly: true, secure: true, sameSite: ["lax", "strict"], maxAgeDays: 30 } });
    const now = Date.now() / 1000;
    const [f] = runPack(p, { cookies: [
      { name: "SID", value: "secretsessionvalue123", httpOnly: false, secure: true, sameSite: "no_restriction", expirationDate: now + 90 * 86400, domain: "a.test", path: "/" },
      { name: "theme", value: "dark", httpOnly: false, secure: false, sameSite: "unspecified" }
    ] });
    assert.match(f.evidence, /SID=/);
    assert.match(f.evidence, /not HttpOnly/);
    assert.match(f.evidence, /SameSite=no_restriction/);
    assert.match(f.evidence, /expires in 90 days/);
    assert.doesNotMatch(f.evidence, /theme/);
    assert.ok(!f.evidence.includes("secretsessionvalue123"));
    assert.equal(runPack(p, { cookies: [{ name: "sid", value: "x", httpOnly: true, secure: true, sameSite: "lax" }] }).length, 0);
  });

  test("traffic-regex filters by URL, method and target and masks matches", () => {
    const p = pack({ kind: "traffic-regex", pattern: "acme_live_[A-Za-z0-9]{24}", in: ["body", "requestHeaders"], url: "/api/", methods: ["get"] });
    const traffic = [
      { method: "GET", url: "https://a.test/api/me", statusCode: 200, requestHeaders: H({ "X-Acme": TOKEN }), body: { text: `{"t":"${TOKEN}"}` } },
      { method: "POST", url: "https://a.test/api/me", statusCode: 200, body: { text: TOKEN } },
      { method: "GET", url: "https://a.test/static/x", statusCode: 200, body: { text: TOKEN } }
    ];
    const [f] = runPack(p, { traffic });
    assert.equal(f.evidence.split("\n").filter((l) => l.startsWith("GET")).length, 2);
    assert.match(f.evidence, /body: acme_l…K1l2/);
    assert.match(f.evidence, /requestHeaders: acme_l…K1l2/);
    assert.ok(!f.evidence.includes(TOKEN));
    assert.doesNotMatch(f.evidence, /POST|static/);
  });

  test("traffic-regex over URLs masks the match inside the URL", () => {
    const p = pack({ kind: "traffic-regex", pattern: "acme_live_[A-Za-z0-9]{24}", in: ["url"] });
    const [f] = runPack(p, { traffic: [{ method: "GET", url: `https://a.test/p/${TOKEN}/x`, statusCode: 200 }] });
    assert.ok(!f.evidence.includes(TOKEN));
  });

  test("an invalid stored pack yields one info finding instead of throwing", () => {
    const [f] = runPack({ formatVersion: 1, name: "Broken", rules: [{ id: "x", kind: "eval", ...base }] }, {});
    assert.equal(f.severity, "info");
    assert.match(f.title, /Rule pack "Broken" was skipped/);
    assert.match(f.evidence, /unknown kind/);
  });

  test("category falls back from rule to pack category to pack name", () => {
    const p = { ...pack({ kind: "source-regex", pattern: "a1" }, { kind: "source-regex", pattern: "b2", category: "Own" }), category: "Policy" };
    const out = runPack(p, { sources: [{ origin: "HTML comment", text: "a1 b2" }] });
    assert.deepEqual(out.map((f) => f.category).sort(), ["Own", "Policy"]);
  });
});

describe("runPacks", () => {
  test("runs enabled packs only", () => {
    const sources = [{ origin: "HTML comment", text: "needle" }];
    const on = { enabled: true, pack: pack({ kind: "source-regex", pattern: "needle" }) };
    const off = { enabled: false, pack: { ...pack({ kind: "source-regex", pattern: "needle" }), name: "Off" } };
    const out = runPacks([on, off, null], { sources });
    assert.equal(out.length, 1);
    assert.equal(out[0].pack, "Test pack");
    assert.deepEqual(runPacks(undefined, { sources }), []);
  });
});
