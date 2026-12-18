// Custom rule packs: user-supplied JSON files that add checks without code changes.
// Packs are data only. They describe regular expressions and header/cookie
// requirements; nothing in a pack is ever executed as code.
//
//   validatePack(json)     -> { ok, pack, errors }   (pack is a normalised copy)
//   runPack(pack, scanData) -> findings[]
//
// scanData = {
//   url,                                    // page URL
//   sources:  [{ origin, text }],           // what scanSecrets() sees
//   headers:  [{ name, value }] | null,     // main-document response headers
//   cookies:  [{ name, value, httpOnly, secure, sameSite, expirationDate }],
//   traffic:  [{ method, url, statusCode, requestHeaders, responseHeaders, body: { text } }]
// }
//
// Every match is masked before it reaches a finding (mask() for the matched value,
// maskSecrets()/maskUrl()/maskHeaderValue() for the surrounding text).

import { mask, maskSecrets, maskUrl, maskHeaderValue } from "./rules.js";

export const PACK_FORMAT_VERSION = 1;

export const PACK_LIMITS = {
  maxPackBytes: 64 * 1024,     // serialised JSON
  maxPacks: 20,                // stored at once (enforced by the UI)
  maxRules: 100,               // per pack
  maxPatternLength: 300,       // characters per regular expression
  maxMatchesPerRule: 20,       // per source / request; evidence lists at most this many
  maxEvidenceLines: 12,
  maxTextPerSource: 1_000_000, // characters of each source/body a rule looks at
  maxFindingsPerPack: 50
};

export const RULE_KINDS = ["source-regex", "header-required", "header-forbidden", "cookie-flags", "traffic-regex"];
export const SOURCE_TYPES = ["scripts", "html", "storage", "globals", "console"];
export const TRAFFIC_TARGETS = ["url", "requestHeaders", "responseHeaders", "body"];
const SEVERITIES = ["high", "medium", "low", "info"];
const SAMESITE = { strict: "strict", lax: "lax", none: "no_restriction", unspecified: "unspecified" };
const SEV_RANK = { high: 0, medium: 1, low: 2, info: 3 };

const TEXT_LIMITS = { name: 80, version: 40, description: 2000, author: 120, category: 60, title: 160, recommendation: 1000 };

// Keys allowed at each level. Anything else is reported, which catches typos.
const PACK_KEYS = ["formatVersion", "name", "version", "description", "author", "category", "rules"];
const COMMON_KEYS = ["id", "kind", "severity", "title", "description", "recommendation", "category", "pageUrl"];
const KIND_KEYS = {
  "source-regex": ["pattern", "flags", "in", "maskMatch"],
  "header-required": ["header", "pattern", "flags", "on"],
  "header-forbidden": ["header", "pattern", "flags", "on"],
  "cookie-flags": ["cookie", "flags", "require"],
  "traffic-regex": ["pattern", "flags", "in", "url", "methods", "maskMatch"]
};
const REQUIRE_KEYS = ["httpOnly", "secure", "sameSite", "maxAgeDays"];

// ---------------- regular expressions ----------------

// Rejects patterns that are prone to catastrophic backtracking (ReDoS) or need
// features we don't allow. This is a heuristic, combined with input size caps.
export function checkPattern(pattern, flags = "") {
  if (typeof pattern !== "string" || !pattern) return "must be a non-empty string";
  if (pattern.length > PACK_LIMITS.maxPatternLength) return `is ${pattern.length} characters (limit ${PACK_LIMITS.maxPatternLength})`;
  if (typeof flags !== "string" || !/^[imsu]*$/.test(flags) || new Set(flags).size !== flags.length) return `flags "${flags}" not allowed (use any of i, m, s, u)`;
  if (/\\[1-9]|\\k</.test(pattern)) return "uses a backreference, which is not allowed";
  if (/\(\?<[=!]/.test(pattern)) return "uses a lookbehind, which is not allowed";
  try { new RegExp(pattern, flags); } catch (e) { return `is not a valid regular expression: ${e.message}`; }
  const nested = nestedRepetition(pattern);
  if (nested) return nested;
  if (new RegExp(pattern, flags).test("")) return "matches the empty string";
  return null;
}

// Walks the pattern and finds a group that is repeated without bound (+, *, {n,})
// while its body repeats too or has alternatives: (a+)+, ((\w*)x)*, (a|ab)+.
// Those shapes cause exponential backtracking on non-matching input.
function nestedRepetition(p) {
  const stack = [{ quant: false, alt: false }];
  // Quantifier starting at i: { repeating: can match more than once, unbounded: no upper limit }.
  const quantAt = (i) => {
    if (p[i] === "+" || p[i] === "*") return { repeating: true, unbounded: true };
    if (p[i] !== "{") return null;
    const m = /^\{(\d+)(,(\d*))?\}/.exec(p.slice(i));
    if (!m) return null;
    const max = m[2] == null ? Number(m[1]) : m[3] === "" ? Infinity : Number(m[3]);
    return { repeating: max > 1, unbounded: max === Infinity };
  };
  const unbounded = (i) => Boolean(quantAt(i)?.unbounded);
  const repeats = (i) => Boolean(quantAt(i)?.repeating);
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === "\\") { i += 1; continue; }
    if (c === "[") { // skip a character class
      for (i += 1; i < p.length && p[i] !== "]"; i++) if (p[i] === "\\") i += 1;
      continue;
    }
    if (c === "(") { stack.push({ quant: false, alt: false }); continue; }
    if (c === "|") { stack[stack.length - 1].alt = true; continue; }
    if (c === ")") {
      const g = stack.length > 1 ? stack.pop() : { quant: false, alt: false };
      if (unbounded(i + 1) && g.quant) return "has a repeated group that contains another repetition (e.g. (a+)+), which can hang the scanner";
      if (unbounded(i + 1) && g.alt) return "repeats a group with alternatives (e.g. (a|ab)+), which can hang the scanner; use a character class instead";
      if (g.quant || repeats(i + 1)) stack[stack.length - 1].quant = true;
      continue;
    }
    if (repeats(i)) stack[stack.length - 1].quant = true;
  }
  return null;
}

const compile = (pattern, flags = "", global = true) => new RegExp(pattern, (global ? "g" : "") + flags);

// ---------------- validation ----------------

export function validatePack(input) {
  const errors = [];
  const err = (path, msg) => { if (errors.length < 50) errors.push(path ? `${path}: ${msg}` : msg); };
  let json = input;

  if (typeof json === "string") {
    if (json.length > PACK_LIMITS.maxPackBytes) return { ok: false, pack: null, errors: [`File is ${Math.round(json.length / 1024)} KB; rule packs are limited to ${PACK_LIMITS.maxPackBytes / 1024} KB.`] };
    try { json = JSON.parse(json); } catch (e) { return { ok: false, pack: null, errors: [`Not valid JSON: ${e.message}`] }; }
  } else {
    let size = 0;
    try { size = JSON.stringify(json)?.length || 0; } catch (_) { return { ok: false, pack: null, errors: ["Pack is not serialisable JSON."] }; }
    if (size > PACK_LIMITS.maxPackBytes) return { ok: false, pack: null, errors: [`Pack is ${Math.round(size / 1024)} KB; rule packs are limited to ${PACK_LIMITS.maxPackBytes / 1024} KB.`] };
  }
  if (!json || typeof json !== "object" || Array.isArray(json)) return { ok: false, pack: null, errors: ["A rule pack must be a JSON object."] };

  const isObj = (v) => v && typeof v === "object" && !Array.isArray(v);
  const unknown = (obj, allowed, path) => { for (const k of Object.keys(obj)) if (!allowed.includes(k)) err(path, `unknown field "${k}"`); };
  const text = (obj, key, path, required) => {
    const v = obj[key];
    if (v == null) { if (required) err(path, `"${key}" is required`); return undefined; }
    if (typeof v !== "string" || !v.trim()) { err(path, `"${key}" must be a non-empty string`); return undefined; }
    if (v.length > TEXT_LIMITS[key]) { err(path, `"${key}" is longer than ${TEXT_LIMITS[key]} characters`); return undefined; }
    return v.trim();
  };
  const regex = (obj, key, path, required) => {
    const v = obj[key];
    if (v == null) { if (required) err(path, `"${key}" is required`); return undefined; }
    const problem = checkPattern(v, obj.flags ?? "");
    if (problem) { err(path, `"${key}" ${problem}`); return undefined; }
    return v;
  };
  const list = (obj, key, allowed, path, fallback) => {
    const v = obj[key];
    if (v == null) return fallback;
    if (!Array.isArray(v) || !v.length) { err(path, `"${key}" must be a non-empty array`); return fallback; }
    const bad = v.filter((x) => !allowed.includes(x));
    if (bad.length) err(path, `"${key}" has unknown value(s) ${bad.map((b) => JSON.stringify(b)).join(", ")}; use ${allowed.join(", ")}`);
    return [...new Set(v.filter((x) => allowed.includes(x)))];
  };

  unknown(json, PACK_KEYS, "");
  if (json.formatVersion !== PACK_FORMAT_VERSION) err("", `"formatVersion" must be ${PACK_FORMAT_VERSION} (got ${JSON.stringify(json.formatVersion ?? null)})`);
  const pack = {
    formatVersion: PACK_FORMAT_VERSION,
    name: text(json, "name", "", true),
    version: text(json, "version", ""),
    description: text(json, "description", ""),
    author: text(json, "author", ""),
    category: text(json, "category", ""),
    rules: []
  };

  if (!Array.isArray(json.rules) || !json.rules.length) err("", '"rules" must be a non-empty array');
  else if (json.rules.length > PACK_LIMITS.maxRules) err("", `has ${json.rules.length} rules (limit ${PACK_LIMITS.maxRules})`);
  else {
    const ids = new Set();
    json.rules.forEach((r, i) => {
      const path = `rules[${i}]${isObj(r) && typeof r.id === "string" ? ` (${r.id})` : ""}`;
      if (!isObj(r)) { err(path, "must be an object"); return; }
      if (!RULE_KINDS.includes(r.kind)) { err(path, `unknown kind ${JSON.stringify(r.kind ?? null)}; use one of ${RULE_KINDS.join(", ")}`); return; }
      unknown(r, [...COMMON_KEYS, ...KIND_KEYS[r.kind]], path);
      if (typeof r.id !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(r.id)) err(path, '"id" is required: 1-64 letters, digits, ".", "_" or "-"');
      else if (ids.has(r.id)) err(path, `duplicate id "${r.id}"`);
      else ids.add(r.id);
      if (!SEVERITIES.includes(r.severity)) err(path, `"severity" must be one of ${SEVERITIES.join(", ")}`);

      const rule = {
        id: r.id,
        kind: r.kind,
        severity: r.severity,
        title: text(r, "title", path, true),
        description: text(r, "description", path, true),
        recommendation: text(r, "recommendation", path, true),
        category: text(r, "category", path)
      };
      if (r.pageUrl != null) {
        const problem = checkPattern(r.pageUrl, "i");
        if (problem) err(path, `"pageUrl" ${problem}`); else rule.pageUrl = r.pageUrl;
      }
      if (r.flags != null && r.kind !== "cookie-flags") rule.flags = r.flags;

      switch (r.kind) {
        case "source-regex":
          rule.pattern = regex(r, "pattern", path, true);
          rule.in = list(r, "in", SOURCE_TYPES, path, [...SOURCE_TYPES]);
          rule.maskMatch = r.maskMatch ?? true;
          if (typeof rule.maskMatch !== "boolean") err(path, '"maskMatch" must be true or false');
          break;
        case "traffic-regex":
          rule.pattern = regex(r, "pattern", path, true);
          rule.in = list(r, "in", TRAFFIC_TARGETS, path, ["url", "body"]);
          if (r.url != null) { const p = checkPattern(r.url, "i"); if (p) err(path, `"url" ${p}`); else rule.url = r.url; }
          if (r.methods != null) {
            if (!Array.isArray(r.methods) || !r.methods.length || !r.methods.every((m) => typeof m === "string" && /^[A-Za-z]{1,16}$/.test(m))) err(path, '"methods" must be a non-empty array of HTTP methods');
            else rule.methods = [...new Set(r.methods.map((m) => m.toUpperCase()))];
          }
          rule.maskMatch = r.maskMatch ?? true;
          if (typeof rule.maskMatch !== "boolean") err(path, '"maskMatch" must be true or false');
          break;
        case "header-required":
        case "header-forbidden":
          if (typeof r.header !== "string" || !/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$/.test(r.header)) err(path, '"header" must be a header name');
          else rule.header = r.header.toLowerCase();
          if (r.pattern != null) rule.pattern = regex(r, "pattern", path, false);
          rule.on = list(r, "on", ["document", "api"], path, ["document"]);
          break;
        case "cookie-flags": {
          if (r.cookie != null) { const p = checkPattern(r.cookie, r.flags ?? ""); if (p) err(path, `"cookie" ${p}`); else { rule.cookie = r.cookie; if (r.flags) rule.flags = r.flags; } }
          if (!isObj(r.require) || !Object.keys(r.require).length) { err(path, '"require" must be an object with at least one of ' + REQUIRE_KEYS.join(", ")); break; }
          unknown(r.require, REQUIRE_KEYS, `${path}.require`);
          const req = {};
          for (const k of ["httpOnly", "secure"]) {
            if (r.require[k] == null) continue;
            if (typeof r.require[k] !== "boolean") err(`${path}.require`, `"${k}" must be true or false`); else req[k] = r.require[k];
          }
          if (r.require.sameSite != null) {
            const v = [].concat(r.require.sameSite);
            if (!v.length || !v.every((s) => typeof s === "string" && SAMESITE[s.toLowerCase()])) err(`${path}.require`, `"sameSite" must be one or more of ${Object.keys(SAMESITE).join(", ")}`);
            else req.sameSite = [...new Set(v.map((s) => s.toLowerCase()))];
          }
          if (r.require.maxAgeDays != null) {
            if (typeof r.require.maxAgeDays !== "number" || !(r.require.maxAgeDays > 0) || r.require.maxAgeDays > 36500) err(`${path}.require`, '"maxAgeDays" must be a number of days between 0 and 36500');
            else req.maxAgeDays = r.require.maxAgeDays;
          }
          rule.require = req;
          break;
        }
      }
      pack.rules.push(rule);
    });
  }

  return errors.length ? { ok: false, pack: null, errors } : { ok: true, pack: JSON.parse(JSON.stringify(pack)), errors: [] };
}

// ---------------- evaluation ----------------

// Groups the free-form source origins scanTab() produces into the types packs can target.
export function sourceType(origin) {
  const o = String(origin || "");
  if (o === "console") return "console";
  if (o.startsWith("window.")) return "globals";
  if (/^(localStorage|sessionStorage)\[/.test(o)) return "storage";
  if (/^inline <script>/.test(o) || /^https?:\/\//i.test(o)) return "scripts";
  return "html";
}

const clipText = (s, n) => (s.length > n ? s.slice(0, n) + "…" : s);

// All matches of re in text, capped. Zero-length matches can't happen (rejected
// at validation) but lastIndex is still advanced defensively.
function matchesOf(re, text, cap = PACK_LIMITS.maxMatchesPerRule) {
  const out = [];
  re.lastIndex = 0;
  let m;
  while (out.length < cap && (m = re.exec(text))) {
    if (!m[0]) { re.lastIndex += 1; continue; }
    out.push({ value: m[0], index: m.index });
  }
  return out;
}

const shown = (rule, value) => (rule.maskMatch === false ? maskSecrets(clipText(value, 120)) : mask(value));

function evidenceOf(lines, total) {
  const head = lines.slice(0, PACK_LIMITS.maxEvidenceLines);
  const more = total > head.length ? `\n…and ${total - head.length} more` : "";
  return head.join("\n") + more;
}

function runSourceRegex(rule, data) {
  const re = compile(rule.pattern, rule.flags);
  const found = new Map(); // value -> { where:Set, ctx }
  for (const src of data.sources || []) {
    if (!rule.in.includes(sourceType(src.origin))) continue;
    const text = String(src.text || "").slice(0, PACK_LIMITS.maxTextPerSource);
    for (const { value, index } of matchesOf(re, text)) {
      if (found.has(value)) { found.get(value).where.add(src.origin); continue; }
      found.set(value, { where: new Set([src.origin]), ctx: text.slice(Math.max(0, index - 40), index + value.length + 40).replace(/\s+/g, " ") });
    }
  }
  if (!found.size) return null;
  const lines = [...found].map(([value, f]) => {
    let ctx = f.ctx;
    if (rule.maskMatch !== false && value.length >= 4) ctx = ctx.split(value).join(mask(value));
    return `${shown(rule, value)}  (in ${[...f.where].slice(0, 3).map((w) => maskUrl(w)).join(", ")})\n    …${maskSecrets(clipText(ctx, 200))}…`;
  });
  return evidenceOf(lines, found.size);
}

const headerMap = (list) => {
  const m = {};
  for (const { name, value } of list || []) {
    const k = String(name).toLowerCase();
    m[k] = k in m ? `${m[k]}, ${value}` : String(value ?? "");
  }
  return m;
};

const hostOf = (url) => { try { return new URL(url).host; } catch (_) { return "unknown host"; } };

function headerProblem(rule, map) {
  const value = map[rule.header];
  const re = rule.pattern ? compile(rule.pattern, rule.flags, false) : null;
  if (rule.kind === "header-required") {
    if (value == null) return `${rule.header}: (absent)`;
    if (re && !re.test(value)) return `${rule.header}: ${maskHeaderValue(rule.header, clipText(value, 200))}  (does not match /${rule.pattern}/)`;
    return null;
  }
  if (value == null) return null;
  if (re && !re.test(value)) return null;
  return `${rule.header}: ${maskHeaderValue(rule.header, clipText(value, 200))}`;
}

function runHeaderRule(rule, data) {
  const lines = [];
  let total = 0;
  if (rule.on.includes("document") && Array.isArray(data.headers)) {
    const p = headerProblem(rule, headerMap(data.headers));
    if (p) { total += 1; lines.push(`${maskUrl(data.url)}\n    ${p}`); }
  }
  if (rule.on.includes("api")) {
    const seen = new Set();
    for (const e of data.traffic || []) {
      const status = Number(e.statusCode);
      if (!(status >= 200 && status < 400)) continue; // only answered requests have meaningful headers
      const p = headerProblem(rule, headerMap(e.responseHeaders));
      if (!p) continue;
      const key = `${hostOf(e.url)}|${p}`;
      if (seen.has(key)) continue;
      seen.add(key);
      total += 1;
      if (lines.length < PACK_LIMITS.maxEvidenceLines) lines.push(`${e.method || "GET"} ${maskUrl(e.url)}\n    ${p}`);
    }
  }
  return total ? evidenceOf(lines, total) : null;
}

function runCookieRule(rule, data) {
  const re = rule.cookie ? compile(rule.cookie, rule.flags, false) : null;
  const req = rule.require;
  const now = Date.now() / 1000;
  const lines = [];
  for (const c of data.cookies || []) {
    if (re && !re.test(c.name)) continue;
    const problems = [];
    if (req.httpOnly === true && !c.httpOnly) problems.push("not HttpOnly");
    if (req.httpOnly === false && c.httpOnly) problems.push("HttpOnly");
    if (req.secure === true && !c.secure) problems.push("not Secure");
    if (req.secure === false && c.secure) problems.push("Secure");
    if (req.sameSite && !req.sameSite.some((s) => SAMESITE[s] === (c.sameSite || "unspecified"))) problems.push(`SameSite=${c.sameSite || "unspecified"} (want ${req.sameSite.join(" or ")})`);
    if (req.maxAgeDays && c.expirationDate && c.expirationDate - now > req.maxAgeDays * 86400) problems.push(`expires in ${Math.round((c.expirationDate - now) / 86400)} days (max ${req.maxAgeDays})`);
    if (problems.length) lines.push(`${c.name}=${c.value ? mask(String(c.value)) : ""}  (${c.domain || ""}${c.path || ""}): ${problems.join("; ")}`);
  }
  return lines.length ? evidenceOf(lines, lines.length) : null;
}

function runTrafficRegex(rule, data) {
  const re = compile(rule.pattern, rule.flags);
  const urlRe = rule.url ? compile(rule.url, "i", false) : null;
  const lines = [];
  let total = 0;
  const seen = new Set();
  const headerText = (list) => (list || []).map((x) => `${x.name}: ${x.value}`).join("\n");
  for (const e of data.traffic || []) {
    const method = String(e.method || "GET").toUpperCase();
    if (rule.methods && !rule.methods.includes(method)) continue;
    if (urlRe && !urlRe.test(e.url || "")) continue;
    for (const target of rule.in) {
      const text = target === "url" ? String(e.url || "")
        : target === "requestHeaders" ? headerText(e.requestHeaders)
        : target === "responseHeaders" ? headerText(e.responseHeaders)
        : String(e.body?.text || "");
      if (!text) continue;
      for (const { value } of matchesOf(re, text.slice(0, PACK_LIMITS.maxTextPerSource))) {
        const key = `${hostOf(e.url)}|${target}|${value}`;
        if (seen.has(key)) continue;
        seen.add(key);
        total += 1;
        if (lines.length < PACK_LIMITS.maxEvidenceLines) {
          let where = maskUrl(e.url || "");
          if (rule.maskMatch !== false && value.length >= 4) where = where.split(value).join(mask(value));
          lines.push(`${method} ${where}\n    ${target}: ${shown(rule, value)}`);
        }
      }
    }
  }
  return total ? evidenceOf(lines, total) : null;
}

const RUNNERS = {
  "source-regex": runSourceRegex,
  "header-required": runHeaderRule,
  "header-forbidden": runHeaderRule,
  "cookie-flags": runCookieRule,
  "traffic-regex": runTrafficRegex
};

// Runs one pack against the data of a scan. Invalid packs (e.g. edited in storage)
// produce a single info finding instead of throwing.
export function runPack(packInput, data = {}) {
  const { ok, pack, errors } = validatePack(packInput);
  const name = (packInput && typeof packInput.name === "string" && packInput.name.slice(0, 80)) || "Unnamed pack";
  if (!ok) {
    return [{ category: "Custom rules", severity: "info", pack: name, title: `Rule pack "${name}" was skipped`, description: "The pack is not valid, so none of its rules ran.", evidence: errors.slice(0, 10).join("\n"), recommendation: "Fix the pack file and import it again from Settings → Rule packs." }];
  }
  const out = [];
  for (const rule of pack.rules) {
    if (out.length >= PACK_LIMITS.maxFindingsPerPack) break;
    if (rule.pageUrl && !compile(rule.pageUrl, "i", false).test(data.url || "")) continue;
    let evidence = null;
    try { evidence = RUNNERS[rule.kind](rule, data); } catch (_) { evidence = null; }
    if (evidence == null) continue;
    out.push({
      category: rule.category || pack.category || pack.name,
      severity: rule.severity,
      title: rule.title,
      description: rule.description,
      evidence,
      recommendation: rule.recommendation,
      pack: pack.name,
      ruleId: rule.id
    });
  }
  return out.sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]);
}

// Runs every enabled stored pack ({ enabled, pack }). One broken pack never stops the others.
export function runPacks(stored, data) {
  const out = [];
  for (const entry of Array.isArray(stored) ? stored : []) {
    if (!entry || entry.enabled === false) continue;
    try { out.push(...runPack(entry.pack, data)); } catch (_) { /* never fail a scan because of a pack */ }
  }
  return out;
}
