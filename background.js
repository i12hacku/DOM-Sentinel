import {
  analyzeHeaders, analyzeCookies, scanSecrets, scanCodePatterns, extractEndpoints,
  analyzeLibraries, analyzeConsole, analyzePostMessages, ACTIVE_PROBES,
  analyzeTraffic, trafficIssues, maskUrl, maskHeaderValue, maskSecrets
} from "./lib/rules.js";
import { callAi, streamAi, explainPrompt, scriptPrompt, stripFences } from "./lib/ai.js";
import { extraInfo, initiatorOf, isExtensionUrl, openSidePanelOnActionClick, bindActionToSidebar } from "./lib/compat.js";
import { runPacks } from "./lib/rulepacks.js";

const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
const MAX_EXTERNAL_SCRIPTS = 40;
const MAX_SCRIPT_BYTES = 3_000_000;

// ---------- setup ----------

chrome.runtime.onInstalled.addListener(openSidePanelOnActionClick);
chrome.runtime.onStartup.addListener(openSidePanelOnActionClick);
bindActionToSidebar(); // Firefox sidebar; no-op on Chrome

// Capture main-frame response headers (incl. Set-Cookie) for every tab.
chrome.webRequest.onHeadersReceived.addListener(
  (d) => {
    if (d.tabId < 0 || d.frameId !== 0) return;
    chrome.storage.session.set({
      [`hdr:${d.tabId}`]: { url: d.url, statusCode: d.statusCode, headers: d.responseHeaders || [], at: Date.now(), via: "webRequest" }
    }).catch(() => {});
  },
  { urls: ["<all_urls>"], types: ["main_frame"] },
  extraInfo("responseHeaders")
);

// Tell open panels about address changes, including single-page-app route changes
// (history.pushState / hash routes) that don't reload the page.
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (!info.url) return;
  chrome.runtime.sendMessage({ type: "DTA_URL", tabId, url: info.url }).catch(() => { /* no panel open */ });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session.remove([`hdr:${tabId}`, `report:${tabId}`]).catch(() => {});
  dropTraffic(tabId);
});

// ---------- API traffic capture ----------
// Every XHR/fetch request a tab makes ("xmlhttprequest" covers fetch) goes into a
// per-tab ring buffer. A full navigation of the tab clears it; single-page-app
// route changes keep it. The buffer is mirrored to storage.session so it survives
// the service worker going idle. Values are stored raw (like hdr:<tabId>) and
// masked when they leave the worker (GET_TRAFFIC, scan report).

const MAX_TRAFFIC = 300;
const traffic = new Map();      // tabId -> entries[]
const inflight = new Map();     // requestId -> entry
const selfRequests = new Set(); // `${tabId}|${url}` fetched by DOM Sentinel itself
const saveTimers = new Map();

// Load persisted buffers once per worker start; event handlers queue behind it
// (in order) so a restart never overwrites what was captured before it.
const trafficReady = chrome.storage.session.get(null).then((all) => {
  for (const [k, v] of Object.entries(all)) {
    if (k.startsWith("traffic:") && Array.isArray(v)) traffic.set(Number(k.slice(8)), v);
  }
}).catch(() => {});

function persistTraffic(tabId) {
  clearTimeout(saveTimers.get(tabId));
  saveTimers.set(tabId, setTimeout(() => {
    saveTimers.delete(tabId);
    const list = traffic.get(tabId);
    if (list) chrome.storage.session.set({ [`traffic:${tabId}`]: list }).catch(() => {});
  }, 500));
}

function dropTraffic(tabId) {
  trafficReady.then(() => {
    traffic.delete(tabId);
    clearTimeout(saveTimers.get(tabId));
    saveTimers.delete(tabId);
    chrome.storage.session.remove(`traffic:${tabId}`).catch(() => {});
  });
}

const findEntry = (d) => inflight.get(d.requestId) || traffic.get(d.tabId)?.findLast((e) => e.id === d.requestId);

// A new top-level document (not a pushState route change) starts a fresh list.
chrome.webRequest.onBeforeRequest.addListener(
  (d) => { if (d.tabId >= 0) trafficReady.then(() => { traffic.set(d.tabId, []); persistTraffic(d.tabId); }); },
  { urls: ["<all_urls>"], types: ["main_frame"] }
);

chrome.webRequest.onBeforeSendHeaders.addListener(
  (d) => {
    if (d.tabId < 0 || isExtensionUrl(initiatorOf(d))) return;
    trafficReady.then(() => {
      const selfKey = `${d.tabId}|${d.url}`;
      if (selfRequests.delete(selfKey)) return; // DOM Sentinel's own header re-fetch
      const list = traffic.get(d.tabId) || [];
      const entry = { id: d.requestId, method: d.method, url: d.url, initiator: initiatorOf(d), frameId: d.frameId, startedAt: d.timeStamp, requestHeaders: d.requestHeaders || [], statusCode: null, responseHeaders: [], endedAt: null, fromCache: false, error: null };
      list.push(entry);
      if (list.length > MAX_TRAFFIC) list.splice(0, list.length - MAX_TRAFFIC);
      traffic.set(d.tabId, list);
      inflight.set(d.requestId, entry);
      persistTraffic(d.tabId);
    });
  },
  { urls: ["<all_urls>"], types: ["xmlhttprequest"] },
  extraInfo("requestHeaders")
);

chrome.webRequest.onHeadersReceived.addListener(
  (d) => {
    if (d.tabId < 0) return;
    trafficReady.then(() => {
      const e = findEntry(d);
      if (!e) return;
      e.statusCode = d.statusCode;
      e.responseHeaders = d.responseHeaders || [];
      e.headersAt = d.timeStamp;
      persistTraffic(d.tabId);
    });
  },
  { urls: ["<all_urls>"], types: ["xmlhttprequest"] },
  extraInfo("responseHeaders")
);

const finishRequest = (d) => {
  if (d.tabId < 0) return;
  trafficReady.then(() => {
    const e = findEntry(d);
    inflight.delete(d.requestId);
    if (!e) return;
    e.endedAt = d.timeStamp;
    e.fromCache = Boolean(d.fromCache);
    if (d.statusCode) e.statusCode = d.statusCode;
    if (d.error) e.error = d.error;
    if (d.ip) e.ip = d.ip;
    persistTraffic(d.tabId);
  });
};
// A redirect ends this hop; the next hop arrives as a new entry with the same requestId.
chrome.webRequest.onBeforeRedirect.addListener((d) => {
  if (d.tabId < 0) return;
  trafficReady.then(() => {
    const e = findEntry(d);
    inflight.delete(d.requestId);
    if (!e) return;
    e.endedAt = d.timeStamp;
    e.statusCode = d.statusCode;
    e.redirectUrl = d.redirectUrl;
    persistTraffic(d.tabId);
  });
}, { urls: ["<all_urls>"], types: ["xmlhttprequest"] });
chrome.webRequest.onCompleted.addListener(finishRequest, { urls: ["<all_urls>"], types: ["xmlhttprequest"] });
chrome.webRequest.onErrorOccurred.addListener(finishRequest, { urls: ["<all_urls>"], types: ["xmlhttprequest"] });

// ---------- message router ----------

const handlers = {
  SCAN: ({ tabId, options }) => scanTab(tabId, options || {}),
  GET_REPORT: async ({ tabId }) => (await chrome.storage.session.get(`report:${tabId}`))[`report:${tabId}`] || null,
  HIGHLIGHT: ({ tabId, selector, ref }) => agent(tabId, "highlight", [selector, ref]),
  REVEAL_HIDDEN: ({ tabId, on, onlyInteresting, ref }) => agent(tabId, "revealHidden", [on, onlyInteresting, ref]),
  READ_ELEMENT: ({ tabId, selector }) => agent(tabId, "readElement", [selector]),
  WRITE_ELEMENT: ({ tabId, payload }) => agent(tabId, "writeElement", [payload]),
  START_PICKER: ({ tabId }) => agent(tabId, "startPicker", []),
  READ_CONSOLE: ({ tabId }) => readConsole(tabId),
  RUN_JS: ({ tabId, code }) => runJs(tabId, code),
  GET_TRAFFIC: ({ tabId }) => getTraffic(tabId),
  CLEAR_TRAFFIC: async ({ tabId }) => {
    await trafficReady;
    traffic.set(tabId, []);
    persistTraffic(tabId);
    await inMain(tabId, () => window.__DTA_HOOK__?.clearBodies?.()).catch(() => {});
    return true;
  },
  AI_EXPLAIN: async ({ tabId, excludeIds }) => {
    const report = await handlers.GET_REPORT({ tabId });
    if (!report) throw new Error("Run a scan first.");
    const skip = new Set(Array.isArray(excludeIds) ? excludeIds : []);
    return callAi(explainPrompt({ ...report, findings: report.findings.filter((f) => !skip.has(f.id)) }), { temperature: 0.2 });
  },
  AI_SCRIPT: async ({ tabId, task }) => {
    if (!task?.trim()) throw new Error("Describe what the script should do.");
    const report = await handlers.GET_REPORT({ tabId });
    const res = await callAi(scriptPrompt(task, report), { temperature: 0.25 });
    return { ...res, text: stripFences(res.text) };
  },
  AI_TEST: () => callAi("Reply with exactly: OK", { maxOutputTokens: 2048 })
};

// Streaming AI: the panel opens a port named "ai", sends one request, and receives
// { type: "status" | "text" | "reset" | "done" | "error" } messages. Closing the port cancels.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== "ai") return;
  const ctrl = new AbortController();
  port.onDisconnect.addListener(() => ctrl.abort());
  const post = (m) => { try { port.postMessage(m); } catch (_) { /* panel closed */ } };
  port.onMessage.addListener(async (msg) => {
    try {
      const report = await handlers.GET_REPORT({ tabId: msg.tabId });
      let prompt, opts;
      const isScript = msg.kind === "script";
      if (isScript) {
        if (!msg.task?.trim()) throw new Error("Describe what the script should do.");
        prompt = scriptPrompt(msg.task, report);
        opts = { temperature: 0.25, maxOutputTokens: 4096, fast: true };
      } else {
        if (!report) throw new Error("Run a scan first.");
        const skip = new Set(Array.isArray(msg.excludeIds) ? msg.excludeIds : []);
        prompt = explainPrompt({ ...report, findings: report.findings.filter((f) => !skip.has(f.id)) });
        opts = { temperature: 0.2, fast: Boolean(msg.fast) };
      }
      const res = await streamAi(prompt, opts, {
        signal: ctrl.signal,
        onText: (text) => post({ type: "text", text }),
        onStatus: (text) => post({ type: "status", text }),
        onReset: () => post({ type: "reset" })
      });
      post({ type: "done", model: res.model, text: isScript ? stripFences(res.text) : res.text });
    } catch (e) {
      if (!ctrl.signal.aborted) post({ type: "error", error: e.message || String(e) });
    }
  });
});

// Element picker relay. Firefox doesn't deliver content-script messages to
// DevTools panels, so a panel waiting for a pick opens a "picker" port and picks
// are forwarded to it here. (Chrome panels get them directly too; the panel dedupes.)
const pickerPorts = new Set();
chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== "picker") return;
  pickerPorts.add(port);
  port.onDisconnect.addListener(() => pickerPorts.delete(port));
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === "DTA_PICKED") {
    for (const p of pickerPorts) { try { p.postMessage({ ...msg, tabId: sender.tab?.id }); } catch (_) { /* panel closed */ } }
    return false;
  }
  const handler = handlers[msg?.type];
  if (!handler) return false; // not for us (e.g. DTA_PICKED goes to the UI)
  Promise.resolve()
    .then(() => handler(msg, sender))
    .then((data) => sendResponse({ ok: true, data }))
    .catch((e) => {
      console.warn(`DOM Sentinel: ${msg.type} failed on tab ${msg.tabId}:`, e);
      sendResponse({ ok: false, ...friendlyError(e) });
    });
  return true;
});

const NO_HOST_ACCESS = "NO_HOST_ACCESS";

// Turns a scripting error into a message (and optional code the panel acts on).
// Chrome uses "Cannot access ..." both for internal pages and for normal sites the
// user has withheld site access on (Site access: "On click" / "On specific sites"),
// so those cases must be told apart, not all reported as browser-internal pages.
function friendlyError(e) {
  const m = e?.message || String(e);
  if (e?.code === NO_HOST_ACCESS) return { error: m, code: NO_HOST_ACCESS };
  // Match on the first line only: page-agent errors carry a stack full of our own
  // chrome-extension:// URLs, which must not be read as "browser-internal page".
  const head = m.split("\n")[0];
  if (/^(\w*Error: )?(Cannot access|.*cannot be scripted|The extensions gallery)/i.test(head) === false) {
    return /No tab with id|Frame with ID 0 was removed/i.test(head)
      ? { error: "The tab was closed or navigated. Try again." }
      : { error: m };
  }
  if (/ExtensionsSettings policy|blocked by (an )?administrator/i.test(m)) {
    return { error: "Your browser's administrator policy blocks extensions on this site, so it cannot be scanned." };
  }
  if (/chrome-error:\/\//i.test(m)) return { error: "The tab is showing a browser error page. Reload the site and try again." };
  if (/Cannot access contents of (url "(https?|file):|the page)|must request permission to access/i.test(m)) {
    return { error: noAccessMessage(), code: NO_HOST_ACCESS };
  }
  if (/Cannot access|cannot be scripted|The extensions gallery/i.test(head)) {
    // Keep Chrome's own wording: this branch is a catch-all, and the raw text is
    // the only way to tell a real internal page from an error we don't know yet.
    return { error: `This page cannot be scanned (browser-internal page or Web Store). Open a normal http(s) site. [Chrome: ${head}]` };
  }
  return { error: m };
}

function noAccessMessage(url = "") {
  if (url.startsWith("file:")) {
    return "DOM Sentinel can't read local files yet. Open the extension's Details page and turn on \"Allow access to file URLs\".";
  }
  return "DOM Sentinel doesn't have access to this site (Site access is set to \"On click\" or \"On specific sites\").";
}

function accessError(url) {
  const err = new Error(noAccessMessage(url));
  err.code = NO_HOST_ACCESS;
  return err;
}

// True when the user has withheld this extension's access to the tab's site.
async function hostAccessDenied(url) {
  try {
    if (url.startsWith("file:")) return chrome.extension?.isAllowedFileSchemeAccess ? !(await chrome.extension.isAllowedFileSchemeAccess()) : false;
    if (!chrome.permissions?.contains) return false;
    return !(await chrome.permissions.contains({ origins: [new URL(url).origin + "/*"] }));
  } catch (_) {
    return false;
  }
}

// ---------- page helpers ----------

async function agent(tabId, method, args) {
  if (typeof tabId !== "number") throw new Error("No target tab.");
  await chrome.scripting.executeScript({ target: { tabId }, files: ["injected/page-agent.js"] });
  const [res] = await chrome.scripting.executeScript({
    target: { tabId },
    func: (m, a) => globalThis.__DTA_AGENT__[m](...a),
    args: [method, args]
  });
  const r = res?.result;
  if (r && r.ok === false) throw new Error(r.error);
  return r;
}

async function inMain(tabId, func, args = []) {
  const [res] = await chrome.scripting.executeScript({ target: { tabId }, world: "MAIN", func, args });
  return res?.result;
}

// Runs in the page MAIN world: library versions, custom globals, captured logs.
function collectMainWorld() {
  const out = { libraries: [], globals: [], logs: [], hook: !!window.__DTA_HOOK__, frameworkData: [] };
  const lib = (name, version, how) => out.libraries.push({ name, version: version ? String(version) : null, how });
  const t = (f) => { try { return f(); } catch (_) { return undefined; } };
  const w = window;

  t(() => w.jQuery?.fn?.jquery && lib("jQuery", w.jQuery.fn.jquery, "jQuery.fn.jquery"));
  t(() => w.angular?.version?.full && lib("AngularJS", w.angular.version.full, "angular.version"));
  t(() => { const e = document.querySelector("[ng-version]"); if (e) lib("Angular", e.getAttribute("ng-version"), "[ng-version]"); });
  t(() => {
    if (w.React?.version) lib("React", w.React.version, "window.React");
    else if (document.querySelector("[data-reactroot], #__next, #root") && [...document.querySelectorAll("body *")].slice(0, 300).some((e) => Object.keys(e).some((k) => k.startsWith("__react")))) lib("React", null, "fiber keys");
  });
  t(() => { const v = w.Vue?.version || document.querySelector("[data-v-app]")?.__vue_app__?.version; if (v || w.__VUE__) lib("Vue", v, "Vue"); });
  t(() => typeof w._?.chunk === "function" && w._.VERSION && lib("lodash", w._.VERSION, "_.VERSION"));
  t(() => w.moment?.version && lib("moment", w.moment.version, "moment.version"));
  t(() => w.Handlebars?.VERSION && lib("Handlebars", w.Handlebars.VERSION, "Handlebars.VERSION"));
  t(() => { const v = w.bootstrap?.Tooltip?.VERSION || w.jQuery?.fn?.tooltip?.Constructor?.VERSION; if (v) lib("Bootstrap", v, "Tooltip.VERSION"); });
  t(() => w.DOMPurify?.version && lib("DOMPurify", w.DOMPurify.version, "DOMPurify.version"));
  t(() => w.Prototype?.Version && lib("Prototype", w.Prototype.Version, "Prototype.Version"));
  t(() => w.Ember?.VERSION && lib("Ember", w.Ember.VERSION, "Ember.VERSION"));
  t(() => w.Backbone?.VERSION && lib("Backbone", w.Backbone.VERSION, "Backbone.VERSION"));
  t(() => { if (w.__NEXT_DATA__) { lib("Next.js", w.next?.version, "__NEXT_DATA__"); out.frameworkData.push({ origin: "window.__NEXT_DATA__", text: JSON.stringify(w.__NEXT_DATA__).slice(0, 300000) }); } });
  t(() => { if (w.__NUXT__) { lib("Nuxt", null, "__NUXT__"); out.frameworkData.push({ origin: "window.__NUXT__", text: JSON.stringify(w.__NUXT__).slice(0, 300000) }); } });
  t(() => w.firebase && lib("Firebase", w.firebase.SDK_VERSION, "window.firebase"));

  // Custom globals = keys not present on a pristine window.
  t(() => {
    const f = document.createElement("iframe");
    f.style.display = "none";
    document.documentElement.appendChild(f);
    const clean = new Set(Object.getOwnPropertyNames(f.contentWindow));
    f.remove();
    const interesting = /(config|env|setting|secret|token|key|api|auth|debug|user|session|firebase|credential|endpoint|feature|flag|store|state)/i;
    for (const k of Object.getOwnPropertyNames(w)) {
      if (clean.has(k) || k.startsWith("__DTA") || /^(webkit|on)/.test(k) || out.globals.length >= 300) continue;
      const v = t(() => w[k]);
      const type = v === null ? "null" : typeof v;
      const g = { name: k, type };
      if (interesting.test(k) && type !== "function") {
        g.preview = t(() => {
          const seen = new WeakSet();
          return JSON.stringify(v, (key, val) => {
            if (typeof val === "object" && val !== null) { if (seen.has(val)) return "[circular]"; seen.add(val); }
            return typeof val === "function" ? "[fn]" : val;
          });
        })?.slice(0, 20000) ?? String(v).slice(0, 2000);
      }
      out.globals.push(g);
    }
  });

  out.logs = (w.__DTA_HOOK__?.logs || []).slice(-300);
  // postMessage entries can be evicted by the 300 slice; always include them.
  const pmLogs = (w.__DTA_HOOK__?.logs || []).slice(0, -300).filter((l) => l.level === "postmessage");
  if (pmLogs.length) out.logs = [...pmLogs, ...out.logs];
  out.pmListeners = w.__DTA_HOOK__?.pmListeners || 0;
  out.bodies = w.__DTA_HOOK__?.bodies ? [...w.__DTA_HOOK__.bodies] : [];
  return out;
}

async function readConsole(tabId) {
  return inMain(tabId, () => ({ hook: !!window.__DTA_HOOK__, logs: (window.__DTA_HOOK__?.logs || []).slice(-400) }));
}

// Pair webRequest entries with response bodies recorded by injected/console-hook.js.
// Bodies carry the page's view of the request (absolute URL, method, end time);
// each body is used once, matched to the closest finished request.
function withBodies(entries, bodies) {
  const norm = (u) => String(u || "").split("#")[0];
  const pool = bodies.map((b) => ({ ...b, key: `${String(b.method || "GET").toUpperCase()} ${norm(b.url)}`, used: false }));
  return entries.map((e) => {
    const key = `${e.method} ${norm(e.url)}`;
    const end = e.endedAt || e.headersAt || e.startedAt;
    let best = null;
    for (const b of pool) {
      if (b.used || b.key !== key || Math.abs(b.ts - end) > 30000) continue;
      if (!best || Math.abs(b.ts - end) < Math.abs(best.ts - end)) best = b;
    }
    if (!best) return e;
    best.used = true;
    return { ...e, body: { text: best.text, type: best.type, size: best.size, truncated: best.truncated, via: best.kind } };
  });
}

async function getTraffic(tabId) {
  await trafficReady;
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  const hook = await inMain(tabId, () => ({ on: !!window.__DTA_HOOK__, bodies: window.__DTA_HOOK__?.bodies ? [...window.__DTA_HOOK__.bodies] : [] })).catch(() => null);
  const pageUrl = tab?.url || "";
  const entries = withBodies(traffic.get(tabId) || [], hook?.bodies || []);
  return {
    pageUrl,
    hook: Boolean(hook?.on),
    entries: entries.map((e) => ({
      id: e.id,
      method: e.method,
      url: maskUrl(e.url),
      initiator: e.initiator,
      frameId: e.frameId,
      startedAt: e.startedAt,
      durationMs: e.endedAt ? Math.round(e.endedAt - e.startedAt) : null,
      statusCode: e.statusCode,
      fromCache: e.fromCache,
      error: e.error,
      redirectUrl: e.redirectUrl ? maskUrl(e.redirectUrl) : null,
      ip: e.ip || null,
      requestHeaders: e.requestHeaders.map((x) => ({ name: x.name, value: maskHeaderValue(x.name, x.value) })),
      responseHeaders: e.responseHeaders.map((x) => ({ name: x.name, value: maskHeaderValue(x.name, x.value) })),
      size: e.body?.size ?? (Number(e.responseHeaders.find((x) => /^content-length$/i.test(x.name))?.value) || null),
      body: e.body ? { ...e.body, text: maskSecrets(e.body.text) } : null,
      issues: trafficIssues(e, pageUrl).map(({ rule, severity, label }) => ({ rule, severity, label }))
    }))
  };
}

async function runJs(tabId, code) {
  if (!String(code || "").trim()) throw new Error("Nothing to run.");
  return inMain(tabId, async (src) => {
    const hook = window.__DTA_HOOK__;
    const startSeq = hook ? hook.seq : 0;
    const ser = (v) => {
      if (v === undefined) return "undefined";
      if (typeof v === "string") return v;
      if (v instanceof Element) return v.outerHTML.slice(0, 3000);
      try { return JSON.stringify(v, null, 2)?.slice(0, 20000) ?? String(v); } catch (_) { return String(v); }
    };
    const logs = () => (hook ? hook.logs.filter((l) => l.seq > startSeq) : []);
    try {
      let r = (0, eval)(src);
      if (r && typeof r.then === "function") r = await r;
      return { ok: true, result: ser(r), logs: logs() };
    } catch (e) {
      const msg = String(e?.stack || e);
      return { ok: false, error: msg, cspBlocked: e instanceof EvalError || /unsafe-eval|Content Security Policy/i.test(msg), logs: logs() };
    }
  }, [code]);
}

async function fetchText(url, { timeout = 8000, maxBytes = MAX_SCRIPT_BYTES, wantBytes = false } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { credentials: "omit", cache: "no-store", signal: ctrl.signal, redirect: "follow" });
    const buf = new Uint8Array(await res.arrayBuffer()).slice(0, maxBytes);
    return { status: res.status, url: res.url, type: res.headers.get("content-type") || "", text: new TextDecoder().decode(buf), bytes: wantBytes ? buf.slice(0, 16) : null };
  } finally {
    clearTimeout(timer);
  }
}

// ---------- scan ----------

async function scanTab(tabId, options) {
  const t0 = Date.now();
  let tab = await chrome.tabs.get(tabId);
  for (let i = 0; i < 40 && tab.status === "loading"; i++) { // wait up to 10s for a reload to finish
    await new Promise((r) => setTimeout(r, 250));
    tab = await chrome.tabs.get(tabId);
  }
  if (!/^https?:|^file:/.test(tab.url || "")) throw new Error("This page cannot be scanned (browser-internal page). Open a normal http(s) site.");
  if (await hostAccessDenied(tab.url)) throw accessError(tab.url);

  const page = await agent(tabId, "collect", []);
  const main = (await inMain(tabId, collectMainWorld).catch(() => null)) || { libraries: [], globals: [], logs: [], frameworkData: [] };
  const findings = [...page.findings];
  const pageOrigin = new URL(page.url).origin;

  // Headers: prefer webRequest capture for this URL, else re-fetch from the page.
  let headers = (await chrome.storage.session.get(`hdr:${tabId}`))[`hdr:${tabId}`];
  if (!headers || headers.url.split("#")[0] !== page.url.split("#")[0]) {
    const selfKey = `${tabId}|${page.url.split("#")[0]}`;
    selfRequests.add(selfKey);
    const viaFetch = await agent(tabId, "fetchHeaders", []).catch(() => null);
    setTimeout(() => selfRequests.delete(selfKey), 2000);
    if (viaFetch?.ok) headers = viaFetch;
  }
  findings.push(...analyzeHeaders(headers, page.url, page.cspMeta));

  // Cookies (sees HttpOnly too).
  const cookies = await chrome.cookies.getAll({ url: page.url }).catch(() => []);
  findings.push(...analyzeCookies(cookies, page.url));

  // Sources for secret/endpoint/code scanning.
  const sources = page.sources.map((s) => ({ ...s, code: s.inline && !/json|template|html|text\/x-/i.test(s.origin) }));
  for (const fd of main.frameworkData || []) sources.push(fd);
  for (const g of main.globals || []) if (g.preview) sources.push({ origin: `window.${g.name}`, text: g.preview });
  for (const l of main.logs || []) sources.push({ origin: "console", text: l.text });

  // Fetch external scripts from the extension (not blocked by page CORS).
  const scriptUrls = [...new Set(page.scriptUrls)].filter((u) => /^https?:/.test(u)).slice(0, MAX_EXTERNAL_SCRIPTS);
  const scripts = [];
  await Promise.all(scriptUrls.map(async (url) => {
    try {
      const r = await fetchText(url);
      if (r.status !== 200) return;
      const sameSite = new URL(url).origin === pageOrigin;
      scripts.push({ url, size: r.text.length, sameSite });
      sources.push({ origin: url.split("?")[0], text: r.text, code: sameSite });
      const sm = r.text.slice(-500).match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/);
      if (sm && !sm[1].startsWith("data:")) {
        const mapUrl = new URL(sm[1], url).href;
        const m = await fetchText(mapUrl, { maxBytes: 4000, timeout: 5000 }).catch(() => null);
        if (m?.status === 200 && /"mappings"\s*:/.test(m.text)) {
          findings.push({ category: "Information disclosure", severity: sameSite ? "low" : "info", title: `Source map exposed: ${mapUrl.split("/").pop().split("?")[0]}`, description: "Source maps let anyone reconstruct the original, un-minified source code (comments, internal names, hidden routes).", evidence: mapUrl, recommendation: "Don't deploy .map files publicly (or restrict them). Open DevTools → Sources to browse the original code." });
        }
      }
    } catch (_) { /* unreachable script — ignore */ }
  }));

  findings.push(...scanSecrets(sources));
  const codeFindings = scanCodePatterns(sources);
  findings.push(...codeFindings);
  findings.push(...analyzeLibraries(main.libraries || []));
  findings.push(...analyzeConsole(main.logs || []));
  findings.push(...analyzePostMessages(main.logs || [], page.url, {
    listenerCount: main.pmListeners,
    codeNoOriginCheck: codeFindings.some((f) => /postMessage listener without an origin check/.test(f.title))
  }));

  // API traffic: requests captured by webRequest, with bodies from the page hook.
  await trafficReady;
  const apiCalls = withBodies(traffic.get(tabId) || [], main.bodies || []);
  findings.push(...analyzeTraffic(apiCalls, page.url));

  // Custom rule packs (Settings → Rule packs): enabled packs run on every scan.
  const { rulePacks } = await chrome.storage.local.get("rulePacks").catch(() => ({}));
  findings.push(...runPacks(rulePacks, { url: page.url, sources, headers: headers?.headers || null, cookies, traffic: apiCalls }));

  const endpoints = extractEndpoints(sources, page.url);
  const interestingEndpoints = endpoints.filter((e) => e.interesting && !e.external);
  if (interestingEndpoints.length) {
    findings.push({ category: "Recon", severity: "info", title: `${interestingEndpoints.length} interesting endpoint(s) referenced in code`, description: "API/admin/auth routes found in HTML and JavaScript. Hidden routes are worth testing for missing authorization.", evidence: interestingEndpoints.slice(0, 60).map((e) => e.url).join("\n"), recommendation: "See the Recon tab for the full list." });
  }

  const suspiciousGlobals = (main.globals || []).filter((g) => g.preview && /(secret|token|key|debug|credential|auth)/i.test(g.name));
  if (suspiciousGlobals.length) {
    findings.push({ category: "Information disclosure", severity: "low", title: `${suspiciousGlobals.length} suspicious global variable(s)`, description: "Global objects with names suggesting configuration or credentials are exposed to every script on the page.", evidence: suspiciousGlobals.map((g) => `window.${g.name} = ${g.preview.slice(0, 200)}`).join("\n"), recommendation: "Make sure no secrets are included in client-side configuration." });
  }

  // Opt-in active probes.
  if (options.active && /^https?:/.test(page.url)) findings.push(...(await activeChecks(pageOrigin)));

  // Dedupe + sort.
  const seen = new Set();
  const final = findings
    .filter((f) => { const k = `${f.category}|${f.title}|${String(f.evidence).slice(0, 200)}`; if (seen.has(k)) return false; seen.add(k); return true; })
    .sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity])
    .map((f, i) => ({ ...f, id: i }));

  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of final) counts[f.severity] += 1;

  const report = {
    url: page.url,
    title: page.title,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - t0,
    activeChecks: !!options.active,
    counts,
    findings: final,
    hidden: page.hidden,
    hiddenTotal: page.hiddenTotal,
    storage: page.storage,
    cookies: cookies.map((c) => ({ name: c.name, domain: c.domain, path: c.path, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite, session: !c.expirationDate, size: c.value.length })),
    headers: headers ? { via: headers.via, statusCode: headers.statusCode, list: (headers.headers || []).map((h) => ({ name: h.name, value: /set-cookie/i.test(h.name) ? h.value.replace(/=([^;]{6})[^;]*/, "=$1…") : h.value })) } : null,
    libraries: main.libraries,
    globals: (main.globals || []).map(({ name, type, preview }) => ({ name, type, preview: preview?.slice(0, 300) })),
    scripts,
    endpoints,
    consoleHook: main.hook,
    traffic: { requests: apiCalls.length, withBody: apiCalls.filter((e) => e.body).length },
    stats: page.stats,
    roots: page.roots || null
  };
  await chrome.storage.session.set({ [`report:${tabId}`]: report }).catch(() => {});
  return report;
}

async function activeChecks(origin) {
  const out = [];
  // Baseline to detect "soft 404" pages that return 200 for everything.
  const baseline = await fetchText(`${origin}/dta-${Math.random().toString(36).slice(2)}-404`, { maxBytes: 60000, timeout: 6000 }).catch(() => null);
  await Promise.all(ACTIVE_PROBES.map(async (p) => {
    const r = await fetchText(origin + p.path, { maxBytes: 60000, timeout: 6000, wantBytes: true }).catch(() => null);
    const softHit = r && baseline && baseline.status === 200 && Math.abs(r.text.length - baseline.text.length) < 50;
    const hit = r && r.status === 200 && !softHit && p.test(r.text, r.bytes);
    if (p.invert ? !hit : hit) {
      out.push({ category: "Exposed files (active)", severity: p.sev, title: p.title, description: p.desc, evidence: `${origin}${p.path} → HTTP ${r?.status ?? "error"}\n${p.evidence && r ? p.evidence(r.text) : (r?.text || "").slice(0, 300)}`, recommendation: p.invert ? "Publish /.well-known/security.txt (RFC 9116)." : "Block public access to this path on the web server." });
    }
  }));
  return out;
}
