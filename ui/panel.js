// Shared UI for the side panel and the DevTools panel.
// All page-derived data is rendered with textContent — never innerHTML — so a
// scanned page cannot inject markup into the extension UI.

const IS_DEVTOOLS = Boolean(chrome.devtools && chrome.devtools.inspectedWindow);
const SEVS = ["high", "medium", "low", "info"];
const $ = (id) => document.getElementById(id);

const state = {
  tabId: null,
  windowId: null,
  url: "",
  report: null,
  sevFilter: new Set(SEVS),
  logs: [],
  triage: {},
  triageOrigin: null,
  view: "open",
  openRows: new Set(),
  diff: null,
  net: { entries: [], pageUrl: "", hook: true, loaded: false, open: new Set(), sig: "", timer: null }
};

// ---------- tiny helpers ----------

function h(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) e.append(kid instanceof Node ? kid : String(kid));
  return e;
}

async function send(type, extra = {}) {
  if (state.tabId == null) throw new Error("No target tab.");
  const res = await chrome.runtime.sendMessage({ type, tabId: state.tabId, ...extra });
  if (!res) throw new Error("No response from the background worker — reload the extension.");
  if (!res.ok) {
    const err = new Error(res.error);
    if (res.code) err.code = res.code;
    throw err;
  }
  return res.data;
}

// The user has withheld site access (or file access) from the extension.
// Offer to grant it for this site; permissions.request needs the button click.
function showAccessError(e) {
  const url = state.url || "";
  const origin = originOf(url);
  if (!url.startsWith("file:") && origin && chrome.permissions?.request) {
    setStatus(e.message, true, {
      label: "Allow access to this site",
      fn: async () => {
        let granted = false;
        try { granted = await chrome.permissions.request({ origins: [origin + "/*"] }); } catch (err) { setStatus(err.message, true); return; }
        if (!granted) return setStatus("Access was not granted. Enable it from the extensions menu (puzzle icon → DOM Sentinel → \"Can read and change site data\").", true);
        busy($("scanBtn"), scan);
      }
    });
  } else {
    setStatus(e.message + " Use the extensions menu (puzzle icon → DOM Sentinel) or the extension's Details page to allow it.", true);
  }
}

function setStatus(msg, isError = false, action) {
  const s = $("status");
  s.replaceChildren(msg || "");
  if (action) s.append(" ", h("button", { class: "link", text: action.label, onclick: () => action.fn() }));
  s.classList.toggle("err", isError);
}

async function busy(btn, fn) {
  btn.disabled = true;
  try { return await fn(); } catch (e) {
    if (e.code === "NO_HOST_ACCESS") showAccessError(e); else setStatus(e.message, true);
    return undefined;
  } finally { btn.disabled = false; }
}

function devtoolsEval(expr) {
  return new Promise((resolve, reject) => {
    chrome.devtools.inspectedWindow.eval(expr, (result, exc) => {
      if (exc && (exc.isException || exc.isError)) reject(new Error(exc.value || exc.description || exc.code || "Evaluation failed"));
      else resolve(result);
    });
  });
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (_) {
    const ta = h("textarea", {}, text);
    document.body.append(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  setStatus("Copied.");
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// A "route" is origin + path + query, plus the hash when it is a client-side route (#/… or #!…).
function routeKey(url) {
  try {
    const u = new URL(url);
    return u.origin + u.pathname + u.search + (/^#[!/]/.test(u.hash) ? u.hash : "");
  } catch (_) { return String(url || ""); }
}
const sameRoute = (a, b) => routeKey(a) === routeKey(b);
const routeLabel = (url) => { try { const u = new URL(url); return (u.pathname + u.search + (/^#[!/]/.test(u.hash) ? u.hash : "")) || "/"; } catch (_) { return url; } };
const fmtBytes = (n) => (n > 1e6 ? (n / 1e6).toFixed(1) + " MB" : n > 1e3 ? Math.round(n / 1e3) + " KB" : n + " B");

// ---------- target tab ----------

function setTarget(url) {
  const el = $("target");
  el.title = url || "";
  let host = "No tab", path = "";
  try {
    const u = new URL(url);
    host = u.host || u.protocol;
    path = u.pathname + u.search + (/^#[!/]/.test(u.hash) ? u.hash : "");
  } catch (_) { host = url || "No tab"; }
  const parts = [h("span", { class: "host", text: host })];
  if (path && path !== "/") parts.push(h("span", { class: "path", text: path }));
  el.replaceChildren(...parts);
}

async function resolveTarget() {
  if (IS_DEVTOOLS) {
    state.tabId = chrome.devtools.inspectedWindow.tabId;
    try { state.url = (await chrome.tabs.get(state.tabId)).url || ""; } catch (_) {
      try { state.url = await devtoolsEval("location.href"); } catch (_) { state.url = ""; }
    }
  } else {
    const [tab] = await chrome.tabs.query(state.windowId != null ? { active: true, windowId: state.windowId } : { active: true, currentWindow: true });
    state.tabId = tab?.id ?? null;
    state.url = tab?.url || "";
  }
  setTarget(state.url);
  resetNetwork();
  refreshTraffic(true);
  await loadReport();
}

async function loadReport() {
  state.report = null;
  try {
    const r = await send("GET_REPORT");
    if (r && (sameRoute(r.url, state.url) || originOf(r.url) === originOf(state.url))) state.report = r;
  } catch (_) { /* ignore */ }
  state.openRows.clear();
  await loadTriage();
  await syncHistory(false);
  renderAll();
}

// ---------- scanning ----------

async function scan() {
  setStatus("Scanning headers, cookies, scripts and the DOM…");
  document.body.classList.add("scanning");
  const t = performance.now();
  try {
    const report = await send("SCAN", { options: { active: $("activeToggle").checked } });
    state.report = report;
    state.openRows.clear();
    await loadTriage();
    await syncHistory(true);
    const n = report.findings.length;
    setStatus(`Scanned in ${((performance.now() - t) / 1000).toFixed(1)}s. ${n} finding${n === 1 ? "" : "s"}.`);
    renderAll({ fresh: true });
    refreshTraffic(true);
  } finally {
    document.body.classList.remove("scanning");
  }
}

function renderAll(opts = {}) {
  renderStale();
  renderSpectrum(opts.fresh);
  renderChanges();
  renderFindings();
  renderHidden();
  renderRecon();
  updateBadge();
}

// ---------- triage ----------
// Reviews are stored per origin in chrome.storage.local as
//   "triage:<origin>" -> { <fingerprint>: { status, at, title } }
// A fingerprint identifies "the same finding" across scans: category + title
// (numbers normalised, so "3 inline handlers" == "5 inline handlers") + selector.
// Secrets and cookies also include the first evidence line, so two different
// leaked keys with the same title are reviewed separately.

const TRIAGE = {
  confirmed: { label: "Confirmed", hint: "A real issue that needs fixing" },
  "false-positive": { label: "False positive", hint: "Not actually an issue. Hidden from the default view." },
  accepted: { label: "Accepted risk", hint: "Known and accepted for now. Hidden from the default view." }
};
const DISMISSED = new Set(["false-positive", "accepted"]);

function originOf(url) {
  try { const o = new URL(url).origin; return o && o !== "null" ? o : null; } catch (_) { return null; }
}

function fingerprint(f) {
  const parts = [f.category, String(f.title || "").replace(/\d+/g, "#"), f.selector || ""];
  if (f.category === "Secrets & tokens" || f.category === "Cookies") {
    parts.push(String(f.evidence || "").split("\n")[0].slice(0, 160));
  }
  return parts.join("|");
}

const statusOf = (f) => state.triage[fingerprint(f)]?.status || null;
const activeFindings = () => (state.report?.findings || []).filter((f) => !DISMISSED.has(statusOf(f)));

function countsOf(list) {
  const c = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of list) c[f.severity] += 1;
  return c;
}

function viewShows(f) {
  const status = statusOf(f);
  switch (state.view) {
    case "new": return isNew(f);
    case "fixed": return false;
    case "open": return !DISMISSED.has(status);
    case "all": return true;
    case "untriaged": return !status;
    default: return status === state.view;
  }
}

async function loadTriage() {
  state.triageOrigin = originOf(state.report?.url || state.url);
  state.triage = {};
  if (!state.triageOrigin) return;
  const key = "triage:" + state.triageOrigin;
  try { state.triage = (await chrome.storage.local.get(key))[key] || {}; } catch (_) { state.triage = {}; }
}

async function saveTriage() {
  if (!state.triageOrigin) return;
  const key = "triage:" + state.triageOrigin;
  if (Object.keys(state.triage).length) await chrome.storage.local.set({ [key]: state.triage });
  else await chrome.storage.local.remove(key);
}

async function setTriage(f, status) {
  if (!state.triageOrigin) return setStatus("Reviews can only be saved for http(s) pages.", true);
  const fp = fingerprint(f);
  const previous = state.triage[fp]?.status || null;
  if (status) state.triage[fp] = { status, at: Date.now(), title: f.title };
  else delete state.triage[fp];
  try { await saveTriage(); } catch (e) { return setStatus("Couldn't save the review: " + e.message, true); }
  renderSpectrum();
  renderFindings();
  updateBadge();
  if (!status) setStatus("Review cleared.");
  else if (!viewShows(f)) setStatus(`Marked as ${TRIAGE[status].label.toLowerCase()} and hidden.`, false, { label: "Undo", fn: () => setTriage(f, previous) });
  else setStatus(`Marked as ${TRIAGE[status].label.toLowerCase()}.`);
}

function showAllFindings() {
  state.view = "all";
  $("triageView").value = "all";
  renderFindings();
}

async function clearSiteTriage() {
  const origin = originOf(state.report?.url || state.url);
  if (!origin) return setStatus("Open an http(s) page first.", true);
  const n = Object.keys(state.triage).length;
  if (!n) { $("settingsStatus").textContent = `No reviews saved for ${origin}.`; return; }
  if (!confirm(`Delete all ${n} review${n === 1 ? "" : "s"} saved for ${origin}?`)) return;
  state.triage = {};
  await saveTriage();
  renderAll();
  $("settingsStatus").textContent = `Deleted ${n} review${n === 1 ? "" : "s"} for ${origin}.`;
}

function updateBadge() {
  const c = state.report ? countsOf(activeFindings()) : null;
  $("badge").textContent = c ? String(c.high + c.medium || "") : "";
}

// ---------- scan history & comparison ----------
// For every page (origin + path) we keep the latest two scan snapshots in
// chrome.storage.local as "history:<origin><path>" -> { latest, previous }.
// A snapshot is { at, url, items: [{ fp, title, category, severity }] }.
// The current report is compared with the snapshot taken before it.

const MAX_SNAPSHOT_ITEMS = 500;

function historyKey(url) {
  try {
    const u = new URL(url);
    return u.origin && u.origin !== "null" ? "history:" + u.origin + u.pathname + (/^#[!/]/.test(u.hash) ? u.hash : "") : null;
  } catch (_) { return null; }
}

function snapshot(report) {
  return {
    at: report.scannedAt,
    url: report.url,
    items: report.findings.slice(0, MAX_SNAPSHOT_ITEMS).map((f) => ({ fp: fingerprint(f), title: f.title, category: f.category, severity: f.severity }))
  };
}

// record = true right after a new scan: rotate latest -> previous and save the new snapshot.
async function syncHistory(record) {
  state.diff = null;
  const r = state.report;
  const key = r && historyKey(r.url);
  if (!key) return;
  let entry = {};
  try { entry = (await chrome.storage.local.get(key))[key] || {}; } catch (_) { /* ignore */ }

  if (record && entry.latest?.at !== r.scannedAt) {
    entry = { previous: entry.latest || null, latest: snapshot(r) };
    try { await chrome.storage.local.set({ [key]: entry }); } catch (_) { /* storage full: compare without saving */ }
  }

  const base = entry.latest?.at === r.scannedAt ? entry.previous
    : entry.latest && entry.latest.at < r.scannedAt ? entry.latest
    : null;
  if (!base) { state.diff = { first: true, newFps: new Set(), fixed: [] }; return; }

  const current = new Set(r.findings.map(fingerprint));
  const before = new Set(base.items.map((i) => i.fp));
  state.diff = {
    first: false,
    baselineAt: base.at,
    newFps: new Set([...current].filter((fp) => !before.has(fp))),
    fixed: base.items.filter((i) => !current.has(i.fp)),
    unchanged: [...current].filter((fp) => before.has(fp)).length
  };
}

const isNew = (f) => Boolean(state.diff?.newFps?.has(fingerprint(f)));
const fmtWhen = (iso) => new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

function setView(view) {
  state.view = view;
  $("triageView").value = view;
  renderFindings();
}

function renderChanges() {
  const el = $("changes");
  const d = state.diff;
  if (!state.report || !d) { el.replaceChildren(); return; }
  if (d.first) { el.replaceChildren("First scan of this page. Scan it again later to see what changed."); return; }
  const n = d.newFps.size, m = d.fixed.length;
  if (!n && !m) { el.replaceChildren(`No changes since the scan on ${fmtWhen(d.baselineAt)}.`); return; }
  const parts = [`Since the scan on ${fmtWhen(d.baselineAt)}: `];
  if (n) parts.push(h("button", { class: "link change-new", title: "Show new findings", onclick: () => setView("new") }, `${n} new`));
  if (n && m) parts.push(", ");
  if (m) parts.push(h("button", { class: "link change-fixed", title: "Show fixed findings", onclick: () => setView("fixed") }, `${m} fixed`));
  parts.push(`, ${d.unchanged} unchanged.`);
  el.replaceChildren(...parts);
}

function renderFixed(list) {
  const d = state.diff;
  if (!d || d.first || !d.fixed.length) {
    list.replaceChildren(emptyState("Nothing fixed yet", d?.first ? "This is the first scan of this page, so there's nothing to compare with yet." : "Every finding from the last scan is still present."));
    return;
  }
  list.replaceChildren(h("details", { class: "group", open: true },
    h("summary", {}, `Fixed since ${fmtWhen(d.baselineAt)}`, h("span", { class: "count", text: String(d.fixed.length) })),
    h("div", { class: "sheet" }, d.fixed.map((i) => h("div", { class: `row finding fixed-item ${i.severity}` },
      h("div", { class: "head static" },
        h("span", { class: "title" }, h("span", { class: "title-text", text: i.title }), h("span", { class: "flag fixed", text: "Fixed" })),
        h("span", { class: "sev", text: i.severity })),
      h("p", { class: "fixed-meta", text: i.category })
    )))));
}

async function clearSiteHistory() {
  const origin = originOf(state.report?.url || state.url);
  if (!origin) return setStatus("Open an http(s) page first.", true);
  const all = await chrome.storage.local.get(null);
  const keys = Object.keys(all).filter((k) => k.startsWith("history:" + origin + "/"));
  if (!keys.length) { $("settingsStatus").textContent = `No scan history saved for ${origin}.`; return; }
  if (!confirm(`Delete scan history for ${keys.length} page${keys.length === 1 ? "" : "s"} on ${origin}?`)) return;
  await chrome.storage.local.remove(keys);
  state.diff = state.report ? { first: true, newFps: new Set(), fixed: [] } : null;
  renderAll();
  $("settingsStatus").textContent = `Deleted scan history for ${keys.length} page${keys.length === 1 ? "" : "s"} on ${origin}.`;
}



// ---------- threat spectrum (masthead) ----------

function toggleSev(s) {
  if (state.sevFilter.has(s)) state.sevFilter.delete(s); else state.sevFilter.add(s);
  if (!state.sevFilter.size) SEVS.forEach((x) => state.sevFilter.add(x)); // never filter everything away
  renderSpectrum();
  renderFindings();
}

function renderSpectrum(fresh) {
  const r = state.report;
  const bar = $("spectrum");
  const legend = $("summary");
  bar.className = "spectrum";
  if (!r) {
    bar.replaceChildren();
    bar.setAttribute("aria-label", "Not scanned yet");
    legend.replaceChildren(h("span", { class: "verdict", text: "Not scanned yet" }));
    return;
  }
  const counts = countsOf(activeFindings());
  const total = SEVS.reduce((n, s) => n + counts[s], 0);
  const dismissed = r.findings.length - total;
  const dismissedLink = dismissed ? h("button", { class: "dismissed", title: "Show dismissed findings", onclick: showAllFindings }, `${dismissed} dismissed`) : null;
  bar.setAttribute("aria-label", SEVS.map((s) => `${counts[s]} ${s}`).join(", ") + (dismissed ? `, ${dismissed} dismissed` : ""));
  if (!total) {
    bar.classList.add("clean");
    bar.replaceChildren();
    legend.replaceChildren(h("span", { class: "verdict", text: dismissed ? "Every finding has been dismissed." : "No findings on this page." }), dismissedLink || "");
    return;
  }
  bar.classList.add("has-data");
  if (fresh) bar.classList.add("fresh");
  bar.replaceChildren(...SEVS.filter((s) => counts[s]).map((s) => h("button", {
    class: `seg ${s}${state.sevFilter.has(s) ? "" : " off"}`,
    style: `flex: ${counts[s]} 1 0`,
    title: `${counts[s]} ${s}. Click to show or hide.`,
    tabindex: "-1",
    onclick: () => toggleSev(s)
  })));
  legend.replaceChildren(...SEVS.map((s) => h("button", {
    class: s,
    "aria-pressed": String(state.sevFilter.has(s)),
    title: `Show or hide ${s} findings`,
    onclick: () => toggleSev(s)
  }, h("b", { text: String(counts[s]) }), s)), dismissedLink || "");
}

// ---------- findings ----------

function emptyState(title, text, bullets) {
  return h("div", { class: "empty" },
    h("h2", { text: title }),
    h("p", { text }),
    bullets ? h("ul", {}, bullets.map((b) => h("li", { text: b }))) : null);
}

function renderFindings() {
  const r = state.report;
  const list = $("findings");
  if (!r) {
    list.replaceChildren(emptyState(
      "Scan this page to see its weak spots",
      "Scan page checks this tab and lists what it finds, worst first. Everything runs in your browser.",
      ["Security headers and cookie flags", "Secrets and tokens in scripts, storage and comments", "Tokens, keys and CORS problems in the page's API calls", "Hidden forms, links and admin controls", "Reflected input and other DOM XSS hints", "Outdated libraries with known vulnerabilities"]
    ));
    return;
  }
  const q = $("search").value.trim().toLowerCase();
  const reviewed = r.findings.filter((f) => statusOf(f)).length;
  $("reviewProgress").textContent = r.findings.length ? `${reviewed} of ${r.findings.length} reviewed` : "";
  if (state.view === "fixed") { renderFixed(list); return; }
  const shown = r.findings.filter((f) => state.sevFilter.has(f.severity) && viewShows(f) && (!q || `${f.title} ${f.category} ${f.description} ${f.evidence}`.toLowerCase().includes(q)));
  const groups = new Map();
  for (const f of shown) {
    if (!groups.has(f.category)) groups.set(f.category, []);
    groups.get(f.category).push(f);
  }
  const nodes = [];
  for (const [cat, items] of groups) {
    nodes.push(h("details", { class: "group", open: true },
      h("summary", {}, cat, h("span", { class: "count", text: String(items.length) })),
      h("div", { class: "sheet" }, items.map(findingRow))));
  }
  list.replaceChildren(...(nodes.length ? nodes : [emptyFindings(q)]));
}

function emptyFindings(q) {
  if (q) return emptyState("Nothing matches", `No findings contain "${q}". Clear the filter, or choose All findings in the review filter.`);
  if (state.view === "new") return emptyState("Nothing new", state.diff?.first ? "This is the first scan of this page, so there's nothing to compare with yet." : "No findings appeared since the last scan.");
  if (state.view === "untriaged") return emptyState("Everything is reviewed", "Every finding on this page has a review. Choose All findings to see them.");
  if (state.view === "open") return emptyState("Nothing left to review", "Every finding is marked as a false positive or an accepted risk, or its severity is switched off in the bar above.");
  if (state.view !== "all") return emptyState("No findings with this review", `No findings are marked as ${TRIAGE[state.view].label.toLowerCase()} yet.`);
  return emptyState("Nothing matches", "Every severity with findings is switched off. Click one in the bar above to show it again.");
}

function findingRow(f) {
  const status = statusOf(f);
  const fp = fingerprint(f);
  const row = h("div", { class: `row finding ${f.severity}${status ? " t-" + status : ""}${state.openRows.has(fp) ? " open" : ""}` });
  const actions = h("div", { class: "actions" });
  if (f.selector) {
    actions.append(h("button", { class: "link", text: "Highlight on page", onclick: () => highlight(f.selector) }));
    actions.append(h("button", { class: "link", text: "Open in Inspector", onclick: () => openInInspector(f.selector) }));
    if (IS_DEVTOOLS) actions.append(h("button", { class: "link", text: "Show in Elements", onclick: () => showInElements(f.selector) }));
  }
  actions.append(h("button", { class: "link", text: "Copy finding", onclick: () => copyText(findingText(f)) }));
  const head = h("button", {
    class: "head",
    "aria-expanded": String(state.openRows.has(fp)),
    onclick: () => {
      const open = row.classList.toggle("open");
      head.setAttribute("aria-expanded", String(open));
      if (open) state.openRows.add(fp); else state.openRows.delete(fp);
    }
  },
  h("span", { class: "title" },
    h("span", { class: "title-text", text: f.title }),
    isNew(f) ? h("span", { class: "flag new", text: "New" }) : null,
    status ? h("span", { class: `flag t-${status}`, text: TRIAGE[status].label }) : null),
  h("span", { class: "sev", text: f.severity }));
  const review = h("div", { class: "review", role: "group", "aria-label": "Review this finding" },
    Object.entries(TRIAGE).map(([key, t]) => h("button", {
      class: `review-btn t-${key}`,
      "aria-pressed": String(status === key),
      title: status === key ? "Click again to clear the review" : t.hint,
      text: t.label,
      onclick: () => setTriage(f, status === key ? null : key)
    })));
  row.append(head, h("div", { class: "body" },
    f.description ? h("p", { text: f.description }) : null,
    f.evidence ? h("pre", { text: f.evidence }) : null,
    f.recommendation ? h("div", { class: "fix" }, h("b", { text: "How to fix or verify" }), h("span", { text: f.recommendation })) : null,
    review,
    actions));
  return row;
}

const findingText = (f) => `[${f.severity.toUpperCase()}] ${f.title}\nCategory: ${f.category}${statusOf(f) ? "\nReview: " + TRIAGE[statusOf(f)].label : ""}\n\n${f.description}\n\nEvidence:\n${f.evidence || "-"}\n\nRecommendation: ${f.recommendation || "-"}`;

async function highlight(selector, ref) {
  try {
    const r = await send("HIGHLIGHT", { selector, ref });
    setStatus(r?.hidden ? `That element is hidden (${r.hidden}). Reveal it to see it.` : "Highlighted on the page.");
  } catch (e) { setStatus(e.message, true); }
}

async function showInElements(selector) {
  try {
    const found = await devtoolsEval(`(() => { const e = (${DEEP_QS})(${JSON.stringify(selector)}); if (e) inspect(e); return !!e; })()`);
    setStatus(found ? "Selected in the Elements panel." : "Element not found. The page may have changed; scan again.", !found);
  } catch (e) { setStatus(e.message, true); }
}

function openInInspector(selector) {
  $("selector").value = selector;
  switchTab("inspector");
  readElement();
}

// ---------- hidden ----------

function renderHidden() {
  const r = state.report;
  const list = $("hiddenList");
  if (!r) {
    $("hiddenSummary").textContent = "";
    list.replaceChildren(emptyState("No scan yet", "Scan the page to list its hidden elements."));
    return;
  }
  const only = $("onlyInteresting").checked;
  const items = (r.hidden || []).filter((x) => !only || x.interesting);
  const interesting = (r.hidden || []).filter((x) => x.interesting).length;
  $("hiddenSummary").textContent = `${r.hiddenTotal} hidden element${r.hiddenTotal === 1 ? "" : "s"}, ${interesting} worth a look.`;
  if (!items.length) {
    list.replaceChildren(emptyState(only ? "Nothing suspicious is hidden" : "No hidden elements", only ? "No hidden forms, inputs, links or sensitive keywords. Untick the filter to see every hidden element." : "This page doesn't hide any content."));
    return;
  }
  list.replaceChildren(h("div", { class: "sheet" }, items.map((x) => h("div", { class: "row item" },
    h("div", { class: "line" },
      x.interesting ? h("span", { class: "flag warn", text: "Worth a look" }) : x.isWidget ? h("span", { class: "flag", text: "UI widget" }) : null,
      h("span", { class: "flag", text: x.reason }),
      h("code", { text: x.selector })),
    x.why.length ? h("div", { class: "meta", text: "Contains " + x.why.join(", ") }) : null,
    x.text ? h("div", { class: "meta", text: `Text: ${x.text}` }) : null,
    h("details", {}, h("summary", { text: "HTML source" }), h("pre", { class: "out", text: x.html })),
    h("div", { class: "actions" },
      h("button", { class: "link", text: "Reveal", onclick: () => reveal(true, false, x.ref) }),
      h("button", { class: "link", text: "Highlight", onclick: () => highlight(x.selector, x.ref) }),
      h("button", { class: "link", text: "Open in Inspector", onclick: () => openInInspector(x.selector) }),
      IS_DEVTOOLS ? h("button", { class: "link", text: "Show in Elements", onclick: () => showInElements(x.selector) }) : null)
  ))));
}

async function reveal(on, onlyInteresting, ref) {
  try {
    const r = await send("REVEAL_HIDDEN", { on, onlyInteresting, ref });
    if (on) setStatus(r.revealed ? `Revealed ${r.revealed} element${r.revealed === 1 ? "" : "s"}, outlined in pink. Restore puts them back.` : "Nothing to reveal. The page changed since the scan; scan again.", !r.revealed);
    else setStatus(`Restored ${r.restored} element${r.restored === 1 ? "" : "s"}.`);
    if (on && typeof ref === "number") highlight(null, ref);
  } catch (e) { setStatus(e.message, true); }
}

// ---------- recon ----------

function section(title, count, ...content) {
  return h("details", { class: "group" }, h("summary", {}, title, count != null ? h("span", { class: "count", text: String(count) }) : null), ...content);
}

function kv(pairs) {
  return h("div", { class: "kv" }, pairs.flatMap(([k, v]) => [h("span", { text: k }), h("code", { text: v })]));
}

const rows = (items, fn) => (items.length ? h("div", { class: "sheet" }, items.map((x) => h("div", { class: "row item" }, fn(x)))) : h("p", { class: "note", text: "None found." }));

function renderRecon() {
  const r = state.report;
  const el = $("recon");
  if (!r) { el.replaceChildren(emptyState("No scan yet", "Scan the page to see its headers, cookies, libraries, endpoints and scripts.")); return; }
  const parts = [];

  parts.push(h("div", { class: "sheet" }, kv([
    ["Scanned", new Date(r.scannedAt).toLocaleString() + ` (${(r.durationMs / 1000).toFixed(1)}s)`],
    ["Elements", String(r.stats?.elements)],
    ["Forms, scripts, iframes", `${r.stats?.forms}, ${r.stats?.scripts}, ${r.stats?.iframes}`],
    ["Also scanned", r.roots ? `${r.roots.shadowRoots} shadow root${r.roots.shadowRoots === 1 ? "" : "s"}, ${r.roots.frames} same-origin frame${r.roots.frames === 1 ? "" : "s"}${r.roots.crossOriginFrames ? `. ${r.roots.crossOriginFrames} cross-origin frame${r.roots.crossOriginFrames === 1 ? " was" : "s were"} skipped (browsers block access).` : ""}` : "Main document only"],
    ["Console capture", r.consoleHook ? "On" : "Off. Reload the page to turn it on."],
    ["API calls", r.traffic ? `${r.traffic.requests} captured, ${r.traffic.withBody} with a response body` : "Not captured"],
    ["Active checks", r.activeChecks ? "Included" : "Not run"]
  ])));

  if (r.headers) parts.push(section("Response headers", r.headers.list.length,
    h("div", { class: "sheet" }, h("p", { class: "note", style: "padding: 8px 12px 0; margin: 0", text: `HTTP ${r.headers.statusCode}, captured via ${r.headers.via}` }), kv(r.headers.list.map((x) => [x.name, x.value])))));

  parts.push(section("Cookies", r.cookies.length, rows(r.cookies, (c) => [
    h("div", { class: "line" },
      h("code", { text: c.name }),
      h("span", { class: "flag " + (c.httpOnly ? "good" : "warn"), text: c.httpOnly ? "HttpOnly" : "Readable by JS" }),
      h("span", { class: "flag " + (c.secure ? "good" : "warn"), text: c.secure ? "Secure" : "Not Secure" }),
      h("span", { class: "flag", text: "SameSite " + c.sameSite }),
      h("span", { class: "flag", text: c.session ? "Session" : "Persistent" })),
    h("div", { class: "meta", text: `${c.domain}${c.path}, ${c.size} characters` })])));

  parts.push(section("Libraries", r.libraries?.length || 0, rows(r.libraries || [], (l) =>
    h("div", { class: "line" }, h("b", { text: l.name }), h("code", { text: l.version || "version unknown" }), h("span", { class: "meta", text: "detected via " + l.how })))));

  const ep = r.endpoints || [];
  parts.push(section("Endpoints and URLs in code", ep.length,
    ep.length ? h("div", { class: "toolbar" }, h("button", { class: "btn", text: "Copy all URLs", onclick: () => copyText(ep.map((e) => e.url).join("\n")) })) : null,
    rows(ep, (e) => [
      h("div", { class: "line" },
        e.interesting ? h("span", { class: "flag warn", text: "Worth a look" }) : null,
        e.external ? h("span", { class: "flag", text: "External" }) : null,
        h("code", { text: e.url })),
      h("div", { class: "meta", text: "Found in " + e.from })])));

  parts.push(section("Scripts", r.scripts?.length || 0, rows(r.scripts || [], (s) =>
    h("div", { class: "line" }, h("span", { class: "flag", text: s.sameSite ? "First-party" : "Third-party" }), h("code", { text: s.url }), h("span", { class: "meta", text: fmtBytes(s.size) })))));

  const st = r.storage || {};
  const storageItems = [...(st.localStorage || []).map((x) => ["localStorage", x]), ...(st.sessionStorage || []).map((x) => ["sessionStorage", x])];
  parts.push(section("Web Storage", storageItems.length, rows(storageItems, ([area, x]) => [
    h("div", { class: "line" }, h("span", { class: "flag", text: area }), h("code", { text: x.key })),
    h("div", { class: "meta", text: x.preview })])));

  parts.push(section("Custom globals on window", r.globals?.length || 0, rows(r.globals || [], (g) => [
    h("div", { class: "line" }, h("code", { text: "window." + g.name }), h("span", { class: "meta", text: g.type })),
    g.preview ? h("div", { class: "meta", text: g.preview }) : null])));

  el.replaceChildren(...parts);
}

// ---------- network ----------
// Requests come from the background worker (chrome.webRequest), already masked.
// Everything from the page is rendered as text through h().

const NET_POLL_MS = 2000;

async function refreshTraffic(quiet = false) {
  if (state.tabId == null) return;
  try {
    const r = await send("GET_TRAFFIC");
    const entries = r?.entries || [];
    const sig = `${r?.hook}|` + entries.map((e) => `${e.id}:${e.statusCode}:${e.durationMs}:${e.body ? 1 : 0}`).join(",");
    state.net.pageUrl = r?.pageUrl || state.url;
    state.net.hook = r?.hook !== false;
    state.net.loaded = true;
    if (sig === state.net.sig) return;
    state.net.sig = sig;
    state.net.entries = entries;
    renderNetwork();
  } catch (e) {
    if (!quiet) setStatus(e.message, true);
  }
}

function resetNetwork() {
  state.net.entries = [];
  state.net.sig = "";
  state.net.loaded = false;
  state.net.open.clear();
  renderNetwork();
}

function setNetPolling(on) {
  clearInterval(state.net.timer);
  state.net.timer = null;
  if (!on) return;
  state.net.timer = setInterval(() => { if (!document.hidden) refreshTraffic(true); }, NET_POLL_MS);
}

async function clearTraffic() {
  try {
    await send("CLEAR_TRAFFIC");
    resetNetwork();
    setStatus("Cleared the captured requests for this tab.");
  } catch (e) { setStatus(e.message, true); }
}

const SEV_RANK = { high: 0, medium: 1, low: 2, info: 3 };
const worstSev = (issues) => issues.reduce((w, i) => (!w || SEV_RANK[i.severity] < SEV_RANK[w] ? i.severity : w), null);
const statusClass = (e) => (e.error ? "serr" : !e.statusCode ? "spending" : "s" + String(e.statusCode)[0]);
const statusText = (e) => (e.error ? "ERR" : e.statusCode ? String(e.statusCode) : "…");

function splitUrl(url, pageUrl) {
  try {
    const u = new URL(url);
    const same = originOf(pageUrl) === u.origin;
    return { same, host: same ? "" : u.host, path: (u.pathname + u.search) || "/" };
  } catch (_) { return { same: false, host: "", path: url }; }
}

function netMatches(e, q, view) {
  const parts = splitUrl(e.url, state.net.pageUrl);
  if (view === "issues" && !e.issues.length) return false;
  if (view === "failed" && !(e.error || e.statusCode >= 400)) return false;
  if (view === "other" && parts.same) return false;
  if (view === "body" && !e.body) return false;
  return !q || `${e.method} ${e.url} ${e.statusCode ?? ""} ${e.issues.map((i) => i.label).join(" ")}`.toLowerCase().includes(q);
}

function renderNetwork() {
  const list = $("netList");
  const all = state.net.entries;
  const withIssues = all.filter((e) => e.issues.length).length;
  $("netBadge").textContent = all.length ? String(all.length) : "";
  if (!state.net.loaded) {
    $("netSummary").textContent = "";
    const loading = emptyState("Loading requests…", "Fetching the API calls captured for this tab.");
    loading.classList.add("loading");
    list.replaceChildren(loading);
    return;
  }
  $("netSummary").textContent = all.length ? `${all.length} request${all.length === 1 ? "" : "s"}${withIssues ? `, ${withIssues} with issues` : ""}` : "";
  if (!all.length) {
    list.replaceChildren(emptyState("No API calls yet",
      "Requests made with fetch() or XMLHttpRequest show up here as the page makes them. The list starts over when the tab loads a new page.",
      ["Use the page: log in, open menus, submit forms", "Reload the tab to capture the calls it makes while loading"]));
    return;
  }
  const q = $("netSearch").value.trim().toLowerCase();
  const view = $("netView").value;
  const shown = all.filter((e) => netMatches(e, q, view));
  const notes = [];
  if (!state.net.hook) notes.push(h("p", { class: "note", text: "Response bodies aren't being recorded on this tab yet. Reload the page once to turn the recorder on." }));
  if (!shown.length) {
    list.replaceChildren(...notes, emptyState("Nothing matches", "No captured request matches this filter."));
    return;
  }
  const header = h("div", { class: "req-cols", "aria-hidden": "true" },
    h("span", { text: "Method" }), h("span", { text: "Path" }), h("span", { class: "num", text: "Status" }), h("span", { class: "num", text: "Size" }), h("span", { class: "num", text: "Time" }));
  // Newest first: the call you just triggered is at the top.
  list.replaceChildren(...notes, h("div", { class: "sheet net" }, header, shown.slice().reverse().map(requestRow)));
}

function requestRow(e) {
  const open = state.net.open.has(e.id);
  const sev = worstSev(e.issues);
  const parts = splitUrl(e.url, state.net.pageUrl);
  const row = h("div", { class: `row req${sev ? " " + sev : ""}${open ? " open" : ""}` });
  const head = h("button", {
    class: "req-head",
    "aria-expanded": String(open),
    title: e.url,
    onclick: () => {
      if (state.net.open.has(e.id)) state.net.open.delete(e.id); else state.net.open.add(e.id);
      row.replaceWith(requestRow(e));
    }
  },
  h("span", { class: "m", text: e.method }),
  h("span", { class: "p" }, parts.host ? h("span", { class: "p-host", text: parts.host }) : null, h("span", { text: parts.path })),
  h("span", { class: `st ${statusClass(e)}`, text: statusText(e) }),
  h("span", { class: "sz", text: e.size != null ? fmtBytes(e.size) : "–" }),
  h("span", { class: "tm", text: e.durationMs != null ? `${e.durationMs} ms` : "–" }));
  row.append(head);
  if (e.issues.length) row.append(h("div", { class: "req-flags" }, e.issues.map((i) => h("span", { class: `flag sev-${i.severity}`, text: i.label }))));
  if (open) row.append(requestDetail(e));
  return row;
}

function prettyBody(body) {
  if (!body.truncated && /json/i.test(body.type || "")) {
    try { return JSON.stringify(JSON.parse(body.text), null, 2); } catch (_) { /* not valid JSON */ }
  }
  return body.text;
}

function requestDetail(e) {
  const general = [
    ["URL", e.url],
    ["Status", e.error ? `Failed: ${e.error}` : e.statusCode ? `${e.statusCode}${e.fromCache ? " (from cache)" : ""}` : "Pending"],
    ["Initiator", e.initiator || "unknown"],
    ["Started", new Date(e.startedAt).toLocaleTimeString()],
    ["Duration", e.durationMs != null ? `${e.durationMs} ms` : "–"]
  ];
  if (e.redirectUrl) general.push(["Redirected to", e.redirectUrl]);
  if (e.ip) general.push(["Remote address", e.ip]);
  const headerBlock = (title, list) => h("details", { class: "req-section" },
    h("summary", {}, title, h("span", { class: "count", text: String(list.length) })),
    list.length ? kv(list.map((x) => [x.name, x.value])) : h("p", { class: "note", text: "None captured." }));
  const body = e.body
    ? [h("p", { class: "note", text: [e.body.type || "unknown type", e.body.size != null ? fmtBytes(e.body.size) : null, e.body.truncated ? "showing the first 50 KB" : null, `recorded from ${e.body.via === "xhr" ? "XMLHttpRequest" : "fetch()"}`].filter(Boolean).join(" · ") }),
      h("pre", { class: "req-pre", text: prettyBody(e.body) })]
    : [h("p", { class: "note", text: e.statusCode && !e.error ? "No body recorded. Only JSON and text responses are kept, and only on pages loaded after DOM Sentinel was installed." : "No response body." })];
  return h("div", { class: "req-body" },
    e.issues.length ? h("ul", { class: "req-issues" }, e.issues.map((i) => h("li", { class: i.severity }, h("b", { text: i.severity }), " ", i.label))) : null,
    kv(general),
    headerBlock("Request headers", e.requestHeaders),
    headerBlock("Response headers", e.responseHeaders),
    h("h3", { class: "req-h", text: "Response body" }),
    ...body,
    h("div", { class: "actions" },
      h("button", { class: "link", text: "Copy URL", onclick: () => copyText(e.url) }),
      e.body ? h("button", { class: "link", text: "Copy response", onclick: () => copyText(e.body.text) }) : null,
      e.issues.length ? h("button", { class: "link", text: "Show findings", onclick: () => { $("search").value = splitUrl(e.url, "").host || ""; switchTab("findings"); renderFindings(); } }) : null));
}

// ---------- console ----------

async function refreshLogs() {
  try {
    const r = await send("READ_CONSOLE");
    state.logs = r?.logs || [];
    if (r && !r.hook) setStatus("Console capture isn't active on this tab yet — reload the page once.", true);
    renderLogs();
  } catch (e) { setStatus(e.message, true); }
}

const LEVEL_NAMES = { postmessage: "message", "csp-violation": "CSP", "resource-error": "load fail", uncaught: "uncaught", unhandledrejection: "rejection" };

// One postMessage entry from the console hook. Page data goes through text nodes only.
function renderPm(l) {
  const p = l.pm;
  const count = l.count > 1 ? ` ×${l.count}` : "";
  if (p.kind === "listener") {
    return h("span", { class: "pm" },
      h("span", { class: "pm-head" }, h("b", { text: "listener registered" }), p.checksOrigin ? h("span", { class: "pm-tag ok", text: "checks origin" }) : h("span", { class: "pm-tag warn", text: "no origin check seen" }), count),
      h("code", { class: "pm-data", text: p.preview || "" }));
  }
  return h("span", { class: "pm" },
    h("span", { class: "pm-head" }, h("b", { text: p.origin || "(empty origin)" }), h("span", { class: `pm-tag ${p.sameOrigin ? "" : "warn"}`, text: p.sameOrigin ? "same origin" : "cross-origin" }), h("span", { class: "pm-tag", text: `from ${p.source || "other"}` }), h("span", { class: "meta", text: `${p.type || ""}${p.size ? ", " + p.size + " chars" : ""}${count}` })),
    h("code", { class: "pm-data", text: p.preview || "" }));
}

function renderLogs() {
  const level = $("logLevel").value;
  const match = (l) => !level ||
    (level === "error" && /error|uncaught|unhandled/.test(l.level)) ||
    (level === "csp" && l.level === "csp-violation") ||
    (level === "warn" && l.level === "warn") ||
    (level === "postmessage" && l.level === "postmessage") ||
    (level === "log" && /^(log|info|debug)$/.test(l.level));
  const box = $("logs");
  box.replaceChildren(...state.logs.filter(match).slice(-300).map((l) =>
    h("div", { class: `log ${l.level}`, title: new Date(l.ts).toLocaleTimeString() }, h("span", { class: "lvl", text: LEVEL_NAMES[l.level] || l.level }), l.pm ? renderPm(l) : h("span", { text: l.text }))));
  box.scrollTop = box.scrollHeight;
}

const SNIPPETS = [
  { name: "Network requests made by the page", code: `(() => {\n  const rows = performance.getEntriesByType("resource").map(e => ({ type: e.initiatorType, url: e.name, ms: Math.round(e.duration), bytes: e.transferSize }));\n  console.table(rows);\n  return rows.filter(r => /fetch|xmlhttprequest|beacon/.test(r.type)).map(r => r.url);\n})()` },
  { name: "Forms and their fields", code: `[...document.forms].map(f => ({\n  action: f.action, method: f.method,\n  fields: [...f.elements].filter(e => e.name).map(e => \`\${e.type}:\${e.name}=\${String(e.value).slice(0, 40)}\`)\n}))` },
  { name: "JS-readable cookies", code: `document.cookie ? document.cookie.split("; ").map(c => c.split("=")[0]) : "No JS-readable cookies (good: they may all be HttpOnly)"` },
  { name: "Dump localStorage / sessionStorage", code: `({ local: { ...localStorage }, session: { ...sessionStorage } })` },
  { name: "Enable disabled / read-only controls", code: `(() => {\n  const els = document.querySelectorAll("[disabled],[readonly],[aria-disabled=true]");\n  els.forEach(e => { e.disabled = false; e.removeAttribute("disabled"); e.removeAttribute("readonly"); e.removeAttribute("aria-disabled"); e.style.outline = "2px dashed #f59e0b"; });\n  return els.length + " controls enabled (orange outline)";\n})()` },
  { name: "Watch DOM-XSS sinks live (innerHTML / document.write)", code: `(() => {\n  if (window.__dtaSinks) return "already watching";\n  window.__dtaSinks = true;\n  const d = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML");\n  Object.defineProperty(Element.prototype, "innerHTML", {\n    configurable: true,\n    get() { return d.get.call(this); },\n    set(v) { if (/<|javascript:/i.test(v)) console.warn("[sink] innerHTML", this.tagName, String(v).slice(0, 200), new Error().stack.split("\\n").slice(2, 5).join(" | ")); return d.set.call(this, v); }\n  });\n  const w = document.write.bind(document);\n  document.write = (...a) => { console.warn("[sink] document.write", a.join("").slice(0, 200)); return w(...a); };\n  return "Watching. Interact with the page, then press Refresh above.";\n})()` },
  { name: "Service workers & caches", code: `(async () => ({\n  serviceWorkers: (await navigator.serviceWorker?.getRegistrations?.() || []).map(r => r.scope),\n  caches: await caches.keys()\n}))()` },
  { name: "postMessage listeners on window (DevTools panel only)", code: `(getEventListeners(window).message || []).map(l => l.listener.toString().slice(0, 600))`, devtools: true },
  { name: "Event listeners on selected element $0 (DevTools only)", code: `Object.fromEntries(Object.entries(getEventListeners($0)).map(([type, ls]) => [type, ls.map(l => l.listener.toString().slice(0, 300))]))`, devtools: true }
];

const NEEDS_CMDLINE_API = /\$0|\bgetEventListeners\(|\binspect\(|\bmonitorEvents\(|\bcopy\(|\bqueryObjects\(/;

async function runCode() {
  const code = $("code").value;
  const out = $("runOut");
  out.textContent = "Running…";
  try {
    if (IS_DEVTOOLS && NEEDS_CMDLINE_API.test(code)) {
      const result = await devtoolsEval(code);
      out.textContent = "✔ (DevTools eval)\n" + (typeof result === "string" ? result : JSON.stringify(result, null, 2));
      return;
    }
    if (!IS_DEVTOOLS && NEEDS_CMDLINE_API.test(code)) {
      out.textContent = "This code uses DevTools Command Line API ($0, getEventListeners…). Open DevTools → \"Security\" panel to run it.";
      return;
    }
    const r = await send("RUN_JS", { code });
    if (!r.ok && r.cspBlocked && IS_DEVTOOLS) {
      const result = await devtoolsEval(code);
      out.textContent = "✔ (page CSP blocks eval, used DevTools eval — promises are not awaited here)\n" + JSON.stringify(result, null, 2);
      return;
    }
    const lines = [r.ok ? "✔ Result:" : "✖ Error:", r.ok ? r.result : r.error];
    if (r.cspBlocked) lines.push("\nThe page's Content-Security-Policy blocks eval. Open DevTools (F12) → \"Security\" panel and run it there — DevTools bypasses CSP.");
    if (r.logs?.length) lines.push("\nConsole output:", ...r.logs.map((l) => `[${l.level}] ${l.text}`));
    out.textContent = lines.join("\n");
    refreshLogs();
  } catch (e) {
    out.textContent = "✖ " + e.message;
  }
}

// ---------- inspector ----------

// Evaluated in the inspected page via DevTools. Paths cross shadow roots and
// same-origin iframes with " >>> ", matching injected/page-agent.js.
const PATH_FN = `function p(el){if(!el||el.nodeType!==1)return"";const root=el.getRootNode();const uniq=e=>e.id&&root.querySelectorAll("#"+CSS.escape(e.id)).length===1;const top=root.nodeType===9?root.documentElement:null;const parts=[];let cur=el;while(cur&&cur.nodeType===1&&cur!==top&&parts.length<10){if(uniq(cur)){parts.unshift("#"+CSS.escape(cur.id));break}let s=cur.localName;const par=cur.parentElement;if(par){const sib=[...par.children].filter(c=>c.localName===cur.localName);if(sib.length>1)s+=":nth-of-type("+(sib.indexOf(cur)+1)+")"}parts.unshift(s);cur=par}const local=parts.join(" > ");if(root.nodeType===11&&root.host)return p(root.host)+" >>> "+local;if(root.nodeType===9&&root!==document&&root.defaultView&&root.defaultView.frameElement)return p(root.defaultView.frameElement)+" >>> "+local;return local}`;
const DEEP_QS = `function(sel){const parts=String(sel).split(" >>> ");let scope=document,el=null;for(let i=0;i<parts.length;i++){el=scope.querySelector(parts[i]);if(!el)return null;if(i<parts.length-1){scope=el.shadowRoot||(/^i?frame$/.test(el.localName)?el.contentDocument:null);if(!scope)return null}}return el}`;

async function readElement() {
  const selector = $("selector").value.trim();
  if (!selector) return setStatus("Enter a selector or pick an element.", true);
  try {
    const r = await send("READ_ELEMENT", { selector });
    if (IS_DEVTOOLS) {
      try {
        r.eventListeners = await devtoolsEval(`(() => { const e = (${DEEP_QS})(${JSON.stringify(selector)}); return e ? Object.fromEntries(Object.entries(getEventListeners(e)).map(([k, v]) => [k, v.length])) : null; })()`);
      } catch (_) { /* ignore */ }
    }
    $("elementOut").textContent = JSON.stringify(r, null, 2);
    setStatus(r.hiddenReason ? `Element is hidden (${r.hiddenReason}).` : "");
  } catch (e) { $("elementOut").textContent = "✖ " + e.message; }
}

async function writeElement() {
  const selector = $("selector").value.trim();
  if (!selector) return setStatus("Enter a selector first.", true);
  const operation = $("writeOp").value;
  if (operation === "remove" && !confirm("Remove this element from the page?")) return;
  try {
    const r = await send("WRITE_ELEMENT", { payload: { selector, operation, value: $("writeValue").value, attributeName: $("attrName").value.trim() } });
    $("elementOut").textContent = "✔ Applied\n" + (r.outerHTML || (r.removed ? "Element removed." : ""));
  } catch (e) { $("elementOut").textContent = "✖ " + e.message; }
}

// ---------- AI ----------

// Streams through a port to the background worker so text appears as it is
// written, with a live timer and a Stop button. Only one AI request at a time.
function startAi(kind) {
  if (state.ai) { state.ai.stop(); return; }
  if (state.tabId == null) return setStatus("No target tab.", true);
  const task = $("aiTask").value;
  if (kind === "script" && !task.trim()) { $("aiStatus").textContent = "Describe what the script should do first."; return; }

  const btn = $(kind === "script" ? "aiScript" : "aiExplain");
  const other = $(kind === "script" ? "aiExplain" : "aiScript");
  const label = btn.textContent;
  const out = $("aiOut");
  const statusEl = $("aiStatus");
  const t0 = performance.now();
  const secs = () => ((performance.now() - t0) / 1000).toFixed(1);
  let phase = "Connecting";
  let text = "";
  let firstText = null;

  const port = chrome.runtime.connect({ name: "ai" });
  const tick = setInterval(() => { statusEl.textContent = `${phase}… ${Math.floor((performance.now() - t0) / 1000)}s`; }, 250);
  btn.textContent = "Stop";
  btn.classList.add("is-running");
  other.disabled = true;
  out.textContent = "";

  let ended = false;
  const end = (msg) => {
    if (ended) return;
    ended = true;
    clearInterval(tick);
    try { port.disconnect(); } catch (_) { /* already closed */ }
    state.ai = null;
    btn.textContent = label;
    btn.classList.remove("is-running");
    other.disabled = false;
    statusEl.textContent = msg;
  };
  state.ai = { stop: () => end(`Stopped after ${secs()}s.`) };

  port.onMessage.addListener((m) => {
    if (ended) return;
    if (m.type === "status") phase = m.text;
    else if (m.type === "reset") { text = ""; out.textContent = ""; }
    else if (m.type === "text") {
      if (firstText == null) { firstText = secs(); phase = "Writing"; }
      text += m.text;
      out.textContent = text;
      out.scrollTop = out.scrollHeight;
    } else if (m.type === "done") {
      const timing = `${m.model} answered in ${secs()}s (first text after ${firstText ?? secs()}s).`;
      if (kind === "script") {
        $("code").value = m.text;
        out.textContent = "";
        end(`Script ready. ${timing}`);
        setStatus("Script ready in the Console tab. Review it before you run it.");
        switchTab("console");
      } else {
        out.textContent = m.text;
        end(timing);
      }
    } else if (m.type === "error") {
      out.textContent = "✖ " + m.error;
      end(`Failed after ${secs()}s.`);
    }
  });
  port.onDisconnect.addListener(() => end("The background worker stopped. Try again."));

  const excludeIds = (state.report?.findings || []).filter((f) => DISMISSED.has(statusOf(f))).map((f) => f.id);
  port.postMessage({ kind, tabId: state.tabId, task, excludeIds });
}

// ---------- single-page apps: route changes ----------

async function onUrlChange(url) {
  if (!url || url === state.url) return;
  const previousOrigin = originOf(state.report?.url || state.url);
  state.url = url;
  setTarget(url);
  refreshTraffic(true);
  if (!state.report || originOf(url) !== previousOrigin) {
    await loadReport(); // different site (or nothing scanned yet): start fresh
    return;
  }
  renderStale();
  scheduleRescan();
}

function isStale() {
  return Boolean(state.report && state.url && !sameRoute(state.report.url, state.url));
}

function renderStale() {
  const box = $("stale");
  if (!isStale()) { box.hidden = true; return; }
  box.hidden = false;
  $("staleText").textContent = state.autoRescan
    ? `This page moved to ${routeLabel(state.url)}. Rescanning shortly…`
    : `These results are for ${routeLabel(state.report.url)}. This page is now at ${routeLabel(state.url)}.`;
  $("staleScan").hidden = state.autoRescan;
}

// Auto-rescan only on tabs the user has already scanned, and only after the
// route has been stable for a moment (single-page apps render after navigating).
function scheduleRescan() {
  clearTimeout(state.rescanTimer);
  if (!state.autoRescan || !isStale()) return;
  renderStale();
  state.rescanTimer = setTimeout(async () => {
    if (!isStale() || document.body.classList.contains("scanning")) return;
    setStatus(`Route changed to ${routeLabel(state.url)}. Rescanning…`);
    try { await scan(); } catch (e) { setStatus(e.message, true); }
  }, 1500);
}

// ---------- settings ----------

async function loadSettings() {
  const s = await chrome.storage.local.get(["aiKeys", "geminiApiKeys", "aiModel", "activeChecks", "autoRescan"]);
  state.autoRescan = Boolean(s.autoRescan);
  $("autoRescan").checked = state.autoRescan;
  $("aiKeys").value = (s.aiKeys || s.geminiApiKeys || []).join("\n");
  $("aiModel").value = s.aiModel || "auto";
  $("activeToggle").checked = Boolean(s.activeChecks);
}

async function saveSettings() {
  const keys = $("aiKeys").value.split(/[\s,]+/).map((k) => k.trim()).filter((k) => k.length > 20);
  await chrome.storage.local.set({ aiKeys: keys, aiModel: $("aiModel").value.trim() || "auto" });
  await chrome.storage.local.remove("geminiApiKeys");
  await chrome.storage.session?.remove("modelCache").catch(() => {}); // not exposed to Firefox DevTools pages
  $("settingsStatus").textContent = `Saved ${keys.length} key(s) locally.`;
}

// ---------- rule packs ----------
// Stored in chrome.storage.local as "rulePacks": [{ id, enabled, fileName, importedAt, pack }].
// background.js runs the enabled ones on every scan. Pack text is page-independent
// but still user-supplied, so it is rendered with h()/textContent only.

const rulePacksLib = () => import("../lib/rulepacks.js");

async function loadPacks() {
  try { return (await chrome.storage.local.get("rulePacks")).rulePacks || []; } catch (_) { return []; }
}

function showPackErrors(title, errors = []) {
  const box = $("packErrors");
  box.hidden = !title;
  box.replaceChildren(...(title ? [h("p", { class: "pack-errors-title", text: title }), errors.length ? h("ul", {}, errors.map((e) => h("li", { text: e }))) : null] : []));
}

async function importPack(file) {
  if (!file) return;
  const { validatePack, PACK_LIMITS } = await rulePacksLib();
  if (file.size > PACK_LIMITS.maxPackBytes) { showPackErrors(`${file.name} was not imported.`, [`The file is ${Math.round(file.size / 1024)} KB; rule packs are limited to ${PACK_LIMITS.maxPackBytes / 1024} KB.`]); return; }
  const result = validatePack(await file.text());
  if (!result.ok) { showPackErrors(`${file.name} was not imported. Fix these problems and try again:`, result.errors); return; }
  const packs = await loadPacks();
  const existing = packs.findIndex((p) => p.pack?.name === result.pack.name);
  if (existing < 0 && packs.length >= PACK_LIMITS.maxPacks) { showPackErrors(`${file.name} was not imported.`, [`You can install up to ${PACK_LIMITS.maxPacks} rule packs. Delete one first.`]); return; }
  const entry = { id: existing >= 0 ? packs[existing].id : `pack-${Date.now().toString(36)}`, enabled: existing >= 0 ? packs[existing].enabled : true, fileName: file.name.slice(0, 120), importedAt: new Date().toISOString(), pack: result.pack };
  if (existing >= 0) packs[existing] = entry; else packs.push(entry);
  await chrome.storage.local.set({ rulePacks: packs });
  showPackErrors(null);
  $("settingsStatus").textContent = `${existing >= 0 ? "Updated" : "Imported"} rule pack "${result.pack.name}" (${result.pack.rules.length} rule${result.pack.rules.length === 1 ? "" : "s"}). It runs on the next scan.`;
  renderPacks(packs);
}

async function updatePack(id, change) {
  const packs = await loadPacks();
  const i = packs.findIndex((p) => p.id === id);
  if (i < 0) return;
  const name = packs[i].pack?.name || "pack";
  if (change === "delete") {
    if (!confirm(`Delete rule pack "${name}"?`)) return;
    packs.splice(i, 1);
    $("settingsStatus").textContent = `Deleted rule pack "${name}".`;
  } else {
    packs[i].enabled = change === "enable";
    $("settingsStatus").textContent = `Rule pack "${name}" ${packs[i].enabled ? "enabled" : "disabled"}. Scan again to update findings.`;
  }
  await chrome.storage.local.set({ rulePacks: packs });
  renderPacks(packs);
}

async function renderPacks(packs) {
  packs ||= await loadPacks();
  const list = $("packList");
  if (!packs.length) { list.replaceChildren(h("li", { class: "pack-empty note", text: "No rule packs installed. Start from examples/rule-packs/example-pack.json in the DOM Sentinel repository." })); return; }
  list.replaceChildren(...packs.map((entry) => {
    const p = entry.pack || {};
    const rules = Array.isArray(p.rules) ? p.rules : [];
    const kinds = [...new Set(rules.map((r) => r.kind))].join(", ");
    return h("li", { class: `pack${entry.enabled ? "" : " is-off"}` },
      h("div", { class: "pack-head" },
        h("label", { class: "check pack-toggle", title: entry.enabled ? "Disable this pack" : "Enable this pack" },
          h("input", { type: "checkbox", checked: entry.enabled, onchange: (e) => updatePack(entry.id, e.target.checked ? "enable" : "disable") }),
          h("span", { class: "pack-name", text: p.name || "Unnamed pack" })),
        p.version ? h("span", { class: "badge quiet", text: `v${p.version}` }) : null,
        h("button", { class: "btn quiet small pack-delete", text: "Delete", "aria-label": `Delete rule pack ${p.name || ""}`, onclick: () => updatePack(entry.id, "delete") })),
      p.description ? h("p", { class: "pack-desc", text: p.description }) : null,
      h("p", { class: "note pack-meta", text: `${rules.length} rule${rules.length === 1 ? "" : "s"}${kinds ? ` (${kinds})` : ""}${p.author ? ` · by ${p.author}` : ""} · ${entry.fileName || "imported"}${entry.importedAt ? ` · ${new Date(entry.importedAt).toLocaleDateString()}` : ""}` }));
  }));
}

// ---------- export ----------

function toMarkdown(r) {
  const active = activeFindings();
  const dismissed = r.findings.filter((f) => DISMISSED.has(statusOf(f)));
  const counts = countsOf(active);
  const reviewed = r.findings.filter((f) => statusOf(f)).length;
  const lines = [
    `# Security scan: ${r.title || r.url}`, "",
    `- URL: ${r.url}`,
    `- Scanned: ${r.scannedAt}`,
    `- Open findings: ${SEVS.map((s) => `${counts[s]} ${s}`).join(", ")}`,
    `- Reviewed: ${reviewed} of ${r.findings.length}${dismissed.length ? ` (${dismissed.length} dismissed, listed at the end)` : ""}`,
    state.diff && !state.diff.first ? `- Since ${state.diff.baselineAt}: ${state.diff.newFps.size} new, ${state.diff.fixed.length} fixed, ${state.diff.unchanged} unchanged` : "- Changes: first scan of this page",
    ""
  ];
  const item = (f) => {
    const st = statusOf(f);
    lines.push(`### ${f.title}`, `*${f.category}*${isNew(f) ? " · **New**" : ""}${st ? ` · **${TRIAGE[st].label}**` : ""}`, "", f.description, "");
    if (f.evidence) lines.push("```", f.evidence, "```", "");
    if (f.recommendation) lines.push(`**Recommendation:** ${f.recommendation}`, "");
  };
  for (const s of SEVS) {
    const fs = active.filter((f) => f.severity === s);
    if (!fs.length) continue;
    lines.push(`## ${s.toUpperCase()} (${fs.length})`, "");
    fs.forEach(item);
  }
  if (dismissed.length) {
    lines.push(`## Dismissed (${dismissed.length})`, "");
    for (const f of dismissed) lines.push(`- **${TRIAGE[statusOf(f)].label}** · ${f.severity} · ${f.title}`);
    lines.push("");
  }
  if (state.diff?.fixed?.length) {
    lines.push(`## Fixed since last scan (${state.diff.fixed.length})`, "");
    for (const i of state.diff.fixed) lines.push(`- ${i.severity} · ${i.title} (${i.category})`);
    lines.push("");
  }
  return lines.join("\n");
}

function exportReport(kind) {
  const r = state.report;
  if (!r) return setStatus("Scan first.", true);
  const host = new URL(r.url).hostname.replace(/[^a-z0-9.-]/gi, "_");
  const stamp = r.scannedAt.slice(0, 19).replace(/[:T]/g, "-");
  if (kind === "md") download(`scan-${host}-${stamp}.md`, toMarkdown(r), "text/markdown");
  else if (kind === "html" || kind === "pdf") {
    if (!globalThis.DomSentinelReport) return setStatus("The HTML report builder didn't load. Reload the panel.", true);
    let version = "";
    try { version = chrome.runtime.getManifest().version; } catch (_) { /* not available */ }
    const html = globalThis.DomSentinelReport.buildHtmlReport(r, {
      statusOf, isNew, labels: TRIAGE, dismissed: [...DISMISSED], diff: state.diff, version
    });
    if (kind === "html") download(`scan-${host}-${stamp}.html`, html, "text/html");
    else return openPdfExport(html, `scan-${host}-${stamp}`);
  } else if (kind === "sarif") {
    if (!globalThis.DomSentinelSarif) return setStatus("The SARIF builder didn't load. Reload the panel.", true);
    let version = "";
    try { version = chrome.runtime.getManifest().version; } catch (_) { /* not available */ }
    const sarif = globalThis.DomSentinelSarif.buildSarif(r, { fingerprint, statusOf, isNew, diff: state.diff, version });
    download(`scan-${host}-${stamp}.sarif`, JSON.stringify(sarif, null, 2), "application/sarif+json");
  } else {
    const d = state.diff;
    const withReviews = {
      ...r,
      findings: r.findings.map((f) => ({ ...f, review: statusOf(f), isNew: isNew(f) })),
      changes: d && !d.first ? { comparedWith: d.baselineAt, new: d.newFps.size, fixed: d.fixed, unchanged: d.unchanged } : null
    };
    download(`scan-${host}-${stamp}.json`, JSON.stringify(withReviews, null, 2), "application/json");
  }
}

// PDF export: hand the HTML report to ui/print.html in a new tab, which opens the
// print dialog ("Save as PDF"). storage.session keeps it in memory only, under a
// one-time key the print page deletes as soon as it reads it. The file name
// (without .pdf) becomes the page title, which browsers suggest as the PDF name.
async function openPdfExport(html, filename) {
  const key = `pdf-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  try {
    await chrome.storage.session.set({ [key]: { html, filename } });
    const url = chrome.runtime.getURL(`ui/print.html#${key}`);
    if (chrome.tabs?.create) await chrome.tabs.create({ url });
    else if (!window.open(url, "_blank")) throw new Error("the browser blocked the new tab");
    setStatus("Opened the report for printing. Choose \"Save as PDF\" in the print dialog.");
  } catch (e) {
    chrome.storage.session?.remove(key).catch(() => {});
    setStatus(`Couldn't open the PDF export: ${e?.message || e}. Export .html and print it instead.`, true);
  }
}

// ---------- tabs & wiring ----------

function switchTab(name) {
  for (const b of $("tabs").children) {
    const on = b.dataset.tab === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1;
  }
  for (const s of document.querySelectorAll(".tab")) s.classList.toggle("active", s.id === "tab-" + name);
  if (name === "console") refreshLogs();
  if (name === "network") refreshTraffic();
  setNetPolling(name === "network" && $("netLive").checked);
}

const activeTab = () => document.querySelector(".tab.active")?.id.slice(4);

function wire() {
  $("tabs").addEventListener("click", (e) => { const b = e.target.closest("button[data-tab]"); if (b) switchTab(b.dataset.tab); });
  // Arrow keys / Home / End move between tabs (WAI-ARIA tabs pattern).
  $("tabs").addEventListener("keydown", (e) => {
    const tabs = [...$("tabs").querySelectorAll("button[data-tab]")];
    const i = tabs.indexOf(document.activeElement);
    if (i < 0) return;
    const next = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (next == null) return;
    e.preventDefault();
    const b = tabs[(next + tabs.length) % tabs.length];
    b.focus();
    switchTab(b.dataset.tab);
  });
  $("scanBtn").addEventListener("click", () => busy($("scanBtn"), scan));
  $("activeToggle").addEventListener("change", () => chrome.storage.local.set({ activeChecks: $("activeToggle").checked }));
  $("search").addEventListener("input", renderFindings);
  $("triageView").addEventListener("change", (e) => { state.view = e.target.value; renderFindings(); });
  $("clearTriage").addEventListener("click", clearSiteTriage);
  $("clearHistory").addEventListener("click", clearSiteHistory);
  $("importPack").addEventListener("click", () => $("packFile").click());
  $("packFile").addEventListener("change", (e) => { const f = e.target.files[0]; e.target.value = ""; importPack(f).catch((err) => showPackErrors("Could not import the rule pack.", [err.message])); });
  $("exportMd").addEventListener("click", () => exportReport("md"));
  $("exportHtml").addEventListener("click", () => exportReport("html"));
  $("exportPdf").addEventListener("click", () => exportReport("pdf"));
  $("exportJson").addEventListener("click", () => exportReport("json"));
  $("exportSarif").addEventListener("click", () => exportReport("sarif"));

  $("onlyInteresting").addEventListener("change", renderHidden);
  $("revealInteresting").addEventListener("click", () => reveal(true, true));
  $("revealAll").addEventListener("click", () => reveal(true, false));
  $("restoreHidden").addEventListener("click", () => reveal(false));

  $("netSearch").addEventListener("input", renderNetwork);
  $("netView").addEventListener("change", renderNetwork);
  $("refreshNet").addEventListener("click", () => busy($("refreshNet"), () => { state.net.sig = ""; return refreshTraffic(); }));
  $("clearNet").addEventListener("click", clearTraffic);
  $("netLive").addEventListener("change", (e) => setNetPolling(e.target.checked && activeTab() === "network"));

  $("logLevel").addEventListener("change", renderLogs);
  $("refreshLogs").addEventListener("click", refreshLogs);
  for (const [i, s] of SNIPPETS.entries()) {
    if (s.devtools && !IS_DEVTOOLS) continue;
    $("snippets").append(h("option", { value: String(i), text: s.name }));
  }
  $("snippets").addEventListener("change", (e) => { const s = SNIPPETS[e.target.value]; if (s) $("code").value = s.code; e.target.value = ""; });
  $("runCode").addEventListener("click", () => busy($("runCode"), runCode));
  $("code").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runCode(); } });
  $("runHint").textContent = IS_DEVTOOLS ? "Ctrl+Enter · $0 and getEventListeners() work here" : "Ctrl+Enter · runs in the page context";

  // A pick can arrive directly (runtime message) or relayed by the background over
  // a "picker" port (Firefox DevTools panels get no content-script messages).
  let pickPort = null;
  let lastPickId = null;
  const onPicked = (msg, tabId) => {
    if (tabId !== state.tabId || (msg.id && msg.id === lastPickId)) return;
    lastPickId = msg.id;
    pickPort?.disconnect();
    pickPort = null;
    $("selector").value = msg.selector;
    switchTab("inspector");
    readElement();
    setStatus("Picked " + msg.selector);
  };
  $("pickBtn").addEventListener("click", async () => {
    pickPort?.disconnect();
    pickPort = chrome.runtime.connect({ name: "picker" });
    pickPort.onMessage.addListener((m) => { if (m?.type === "DTA_PICKED") onPicked(m, m.tabId); });
    pickPort.onDisconnect.addListener(() => { pickPort = null; });
    const port = pickPort;
    setTimeout(() => { if (pickPort === port) { port.disconnect(); pickPort = null; } }, 120_000); // picker cancelled with Esc
    try { await send("START_PICKER"); setStatus("Click an element on the page (Esc to cancel)."); } catch (e) { setStatus(e.message, true); }
  });
  $("useSelected").addEventListener("click", async () => {
    try {
      const sel = await devtoolsEval(`(${PATH_FN})($0)`);
      if (!sel) return setStatus("Select an element in the Elements panel first.", true);
      $("selector").value = sel;
      readElement();
    } catch (e) { setStatus(e.message, true); }
  });
  $("readBtn").addEventListener("click", readElement);
  $("highlightBtn").addEventListener("click", () => highlight($("selector").value.trim()));
  $("revealInElements").addEventListener("click", () => showInElements($("selector").value.trim()));
  $("writeBtn").addEventListener("click", writeElement);

  $("aiExplain").addEventListener("click", () => startAi("explain"));
  $("aiScript").addEventListener("click", () => startAi("script"));
  $("aiTask").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); startAi("script"); } });
  $("saveSettings").addEventListener("click", saveSettings);
  $("testAi").addEventListener("click", () => busy($("testAi"), async () => {
    $("settingsStatus").textContent = "Testing…";
    try {
      await saveSettings();
      const r = await send("AI_TEST");
      $("settingsStatus").textContent = `✔ Working — model ${r.model} replied "${r.text.slice(0, 30)}".`;
    } catch (e) { $("settingsStatus").textContent = "✖ " + e.message; }
  }));

  // Element picked on the page.
  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (msg?.type === "DTA_PICKED") onPicked(msg, sender.tab?.id);
  });

  // Follow tab changes / navigations.
  // The background worker reports every address change, including single-page-app
  // route changes (history.pushState, #/hash routes) that never reload the page.
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "DTA_URL" && msg.tabId === state.tabId) onUrlChange(msg.url);
  });
  if (IS_DEVTOOLS) {
    chrome.devtools.network.onNavigated.addListener((url) => onUrlChange(url));
  } else {
    chrome.tabs.onActivated.addListener(({ windowId }) => { if (windowId === state.windowId) resolveTarget(); });
  }
  $("autoRescan").addEventListener("change", (e) => {
    state.autoRescan = e.target.checked;
    chrome.storage.local.set({ autoRescan: state.autoRescan });
    if (state.autoRescan) scheduleRescan();
  });
  $("staleScan").addEventListener("click", () => busy($("scanBtn"), scan));
}

async function init() {
  document.body.classList.toggle("devtools", IS_DEVTOOLS);
  if (IS_DEVTOOLS && chrome.devtools.panels?.themeName) {
    document.documentElement.dataset.theme = chrome.devtools.panels.themeName === "dark" ? "dark" : "light";
  }
  $("mode").textContent = IS_DEVTOOLS ? "in DevTools" : "";
  try { $("version").textContent = "v" + chrome.runtime.getManifest().version; } catch (_) { /* not available */ }
  if (!IS_DEVTOOLS) {
    try { state.windowId = (await chrome.windows.getCurrent()).id; } catch (_) { /* ignore */ }
  }
  wire();
  await loadSettings();
  renderPacks();
  await resolveTarget();
}

init().catch((e) => setStatus("Init error: " + e.message, true));
