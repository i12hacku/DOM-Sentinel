// Runs in the page's MAIN world at document_start so it sees errors and logs
// from the very first script. Stores a capped ring buffer on window.__DTA_HOOK__.
// It also records JSON/text response bodies of fetch() and XMLHttpRequest calls
// (size-capped) for the Network tab. The wrappers never change what the page
// sees: fetch returns the original promise, responses are read from a clone,
// and XHR methods are called with the original `this` and arguments.
(() => {
  if (window.__DTA_HOOK__) return;

  const MAX = 500;
  const logs = [];
  let seq = 0;

  const toText = (v) => {
    try {
      if (typeof v === "string") return v;
      if (v instanceof Error) return v.stack || String(v);
      if (v instanceof Element) return `<${v.localName}${v.id ? "#" + v.id : ""}>`;
      const s = JSON.stringify(v);
      return s === undefined ? String(v) : s;
    } catch (_) {
      try { return String(v); } catch (_) { return "[unserializable]"; }
    }
  };

  const push = (level, args, extra) => {
    try {
      seq += 1;
      logs.push({ seq, ts: Date.now(), level, text: args.map(toText).join(" ").slice(0, 4000), ...extra });
      if (logs.length > MAX) logs.splice(0, logs.length - MAX);
    } catch (_) { /* never break the page */ }
  };

  for (const level of ["log", "info", "warn", "error", "debug"]) {
    const original = console[level];
    if (typeof original !== "function") continue;
    console[level] = function (...args) {
      push(level, args);
      return original.apply(this, args);
    };
  }

  window.addEventListener("error", (e) => {
    const t = e.target;
    if (t && t !== window && t.tagName) {
      push("resource-error", [`Failed to load <${t.tagName.toLowerCase()}> ${t.src || t.href || ""}`]);
    } else {
      push("uncaught", [e.message, `${e.filename || "?"}:${e.lineno || 0}:${e.colno || 0}`]);
    }
  }, true);

  window.addEventListener("unhandledrejection", (e) => push("unhandledrejection", [e.reason]));

  window.addEventListener("securitypolicyviolation", (e) => {
    push("csp-violation", [`'${e.violatedDirective}' blocked ${e.blockedURI || "inline code"}`], {
      directive: e.violatedDirective,
      blocked: e.blockedURI,
      source: `${e.sourceFile || ""}:${e.lineNumber || 0}`
    });
  }, true);

  // ---------- postMessage monitor ----------
  // Records incoming message events and message-listener registrations as level
  // "postmessage". Read-only: events are never modified or stopped.

  const PM_MAX = 200;        // most postmessage entries kept in the buffer
  const PREVIEW = 400;       // characters of message data kept
  let pmListeners = 0;
  let pmReceived = 0;

  // Same idea as mask() in lib/rules.js: keep only the ends of a secret.
  const maskValue = (s) => (s.length <= 12 ? s.slice(0, 3) + "…" : `${s.slice(0, 6)}…${s.slice(-4)} (${s.length} chars)`);
  const SECRET_RES = [
    /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
    /\bAIza[0-9A-Za-z_-]{35}\b/g,
    /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g,
    /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{20,}/g,
    /\b[sr]k_(live|test)_[0-9a-zA-Z]{20,}\b/g,
    /\bsk-(ant-|proj-)?[A-Za-z0-9_-]{30,}\b/g,
    /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
    /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*/g,
    /\b[Bb]earer\s+[A-Za-z0-9._~+/-]{16,}=*/g
  ];
  const CRED_KV = /(["']?[A-Za-z0-9_]*(?:api[_-]?key|apikey|secret|passw(?:or)?d|token|client[_-]?secret|private[_-]?key|session)[A-Za-z0-9_]*["']?\s*[:=]\s*["'`]?)([^"'`\s,}&]{6,})/gi;
  const maskSecrets = (s) => {
    let out = String(s);
    for (const re of SECRET_RES) out = out.replace(re, (m) => maskValue(m));
    return out.replace(CRED_KV, (_, key, val) => key + (val.includes("…") ? val : maskValue(val)));
  };

  const previewData = (d) => {
    try {
      if (typeof d === "string") return { type: "string", size: d.length, text: d.slice(0, PREVIEW * 4) };
      if (d === null || d === undefined || typeof d !== "object") return { type: typeof d, size: 0, text: String(d) };
      if (d instanceof ArrayBuffer) return { type: "ArrayBuffer", size: d.byteLength, text: `[ArrayBuffer ${d.byteLength} bytes]` };
      if (ArrayBuffer.isView(d)) return { type: d.constructor.name, size: d.byteLength, text: `[${d.constructor.name} ${d.byteLength} bytes]` };
      if (typeof Blob !== "undefined" && d instanceof Blob) return { type: "Blob", size: d.size, text: `[Blob ${d.type || ""} ${d.size} bytes]` };
      const json = JSON.stringify(d);
      return { type: Array.isArray(d) ? "array" : "object", size: json ? json.length : 0, text: json === undefined ? String(d) : json.slice(0, PREVIEW * 4) };
    } catch (_) {
      return { type: "object", size: 0, text: "[unserializable]" };
    }
  };

  const sourceKind = (src) => {
    try {
      if (!src) return "other";
      if (src === window) return "self";
      if (window.parent !== window && src === window.parent) return "parent";
      if (window.opener && src === window.opener) return "opener";
      for (let i = 0; i < window.frames.length; i++) if (window.frames[i] === src) return "iframe";
    } catch (_) { /* cross-origin edge cases */ }
    return "other";
  };

  const pushPm = (text, extra) => {
    try {
      const last = logs[logs.length - 1];
      // Collapse identical consecutive messages (chatty widgets) into one entry.
      if (last && last.level === "postmessage" && last.text === text) { last.count = (last.count || 1) + 1; last.ts = Date.now(); return; }
      push("postmessage", [text], extra);
      let pm = 0;
      for (const l of logs) if (l.level === "postmessage") pm += 1;
      if (pm > PM_MAX) logs.splice(logs.findIndex((l) => l.level === "postmessage"), 1);
    } catch (_) { /* never break the page */ }
  };

  const origAdd = window.addEventListener;

  origAdd.call(window, "message", (e) => {
    try {
      pmReceived += 1;
      const origin = String(e.origin || "(empty origin)");
      const source = sourceKind(e.source);
      const d = previewData(e.data);
      let preview = maskSecrets(d.text);
      if (preview.length > PREVIEW) preview = preview.slice(0, PREVIEW) + "…";
      pushPm(`message from ${origin} (${source}): ${preview}`, {
        pm: { kind: "message", origin, source, type: d.type, size: d.size, preview, sameOrigin: origin === location.origin }
      });
    } catch (_) { /* never break the page */ }
  }, true);

  const isMessageType = (t) => { try { return String(t).toLowerCase() === "message"; } catch (_) { return false; } };
  const handlerPreview = (fn) => {
    try {
      const f = typeof fn === "function" ? fn : fn && typeof fn.handleEvent === "function" ? fn.handleEvent : null;
      if (!f) return "(no handler)";
      return maskSecrets(Function.prototype.toString.call(f).replace(/\s+/g, " ")).slice(0, 200);
    } catch (_) { return "(unreadable handler)"; }
  };

  // Wraps window.addEventListener only (not other targets), so page behaviour is
  // unchanged: the original is always called with the same arguments.
  const wrappedAdd = function addEventListener(type, listener, options) {
    if (isMessageType(type) && listener) {
      try {
        pmListeners += 1;
        const preview = handlerPreview(listener);
        const checksOrigin = /\.origin\b/.test(preview);
        pushPm(`message listener #${pmListeners} registered: ${preview}`, { pm: { kind: "listener", preview, checksOrigin } });
      } catch (_) { /* never break the page */ }
    }
    return origAdd.apply(this == null ? window : this, arguments);
  };
  try {
    Object.defineProperty(wrappedAdd, "toString", { value: () => Function.prototype.toString.call(origAdd), configurable: true });
    Object.defineProperty(window, "addEventListener", { value: wrappedAdd, writable: true, configurable: true, enumerable: false });
  } catch (_) { /* leave the page's addEventListener alone */ }

  // ---------- response bodies ----------

  const BODY_MAX = 50000;       // characters kept per body
  const BODY_TOTAL = 2000000;   // characters kept across all bodies
  const BODY_COUNT = 300;
  const TEXTUAL = /json|text\/|xml|javascript|graphql|x-www-form-urlencoded/i;
  const bodies = [];
  let bodyChars = 0;
  let bodySeq = 0;

  const absUrl = (u) => { try { return new URL(u, location.href).href; } catch (_) { return String(u); } };

  const recordBody = (rec) => {
    try {
      bodySeq += 1;
      bodies.push({ seq: bodySeq, ts: Date.now(), ...rec });
      bodyChars += rec.text.length;
      while (bodies.length && (bodyChars > BODY_TOTAL || bodies.length > BODY_COUNT)) bodyChars -= bodies.shift().text.length;
    } catch (_) { /* never break the page */ }
  };

  // Reads at most BODY_MAX characters from a cloned Response, then cancels the clone.
  const readClone = async (res, meta) => {
    const type = res.headers.get("content-type") || "";
    if (!TEXTUAL.test(type) || /event-stream/i.test(type) || !res.body) return; // skip binary and never-ending streams
    const declared = Number(res.headers.get("content-length")) || null;
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let text = "", size = 0, truncated = false;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      text += decoder.decode(value, { stream: true });
      if (text.length > BODY_MAX) { truncated = true; reader.cancel().catch(() => {}); break; }
    }
    if (!truncated) text += decoder.decode();
    recordBody({ kind: "fetch", method: meta.method, url: res.url || meta.url, status: res.status, type, size: truncated ? (declared || size) : size, truncated, text: text.slice(0, BODY_MAX) });
  };

  const nativeFetch = window.fetch;
  if (typeof nativeFetch === "function") {
    const fetch = function (input, init) {
      const promise = nativeFetch.apply(this, arguments);
      try {
        const isReq = typeof Request === "function" && input instanceof Request;
        const meta = {
          method: String((init && init.method) || (isReq ? input.method : "GET")).toUpperCase(),
          url: absUrl(isReq ? input.url : input)
        };
        promise.then((res) => {
          try { if (res && res.type !== "opaque" && res.type !== "opaqueredirect") readClone(res.clone(), meta).catch(() => {}); } catch (_) { /* body already used */ }
        }, () => { /* the page handles its own errors */ });
      } catch (_) { /* never break the page */ }
      return promise;
    };
    try { Object.defineProperty(fetch, "name", { value: "fetch" }); } catch (_) { /* ignore */ }
    window.fetch = fetch;
  }

  const XHR = window.XMLHttpRequest;
  if (typeof XHR === "function" && XHR.prototype) {
    const xhrMeta = new WeakMap();
    const nativeOpen = XHR.prototype.open;
    const nativeSend = XHR.prototype.send;
    const onLoadEnd = function () {
      try {
        const meta = xhrMeta.get(this);
        if (!meta || !this.status) return;
        const type = this.getResponseHeader("content-type") || "";
        if (!TEXTUAL.test(type)) return;
        let text;
        if (this.responseType === "" || this.responseType === "text") text = this.responseText;
        else if (this.responseType === "json") text = JSON.stringify(this.response);
        else return;
        if (typeof text !== "string") return;
        recordBody({ kind: "xhr", method: meta.method, url: this.responseURL || meta.url, status: this.status, type, size: text.length, truncated: text.length > BODY_MAX, text: text.slice(0, BODY_MAX) });
      } catch (_) { /* never break the page */ }
    };
    XHR.prototype.open = function (method, url) {
      try { xhrMeta.set(this, { method: String(method).toUpperCase(), url: absUrl(url) }); } catch (_) { /* ignore */ }
      return nativeOpen.apply(this, arguments);
    };
    XHR.prototype.send = function () {
      try {
        const meta = xhrMeta.get(this);
        if (meta && !meta.listening) { meta.listening = true; this.addEventListener("loadend", onLoadEnd); }
      } catch (_) { /* ignore */ }
      return nativeSend.apply(this, arguments);
    };
  }

  Object.defineProperty(window, "__DTA_HOOK__", {
    value: {
      logs,
      bodies,
      get seq() { return seq; },
      get pmListeners() { return pmListeners; },
      get pmReceived() { return pmReceived; },
      clearBodies() { bodies.length = 0; bodyChars = 0; }
    },
    enumerable: false
  });
})();
