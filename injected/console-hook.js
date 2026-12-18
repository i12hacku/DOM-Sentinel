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
      clearBodies() { bodies.length = 0; bodyChars = 0; }
    },
    enumerable: false
  });
})();
