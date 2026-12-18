// Derives the Firefox (MV3) manifest from the Chrome manifest.json, which stays
// the single source of truth and is never modified. Pure function, no I/O, so
// both the build (scripts/build-firefox.mjs) and the check script can use it.

// Firefox 128 is the first release with content scripts and
// scripting.executeScript in `world: "MAIN"` (console-hook.js needs it at
// document_start). It also covers storage.session (115), Array#findLast (104),
// module background scripts and host permissions granted at install (127).
export const FIREFOX_MIN_VERSION = "128.0";
export const DEFAULT_GECKO_ID = "dom-sentinel@i12hacku";

// Chrome-only permissions with no Firefox equivalent (the side panel becomes
// sidebar_action, which needs no permission).
const CHROME_ONLY_PERMISSIONS = new Set(["sidePanel"]);
// Chrome-only top-level keys that Firefox ignores with a warning.
const CHROME_ONLY_KEYS = new Set(["minimum_chrome_version", "side_panel", "background"]);

export function firefoxManifest(chrome, { geckoId = DEFAULT_GECKO_ID } = {}) {
  const out = {};
  for (const [key, value] of Object.entries(chrome)) {
    if (CHROME_ONLY_KEYS.has(key)) continue;
    out[key] = structuredClone(value);
    if (key === "permissions") out.permissions = value.filter((p) => !CHROME_ONLY_PERMISSIONS.has(p));
  }

  // Firefox MV3 has no service workers for extensions: run the same module as an
  // event page (non-persistent background script).
  if (chrome.background?.service_worker) {
    out.background = { scripts: [chrome.background.service_worker] };
    if (chrome.background.type) out.background.type = chrome.background.type;
  }

  // Chrome side panel -> Firefox sidebar. The action button toggles it (see
  // lib/compat.js), so don't open it on install.
  if (chrome.side_panel?.default_path) {
    out.sidebar_action = {
      default_panel: chrome.side_panel.default_path,
      default_title: "DOM Sentinel",
      ...(chrome.action?.default_icon ? { default_icon: structuredClone(chrome.action.default_icon) } : {}),
      open_at_install: false
    };
  }

  out.browser_specific_settings = {
    gecko: { id: geckoId, strict_min_version: FIREFOX_MIN_VERSION }
  };
  return out;
}

// Structural checks for a generated Firefox manifest. Returns a list of problems.
export function validateFirefoxManifest(m) {
  const problems = [];
  const gecko = m.browser_specific_settings?.gecko;
  if (m.manifest_version !== 3) problems.push("manifest_version must be 3");
  if (m.background?.service_worker) problems.push("background.service_worker is not supported by Firefox");
  if (!Array.isArray(m.background?.scripts) || !m.background.scripts.length) problems.push("background.scripts must list the background script");
  if (m.side_panel) problems.push("side_panel is Chrome-only (use sidebar_action)");
  if (m.minimum_chrome_version) problems.push("minimum_chrome_version is Chrome-only");
  if ((m.permissions || []).some((p) => CHROME_ONLY_PERMISSIONS.has(p))) problems.push("permissions contain Chrome-only entries");
  if (!gecko?.id || !/^([A-Za-z0-9._-]*@[A-Za-z0-9._-]+|\{[0-9a-fA-F-]{36}\})$/.test(gecko.id)) problems.push(`gecko id "${gecko?.id}" is not email-like or a {GUID}`);
  const min = parseFloat(gecko?.strict_min_version);
  if (!(min >= parseFloat(FIREFOX_MIN_VERSION))) problems.push(`strict_min_version must be >= ${FIREFOX_MIN_VERSION}`);
  if ((m.content_scripts || []).some((c) => c.world === "MAIN") && !(min >= 128)) problems.push('content_scripts world "MAIN" needs Firefox 128+');
  if (!m.sidebar_action?.default_panel) problems.push("sidebar_action.default_panel is missing");
  return problems;
}

// Every file the Firefox manifest points at, relative to the extension root.
export function firefoxReferencedFiles(m) {
  return [
    ...(m.background?.scripts || []),
    m.sidebar_action?.default_panel,
    ...Object.values(m.sidebar_action?.default_icon || {}),
    m.devtools_page,
    ...Object.values(m.icons || {}),
    ...Object.values(m.action?.default_icon || {}),
    ...(m.content_scripts || []).flatMap((c) => [...(c.js || []), ...(c.css || [])])
  ].filter(Boolean);
}
