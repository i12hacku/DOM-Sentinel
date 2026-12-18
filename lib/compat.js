// Small Chrome/Firefox compatibility shims for the background script. Everything
// is feature-detected: on Chrome each helper does exactly what the code did
// before, so the Chrome build's behaviour and permissions are unchanged.

export const IS_GECKO = typeof chrome !== "undefined" && chrome.runtime?.getURL?.("").startsWith("moz-extension:");

// webRequest extraInfoSpec: Chrome needs "extraHeaders" to see Cookie /
// Set-Cookie / Referer; Firefox has no such option and rejects the listener if
// it is passed (it exposes those headers without it).
const HAS_EXTRA_HEADERS = Boolean(
  chrome.webRequest?.OnHeadersReceivedOptions?.EXTRA_HEADERS ||
  chrome.webRequest?.OnBeforeSendHeadersOptions?.EXTRA_HEADERS
);
export const extraInfo = (...spec) => (HAS_EXTRA_HEADERS ? [...spec, "extraHeaders"] : spec);

// Chrome reports the initiating origin as `initiator`; Firefox reports the
// initiating document URL as `originUrl`.
export function initiatorOf(d) {
  if (d.initiator) return d.initiator;
  try { return d.originUrl ? new URL(d.originUrl).origin : null; } catch (_) { return null; }
}
export const isExtensionUrl = (u) => /^(chrome|moz)-extension:/.test(u || "");

// Clicking the toolbar button opens the panel.
// Chrome: a persisted side panel setting (called from onInstalled/onStartup).
export function openSidePanelOnActionClick() {
  chrome.sidePanel?.setPanelBehavior?.({ openPanelOnActionClick: true }).catch(() => {});
}
// Firefox: no side panel API; toggle the sidebar from the click handler
// (sidebarAction.toggle must run synchronously inside a user action). Called at
// top level so the listener is registered every time the event page wakes.
// No-op on Chrome.
export function bindActionToSidebar() {
  if (chrome.sidePanel) return;
  const sidebar = globalThis.browser?.sidebarAction || chrome.sidebarAction;
  if (sidebar?.toggle && chrome.action?.onClicked) chrome.action.onClicked.addListener(() => { sidebar.toggle(); });
}
