// Unit tests for the Firefox build: manifest derivation (scripts/firefox-manifest.mjs)
// and the runtime shims in lib/compat.js. Run with: npm test
import { test, describe, afterEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { firefoxManifest, validateFirefoxManifest, firefoxReferencedFiles, FIREFOX_MIN_VERSION } from "../../scripts/firefox-manifest.mjs";

const chromeManifest = JSON.parse(readFileSync(new URL("../../manifest.json", import.meta.url), "utf8"));

describe("firefox manifest", () => {
  const ff = firefoxManifest(chromeManifest);

  test("passes structural validation", () => {
    assert.deepEqual(validateFirefoxManifest(ff), []);
  });

  test("uses an event-page module background instead of a service worker", () => {
    assert.deepEqual(ff.background, { scripts: [chromeManifest.background.service_worker], type: "module" });
  });

  test("replaces side_panel with sidebar_action and drops sidePanel permission", () => {
    assert.equal(ff.side_panel, undefined);
    assert.equal(ff.sidebar_action.default_panel, chromeManifest.side_panel.default_path);
    assert.ok(!ff.permissions.includes("sidePanel"));
    assert.deepEqual(ff.permissions, chromeManifest.permissions.filter((p) => p !== "sidePanel"));
    assert.deepEqual(ff.host_permissions, chromeManifest.host_permissions);
  });

  test("declares gecko id and a min version with MAIN-world content scripts", () => {
    assert.match(ff.browser_specific_settings.gecko.id, /@/);
    assert.equal(ff.browser_specific_settings.gecko.strict_min_version, FIREFOX_MIN_VERSION);
    assert.ok(parseFloat(FIREFOX_MIN_VERSION) >= 128);
    assert.equal(ff.minimum_chrome_version, undefined);
    assert.deepEqual(ff.content_scripts, chromeManifest.content_scripts);
  });

  test("keeps version, devtools page and icons; lists every referenced file", () => {
    assert.equal(ff.version, chromeManifest.version);
    assert.equal(ff.devtools_page, chromeManifest.devtools_page);
    const files = firefoxReferencedFiles(ff);
    for (const f of ["background.js", "ui/panel.html", "devtools/devtools.html", "injected/console-hook.js"]) assert.ok(files.includes(f), f);
  });

  test("does not mutate the Chrome manifest", () => {
    const before = JSON.stringify(chromeManifest);
    firefoxManifest(chromeManifest, { geckoId: "x@y" }).permissions.push("zzz");
    assert.equal(JSON.stringify(chromeManifest), before);
  });

  test("validator flags Chrome-only keys and bad ids", () => {
    const bad = { ...ff, side_panel: {}, background: { service_worker: "b.js" }, browser_specific_settings: { gecko: { id: "nope", strict_min_version: "115.0" } } };
    const problems = validateFirefoxManifest(bad).join("\n");
    assert.match(problems, /side_panel/);
    assert.match(problems, /service_worker/);
    assert.match(problems, /gecko id/);
    assert.match(problems, /strict_min_version/);
  });
});

describe("lib/compat.js", () => {
  // Fresh module per test, with fake globals that stay set until the test ends.
  afterEach(() => { delete globalThis.chrome; delete globalThis.browser; });
  async function load(fakeChrome, fakeBrowser) {
    globalThis.chrome = fakeChrome;
    if (fakeBrowser) globalThis.browser = fakeBrowser; else delete globalThis.browser;
    return import(`../../lib/compat.js?${Math.random()}`);
  }
  const chromeLike = () => {
    const calls = [];
    return {
      calls,
      runtime: { getURL: (p) => "chrome-extension://abc/" + p },
      webRequest: { OnHeadersReceivedOptions: { EXTRA_HEADERS: "extraHeaders" } },
      sidePanel: { setPanelBehavior: (o) => { calls.push(o); return Promise.resolve(); } },
      action: { onClicked: { addListener: () => calls.push("onClicked") } }
    };
  };
  const firefoxLike = () => {
    const calls = [];
    return {
      calls,
      runtime: { getURL: (p) => "moz-extension://abc/" + p },
      webRequest: { OnHeadersReceivedOptions: { RESPONSE_HEADERS: "responseHeaders" } },
      action: { onClicked: { addListener: (fn) => calls.push(fn) } }
    };
  };

  test("Chrome: keeps extraHeaders and the side panel behaviour", async () => {
    const c = chromeLike();
    const m = await load(c);
    assert.equal(m.IS_GECKO, false);
    assert.deepEqual(m.extraInfo("responseHeaders"), ["responseHeaders", "extraHeaders"]);
    m.openSidePanelOnActionClick();
    m.bindActionToSidebar();
    assert.deepEqual(c.calls, [{ openPanelOnActionClick: true }]); // no onClicked listener on Chrome
  });

  test("Firefox: drops extraHeaders and toggles the sidebar from the action", async () => {
    const f = firefoxLike();
    let toggled = 0;
    const m = await load(f, { sidebarAction: { toggle: () => { toggled++; } } });
    assert.equal(m.IS_GECKO, true);
    assert.deepEqual(m.extraInfo("requestHeaders"), ["requestHeaders"]);
    m.openSidePanelOnActionClick(); // no sidePanel: must not throw
    m.bindActionToSidebar();
    assert.equal(f.calls.length, 1);
    f.calls[0]();
    assert.equal(toggled, 1);
  });

  test("initiatorOf / isExtensionUrl handle both browsers", async () => {
    const m = await load(firefoxLike());
    assert.equal(m.initiatorOf({ initiator: "https://a.test" }), "https://a.test");
    assert.equal(m.initiatorOf({ originUrl: "https://b.test/page?x=1" }), "https://b.test");
    assert.equal(m.initiatorOf({}), null);
    assert.equal(m.initiatorOf({ originUrl: "not a url" }), null);
    assert.ok(m.isExtensionUrl("moz-extension://abc"));
    assert.ok(m.isExtensionUrl("chrome-extension://abc"));
    assert.ok(!m.isExtensionUrl("https://a.test"));
    assert.ok(!m.isExtensionUrl(null));
  });
});
