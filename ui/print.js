// PDF export page. The panel stores a finished HTML report (ui/report.js) in
// storage.session under a one-time key, opens print.html#<key>, and this page
// shows the report and opens the print dialog, where "Save as PDF" writes the file.
// The document title becomes the browser's suggested PDF file name.
//
// The report is built with every page-derived string escaped and contains no
// scripts. It is parsed with DOMParser (which never runs scripts), and as a
// second guard any <script>, inline handler or javascript: URL is dropped
// before the nodes are moved into this page. The extension's own CSP also
// blocks inline script here.

(async () => {
  const $ = (id) => document.getElementById(id);
  const fail = (msg) => {
    const p = document.createElement("p");
    p.className = "ds-print-error";
    p.textContent = msg;
    $("dsReport").replaceChildren(p);
    $("dsPrint").disabled = true;
  };

  $("dsClose").addEventListener("click", () => window.close());
  $("dsPrint").addEventListener("click", () => window.print());

  const key = decodeURIComponent(location.hash.slice(1));
  if (!/^pdf-[a-z0-9-]+$/i.test(key)) return fail("No report to print. Use the .pdf button in DOM Sentinel.");

  let item;
  try {
    const got = await chrome.storage.session.get(key);
    item = got[key];
    await chrome.storage.session.remove(key);
  } catch (e) {
    return fail("Could not read the report: " + (e?.message || e));
  }
  if (!item?.html) return fail("This report is no longer available. Export it again from DOM Sentinel.");

  const doc = new DOMParser().parseFromString(item.html, "text/html");
  for (const el of doc.querySelectorAll("script, iframe, object, embed, link, meta, base")) el.remove();
  for (const el of doc.querySelectorAll("*")) {
    for (const a of [...el.attributes]) {
      if (/^on/i.test(a.name) || /^\s*javascript:/i.test(a.value)) el.removeAttribute(a.name);
    }
  }

  for (const style of doc.head.querySelectorAll("style")) document.head.append(document.adoptNode(style));
  $("dsReport").replaceChildren(...[...doc.body.childNodes].map((n) => document.adoptNode(n)));
  document.title = item.filename || doc.title || "DOM Sentinel report";

  // Let layout and fonts settle so the print preview isn't blank.
  await new Promise((r) => requestAnimationFrame(() => setTimeout(r, 150)));
  window.print();
})();
