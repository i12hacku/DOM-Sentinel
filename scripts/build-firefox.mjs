// Builds the Firefox (MV3) package into dist/firefox/: the same extension files
// as the Chrome build plus a manifest derived from manifest.json (which is left
// untouched). Node only, no dependencies.
// Run with: npm run build:firefox   (FIREFOX_ADDON_ID=... to override the gecko id)
import { readFileSync, writeFileSync, rmSync, mkdirSync, cpSync, existsSync } from "node:fs";
import { join } from "node:path";
import { firefoxManifest, validateFirefoxManifest, firefoxReferencedFiles } from "./firefox-manifest.mjs";

const root = new URL("..", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const out = join(root, "dist", "firefox");

// Same set the CI zips for Chrome.
const COPY = ["background.js", "lib", "injected", "ui", "devtools", "icons", "LICENSE"];

const chrome = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));
const manifest = firefoxManifest(chrome, process.env.FIREFOX_ADDON_ID ? { geckoId: process.env.FIREFOX_ADDON_ID } : {});

const problems = validateFirefoxManifest(manifest);
if (problems.length) {
  console.error(problems.map((p) => "  FAIL " + p).join("\n"));
  process.exit(1);
}

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
for (const item of COPY) {
  const src = join(root, item);
  if (!existsSync(src)) continue;
  cpSync(src, join(out, item), { recursive: true, filter: (p) => !/(\.DS_Store|Thumbs\.db|\.ps1)$/.test(p) });
}
writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");

const missing = firefoxReferencedFiles(manifest).filter((f) => !existsSync(join(out, f)));
if (missing.length) {
  console.error(missing.map((f) => "  FAIL dist/firefox is missing " + f).join("\n"));
  process.exit(1);
}
console.log(`Built dist/firefox (version ${manifest.version}, Firefox ${manifest.browser_specific_settings.gecko.strict_min_version}+, id ${manifest.browser_specific_settings.gecko.id}).`);
