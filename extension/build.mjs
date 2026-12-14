// SPDX-License-Identifier: GPL-3.0-or-later
// Bundles the extension into dist/ (one build for Chromium and Firefox).
import { build } from "esbuild";
import { copyFile, mkdir } from "node:fs/promises";

await mkdir("dist/icons", { recursive: true });
const common = { bundle: true, target: "es2022", legalComments: "inline" };
// The background script is a module; content and popup scripts are classic.
await build({ ...common, entryPoints: ["src/background.ts"], format: "esm", outfile: "dist/background.js" });
await build({ ...common, entryPoints: ["src/content.ts"], format: "iife", outfile: "dist/content.js" });
await build({ ...common, entryPoints: ["src/popup.ts"], format: "iife", outfile: "dist/popup.js" });
const icons = [16, 32, 48, 128].map((n) => `icons/icon-${n}.png`);
for (const f of ["manifest.json", "src/popup.html", ...icons]) {
  await copyFile(f, `dist/${f.replace("src/", "")}`);
}
console.log("built dist/");
