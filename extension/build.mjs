// SPDX-License-Identifier: GPL-3.0-or-later
// Bundles the extension into dist/ (one build for Chromium and Firefox).
import { build } from "esbuild";
import { copyFile, mkdir } from "node:fs/promises";

await mkdir("dist", { recursive: true });
await build({
  entryPoints: ["src/background.ts"],
  bundle: true,
  format: "esm",
  target: "es2022",
  outfile: "dist/background.js",
  legalComments: "inline",
});
await copyFile("manifest.json", "dist/manifest.json");
console.log("built dist/");
