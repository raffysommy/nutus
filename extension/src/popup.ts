// SPDX-License-Identifier: GPL-3.0-or-later
//
// Shows the link state and the phone's TOTP accounts, and asks the browser
// for access to the allow-listed sites (a permission request must come from
// a click, hence here and not in the background).

import browser from "webextension-polyfill";
import { type Overview, pattern } from "./protocol";

const $ = (id: string): HTMLElement => document.getElementById(id) as HTMLElement;

function list(items: string[]): HTMLUListElement {
  const ul = document.createElement("ul");
  for (const i of items) {
    const li = document.createElement("li");
    li.textContent = i;
    ul.append(li);
  }
  return ul;
}

async function render(): Promise<void> {
  const o = (await browser.runtime.sendMessage({ type: "overview" })) as Overview;
  $("status").textContent = o.connected
    ? `Connected to ${o.phone ?? "your phone"}`
    : o.error ?? "Phone not connected";
  const acc = $("accounts");
  acc.replaceChildren();
  if (o.accounts.length > 0) {
    acc.append("Accounts:", list(o.accounts.map((a) => `${a.label} — ${a.origins.join(", ")}`)));
  } else {
    acc.append("No TOTP accounts on the phone yet (add one in the nutus app).");
  }
  const miss = $("missing");
  miss.replaceChildren();
  if (o.missing.length > 0) {
    const btn = document.createElement("button");
    btn.textContent = `Allow nutus on ${o.missing.length} site${o.missing.length > 1 ? "s" : ""}`;
    btn.addEventListener("click", async () => {
      const ok = await browser.permissions.request({ origins: o.missing.map(pattern) });
      if (ok) await browser.runtime.sendMessage({ type: "sync" });
      await render();
    });
    miss.append("Not yet allowed:", list(o.missing), btn);
  }
}

void render();
