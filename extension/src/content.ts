// SPDX-License-Identifier: GPL-3.0-or-later
//
// Runs only on allow-listed, granted origins. Finds the one-time-code field,
// asks the background script for a code (the background takes the origin
// from the browser) and fills it. It never submits the form.

import browser from "webextension-polyfill";
import type { FillReply, FillRequest } from "./protocol";

/** Known OTP fields per origin; `autocomplete="one-time-code"` everywhere. */
const SELECTORS: Record<string, string[]> = {
  "https://login.microsoftonline.com": ['input[name="otc"]', "#idTxtBx_SAOTCC_OTC"],
  "https://login.live.com": ['input[name="otc"]', "#idTxtBx_SAOTCC_OTC"],
  "https://github.com": ["#app_totp", 'input[name="app_otp"]'],
  "https://gitlab.com": ["#user_otp_attempt"],
  "https://accounts.google.com": ['input[name="totpPin"]'],
};
const FALLBACK = 'input[autocomplete="one-time-code"]';

const tried = new WeakSet<HTMLInputElement>();

function visible(el: HTMLElement): boolean {
  const r = el.getBoundingClientRect();
  return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== "hidden";
}

function findField(): HTMLInputElement | undefined {
  const sels = [...(SELECTORS[location.origin] ?? []), FALLBACK];
  for (const s of sels) {
    for (const el of document.querySelectorAll<HTMLInputElement>(s)) {
      if (!tried.has(el) && !el.disabled && !el.readOnly && el.value === "" && visible(el)) return el;
    }
  }
  return undefined;
}

/** Sets the value so that frameworks (React, Knockout) notice it. */
function setValue(el: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter) setter.call(el, value);
  else el.value = value;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

/** A small note next to the field, removed after a while. */
function note(el: HTMLInputElement, text: string, buttons: { label: string; onClick: () => void }[] = []): void {
  const box = document.createElement("div");
  box.setAttribute("data-nutus", "");
  box.style.cssText =
    "position:absolute;z-index:2147483647;background:#1f2937;color:#fff;font:13px system-ui,sans-serif;" +
    "padding:6px 10px;border-radius:6px;box-shadow:0 2px 8px rgba(0,0,0,.3);max-width:320px";
  box.textContent = `nutus: ${text}`;
  for (const b of buttons) {
    const btn = document.createElement("button");
    btn.textContent = b.label;
    btn.style.cssText = "margin:4px 4px 0 0;font:inherit;cursor:pointer";
    btn.addEventListener("click", () => {
      box.remove();
      b.onClick();
    });
    box.append(document.createElement("br"), btn);
  }
  const r = el.getBoundingClientRect();
  box.style.left = `${r.left + window.scrollX}px`;
  box.style.top = `${r.bottom + window.scrollY + 4}px`;
  document.body.append(box);
  if (buttons.length === 0) setTimeout(() => box.remove(), 6000);
}

async function fill(el: HTMLInputElement, account?: string): Promise<void> {
  const req: FillRequest = { type: "fill", ...(account ? { account } : {}) };
  const r = (await browser.runtime.sendMessage(req)) as FillReply | undefined;
  if (!r) return;
  if (r.ok && r.code) {
    if (el.value === "") setValue(el, r.code);
    return;
  }
  if (r.accounts && r.accounts.length > 1) {
    note(
      el,
      "which account?",
      r.accounts.map((a) => ({ label: a.label, onClick: () => void fill(el, a.id) })),
    );
    return;
  }
  note(el, r.error ?? "no code");
}

function scan(): void {
  const el = findField();
  if (!el) return;
  tried.add(el);
  void fill(el);
}

let pending = false;
new MutationObserver(() => {
  if (pending) return;
  pending = true;
  setTimeout(() => {
    pending = false;
    scan();
  }, 200);
}).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["style", "class", "hidden"] });
scan();
