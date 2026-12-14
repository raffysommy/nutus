// SPDX-License-Identifier: GPL-3.0-or-later
//
// The only part of the extension that talks to the native host. Content
// scripts run only on origins that are on a phone account's allow-list and
// granted by the user; the origin of a fill request is taken from the
// browser's sender information, never from the message.

import browser, { type Runtime } from "webextension-polyfill";
import {
  type Account,
  type FillReply,
  type FillRequest,
  type HostResponse,
  NATIVE_HOST,
  type Overview,
  type PopupRequest,
  pattern,
} from "./protocol";

const SCRIPT_ID = "nutus-otp";

async function host(msg: object): Promise<HostResponse> {
  try {
    return (await browser.runtime.sendNativeMessage(NATIVE_HOST, msg)) as HostResponse;
  } catch (e) {
    return { ok: false, error: `nutus is not reachable (${String(e)}); run \`nutus setup-browser\`` };
  }
}

/** Allow-listed origins, from the phone or, when it is away, the last copy. */
async function allowListed(): Promise<{ accounts: Account[]; fresh: boolean; error?: string }> {
  const r = await host({ cmd: "totp-accounts" });
  if (r.ok && r.accounts) {
    await browser.storage.local.set({ accounts: r.accounts });
    return { accounts: r.accounts, fresh: true };
  }
  const saved = (await browser.storage.local.get("accounts")).accounts as Account[] | undefined;
  return { accounts: saved ?? [], fresh: false, error: r.error };
}

async function granted(origins: string[]): Promise<string[]> {
  const out: string[] = [];
  for (const o of origins) {
    if (await browser.permissions.contains({ origins: [pattern(o)] })) out.push(o);
  }
  return out;
}

/** Registers the content script on allow-listed origins the user granted. */
async function sync(accounts?: Account[]): Promise<void> {
  const list = accounts ?? (await allowListed()).accounts;
  const origins = [...new Set(list.flatMap((a) => a.origins))];
  const matches = (await granted(origins)).map(pattern);
  const existing = await browser.scripting.getRegisteredContentScripts({ ids: [SCRIPT_ID] });
  if (existing.length > 0) await browser.scripting.unregisterContentScripts({ ids: [SCRIPT_ID] });
  if (matches.length === 0) return;
  await browser.scripting.registerContentScripts([
    { id: SCRIPT_ID, matches, js: ["content.js"], runAt: "document_idle", allFrames: false, persistAcrossSessions: true },
  ]);
}

/** The sender's origin as the browser reports it (Firefox lacks `origin`). */
function senderOrigin(sender: Runtime.MessageSender): string | undefined {
  const o = (sender as { origin?: string }).origin;
  if (o && o !== "null") return o;
  try {
    return sender.url ? new URL(sender.url).origin : undefined;
  } catch {
    return undefined;
  }
}

async function fill(req: FillRequest, sender: Runtime.MessageSender): Promise<FillReply> {
  const origin = senderOrigin(sender);
  if (sender.id !== browser.runtime.id || !sender.tab || sender.frameId !== 0 || !origin) {
    return { ok: false, error: "not from a page this extension serves" };
  }
  if (!origin.startsWith("https://") || !(await browser.permissions.contains({ origins: [pattern(origin)] }))) {
    return { ok: false, error: "site not enabled" };
  }
  const r = await host({ cmd: "totp", origin, ...(req.account ? { account: req.account } : {}) });
  if (r.ok && r.code) return { ok: true, code: r.code, valid_for: r.valid_for };
  return {
    ok: false,
    error: r.error ?? "no code",
    accounts: r.accounts?.map((a) => ({ id: a.id, label: a.label })),
  };
}

async function overview(): Promise<Overview> {
  const status = await host({ cmd: "status" });
  const { accounts, error } = await allowListed();
  const origins = [...new Set(accounts.flatMap((a) => a.origins))];
  const have = await granted(origins);
  return {
    ok: status.ok,
    error: status.ok ? error : status.error,
    connected: status.status?.connected ?? false,
    phone: status.status?.phone,
    accounts,
    missing: origins.filter((o) => !have.includes(o)),
  };
}

browser.runtime.onMessage.addListener((msg: unknown, sender: Runtime.MessageSender) => {
  const m = msg as FillRequest | PopupRequest;
  // Popup messages come from the extension's own page, never from a tab.
  const fromPopup = sender.id === browser.runtime.id && !sender.tab;
  switch (m?.type) {
    case "fill":
      return fill(m, sender);
    case "overview":
      return fromPopup ? overview() : undefined;
    case "sync":
      return fromPopup ? sync().then(() => ({ ok: true })) : undefined;
    default:
      return undefined;
  }
});

browser.permissions.onAdded.addListener(() => void sync());
browser.permissions.onRemoved.addListener(() => void sync());
browser.runtime.onInstalled.addListener(() => void sync());
browser.runtime.onStartup.addListener(() => void sync());
