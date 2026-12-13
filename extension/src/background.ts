// SPDX-License-Identifier: GPL-3.0-or-later
//
// Phase 0 stub. Phase 2 adds: content scripts on allow-listed origins only,
// the origin taken from `sender.origin` (never from the content script), and
// `runtime.sendNativeMessage("nutus-native-host", ...)`.

import browser from "webextension-polyfill";

/** Name of the native messaging host installed by `nutus setup-browser`. */
export const NATIVE_HOST = "nutus-native-host";

browser.runtime.onInstalled.addListener(() => {
  console.info("nutus extension installed; TOTP autofill arrives in Phase 2");
});
