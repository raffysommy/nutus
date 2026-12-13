// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.debug

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import dev.nutus.app.service.Nutus

/**
 * Debug builds only: starts pairing from a pairing code's text, for
 * end-to-end tests without the camera:
 * `adb shell am broadcast -n dev.nutus.app/.debug.DebugPairReceiver --es qr 'NUTUS1:…'`
 * (or `--ez accept true|false` to answer the confirmation).
 */
class DebugPairReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val service = Nutus.service ?: run { Log.w(TAG, "service not running"); return }
        intent.getStringExtra("qr")?.let {
            Log.i(TAG, "pairing code from adb (${it.length} chars)")
            service.pairWithCode(it)
        }
        if (intent.hasExtra("accept")) service.decide(intent.getBooleanExtra("accept", false))
    }

    private companion object {
        const val TAG = "NutusDebug"
    }
}
