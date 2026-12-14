// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.service

import android.content.Context
import dev.nutus.core.unlockWindowSecs

/** User settings (not secret): kill switch and unlock window. */
class NutusSettings(context: Context) {
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    /** Kill switch: every request asks the user. */
    var paused: Boolean
        get() = prefs.getBoolean("paused", false)
        set(v) = prefs.edit().putBoolean("paused", v).apply()

    /** "Only if the phone was unlocked in the last N minutes" for automatic TOTP. */
    var unlockWindowSecs: Long
        get() = prefs.getLong("unlock_window", unlockWindowSecs().toLong())
        set(v) = prefs.edit().putLong("unlock_window", v).apply()
}
