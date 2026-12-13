// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.spike

import android.content.Context

/** Release builds carry no deterministic test hooks. */
object VectorSpike {
    fun run(@Suppress("UNUSED_PARAMETER") context: Context, report: (String, String) -> Unit) {
        report("vectors.all", "skipped (release build)")
    }
}
