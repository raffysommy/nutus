// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.push

import android.content.Context
import dev.nutus.core.proto.PushAddress

/** The F-Droid build: no Google code; the phone is woken through UnifiedPush only. */
object PushFlavor {
    /** Whether this build can be woken without a UnifiedPush distributor. */
    const val BUILT_IN = false

    fun start(context: Context) {}

    /** The address reported to laptops besides the UnifiedPush endpoint: none here. */
    fun address(context: Context): PushAddress? = null
}
