// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.spike

import android.content.Context
import dev.nutus.core.coreVersion
import dev.nutus.core.vectors.VectorReplay

/** Runs protocol/vectors/ (bundled as debug assets) through the bindings. */
object VectorSpike {
    fun run(context: Context, report: (String, String) -> Unit) {
        report("vectors.core_version", coreVersion())
        var ok = true
        for (file in VectorReplay.FILES) {
            try {
                val json = context.assets.open(file).bufferedReader().use { it.readText() }
                val r = VectorReplay.run(file, json)
                report("vectors.$file", "pass vectors=${r.vectors} kotlin_checks=${r.checks} rust_vectors=${r.rustVectors}")
            } catch (t: Throwable) {
                ok = false
                report("vectors.$file", "FAIL ${t.javaClass.simpleName}: ${t.message}")
            }
        }
        report("vectors.all", if (ok) "pass" else "FAIL")
    }
}
