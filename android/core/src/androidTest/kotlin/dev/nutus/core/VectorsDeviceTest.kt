// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.nutus.core.vectors.VectorReplay
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** Vectors through the bindings on the device (arm64-v8a build of nutus-ffi). */
@RunWith(AndroidJUnit4::class)
class VectorsDeviceTest {
    @Test
    fun allVectorsPassThroughBindings() {
        val assets = InstrumentationRegistry.getInstrumentation().context.assets
        val results = VectorReplay.runAll { name -> assets.open(name).bufferedReader().use { it.readText() } }
        assertEquals(VectorReplay.FILES, results.map { it.file })
        results.forEach { Log.i("NutusVectors", "${it.file}: ${it.vectors} vectors, ${it.checks} checks") }
    }
}
