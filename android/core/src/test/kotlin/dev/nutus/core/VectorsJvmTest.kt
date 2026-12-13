// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core

import dev.nutus.core.vectors.VectorReplay
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Vectors through the bindings on the JVM, against the host build of nutus-ffi. */
class VectorsJvmTest {
    private val dir = File(System.getProperty("nutus.vectors.dir") ?: "../../protocol/vectors")

    @Test
    fun allVectorsPassThroughBindings() {
        val results = VectorReplay.runAll { File(dir, it).readText() }
        assertEquals(VectorReplay.FILES, results.map { it.file })
        results.forEach {
            println("${it.file}: ${it.vectors} vectors, ${it.checks} checks")
            assertTrue(it.checks > 0)
        }
    }
}
