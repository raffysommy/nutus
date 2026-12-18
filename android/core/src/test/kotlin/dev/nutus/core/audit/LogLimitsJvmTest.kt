// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.audit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LogLimitsJvmTest {
    @Test
    fun cleanCapsAndStripsControlCharacters() {
        assertEquals("ab", LogLimits.clean("a\nb"))
        val long = LogLimits.clean("x".repeat(65_000))
        assertEquals(LogLimits.MAX_FIELD, long.length)
        assertTrue(long.endsWith("…"))
        assertEquals("https://github.com", LogLimits.clean("https://github.com"))
    }

    @Test
    fun aFloodOfRefusalsDoesNotEvictWhatWasGiven() {
        val given = (1..20).map { "given $it" }
        val refusals = (1..2_000).map { "refused ${"x".repeat(200)}" }
        // Given entries first (oldest), then the flood.
        val (kept, dropped) = LogLimits.trim(given + refusals, 50_000) { it.startsWith("refused") }
        assertEquals(given, kept.filter { it.startsWith("given") })
        assertTrue(kept.sumOf { it.length + 1 } <= 50_000)
        assertEquals(given.size + refusals.size - kept.size, dropped)
    }

    @Test
    fun withoutRefusalsTheOldestGoFirst() {
        val lines = (1..100).map { "given $it" }
        val (kept, dropped) = LogLimits.trim(lines, 100) { false }
        assertEquals(lines.takeLast(kept.size), kept)
        assertEquals(100 - kept.size, dropped)
        assertTrue(kept.isNotEmpty())
    }
}
