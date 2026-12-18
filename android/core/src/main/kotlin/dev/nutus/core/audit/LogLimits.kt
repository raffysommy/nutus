// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.audit

/**
 * Limits for the activity log. Laptops choose some of what is logged
 * (origins, sites, reasons), so a laptop must not be able to fill the log
 * with refused requests and push out the record of what was given.
 */
object LogLimits {
    /** Longest string kept from a laptop. */
    const val MAX_FIELD = 256

    /** Drops control characters and caps the length. */
    fun clean(s: String): String {
        val c = s.filterNot { it.isISOControl() }
        return if (c.length <= MAX_FIELD) c else c.take(MAX_FIELD - 1) + "…"
    }

    /**
     * Brings `lines` (oldest first) down to `target` bytes: refusals first,
     * oldest first, then the oldest of the rest. Returns what is kept and
     * how many lines were dropped.
     */
    fun trim(lines: List<String>, target: Long, refused: (String) -> Boolean): Pair<List<String>, Int> {
        val bytes = { l: String -> l.toByteArray().size + 1L }
        val kept = lines.toMutableList()
        var size = kept.sumOf(bytes)
        var dropped = 0
        val it = kept.iterator()
        while (size > target && it.hasNext()) {
            val l = it.next()
            if (refused(l)) {
                it.remove()
                size -= bytes(l)
                dropped++
            }
        }
        while (size > target && kept.isNotEmpty()) {
            size -= bytes(kept.removeAt(0))
            dropped++
        }
        return kept to dropped
    }
}
