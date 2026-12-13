// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.spike

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Phase 0 device spike: reports what this phone's Keystore supports and runs
 * the protocol vectors through the Rust bindings. Every line also goes to
 * logcat as `SPIKE key=value` under the tag `NutusSpike`.
 */
class SpikeActivity : ComponentActivity() {
    private val lines = mutableStateListOf<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                LazyColumn(Modifier.fillMaxSize().padding(12.dp)) {
                    items(lines) { Text(it, fontFamily = FontFamily.Monospace, fontSize = 12.sp) }
                }
            }
        }
        if (savedInstanceState == null) {
            Thread({ runAll() }, "spike").start()
        }
    }

    private fun report(key: String, value: String) {
        val line = "$key=$value"
        Log.i(TAG, "SPIKE $line")
        runOnUiThread { lines += line }
    }

    private fun runAll() {
        report("spike.start", "nutus device spike v3")
        KeystoreSpike(this, ::report).runAll()
        VectorSpike.run(this, ::report)
        report("spike.done", "true")
    }

    companion object {
        const val TAG = "NutusSpike"
    }
}
