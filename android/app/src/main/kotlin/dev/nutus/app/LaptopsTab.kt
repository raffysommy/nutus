// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.nutus.app.service.UiState
import dev.nutus.app.ui.Section
import dev.nutus.app.ui.Tile
import dev.nutus.core.link.PairedLaptop
import java.text.DateFormat
import java.util.Date

@Composable
fun LaptopsTab(s: UiState, onForget: (PairedLaptop) -> Unit, onAway: () -> Unit) {
    Text(
        stringResource(R.string.laptops_explain),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    if (s.laptops.isEmpty()) {
        Tile {
            Text(stringResource(R.string.laptops_none), style = MaterialTheme.typography.titleSmall)
            Text(stringResource(R.string.laptops_none_text), style = MaterialTheme.typography.bodyMedium)
        }
    }
    for (l in s.laptops) LaptopCard(s, l, onForget)

    if (s.laptops.isNotEmpty()) {
        val missing = s.laptops.any { it.idHex !in s.pushEndpoints }
        Section(stringResource(R.string.away_title), stringResource(R.string.away_explain)) {
            if (missing) {
                Button(onClick = onAway, enabled = s.running) { Text(stringResource(R.string.away_set_up)) }
            } else {
                Text(stringResource(R.string.away_all_ready), style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun LaptopCard(s: UiState, l: PairedLaptop, onForget: (PairedLaptop) -> Unit) {
    var details by remember { mutableStateOf(false) }
    Tile {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(l.name, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            if (s.connectedLaptop == l.name) {
                AssistChip(onClick = {}, label = { Text(stringResource(R.string.laptop_connected)) })
            }
        }
        Text(
            stringResource(R.string.paired_on, DateFormat.getDateInstance().format(Date(l.created * 1000))),
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(
            stringResource(
                when {
                    l.idHex in s.pushEndpoints -> R.string.away_ready
                    s.pushReady -> R.string.away_pending
                    else -> R.string.away_off
                },
            ),
            style = MaterialTheme.typography.bodySmall,
        )
        if (details) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(stringResource(R.string.key_fingerprint), style = MaterialTheme.typography.labelMedium)
                Text(l.fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                Text(stringResource(R.string.away_server, l.ntfy), style = MaterialTheme.typography.bodySmall)
            }
        }
        Row {
            TextButton(onClick = { details = !details }) {
                Text(stringResource(if (details) R.string.less else R.string.details))
            }
            TextButton(onClick = { onForget(l) }) { Text(stringResource(R.string.forget)) }
        }
    }
}
