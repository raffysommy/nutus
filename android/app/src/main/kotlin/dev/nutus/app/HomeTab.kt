// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app

import android.app.KeyguardManager
import android.text.format.DateUtils
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.nutus.app.service.Nutus
import dev.nutus.app.service.UiState
import dev.nutus.app.ui.Section
import dev.nutus.app.ui.Tile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** What the Home tab needs from the activity for first-time setup. */
class Setup(
    val permissionsOk: Boolean,
    val batteryOk: Boolean,
    val onPermissions: () -> Unit,
    val onBattery: () -> Unit,
    val onPair: () -> Unit,
    val onKeys: () -> Unit,
    val statusNotificationOn: Boolean,
    val onHideStatusNotification: () -> Unit,
    val onExport: () -> Unit,
)

@Composable
fun HomeTab(s: UiState, setup: Setup) {
    StatusCard(s, setup.permissionsOk)

    val context = LocalContext.current
    if (!context.getSystemService(KeyguardManager::class.java).isDeviceSecure) {
        Tile {
            Text(stringResource(R.string.no_screen_lock_title), style = MaterialTheme.typography.titleSmall)
            Text(stringResource(R.string.no_screen_lock_text), style = MaterialTheme.typography.bodySmall)
        }
    }

    val hasSecrets = s.sshKeys.isNotEmpty() || s.totpAccounts.isNotEmpty()
    val steps = listOf(setup.permissionsOk, setup.batteryOk, s.laptops.isNotEmpty(), hasSecrets)
    if (!steps.all { it }) {
        Section(stringResource(R.string.setup_title)) {
            Step(1, setup.permissionsOk, R.string.setup_permissions, R.string.setup_permissions_text, R.string.grant, true, setup.onPermissions)
            Step(2, setup.batteryOk, R.string.setup_battery, R.string.setup_battery_text, R.string.allow, setup.permissionsOk, setup.onBattery)
            Step(3, s.laptops.isNotEmpty(), R.string.setup_pair, R.string.setup_pair_text, R.string.pair_laptop, setup.permissionsOk && s.running, setup.onPair)
            Step(4, hasSecrets, R.string.setup_keys, R.string.setup_keys_text, R.string.setup_keys_button, s.running, setup.onKeys)
        }
    }

    Tile {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.paused), style = MaterialTheme.typography.titleSmall)
                Text(stringResource(R.string.paused_text), style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.width(12.dp))
            Switch(checked = s.paused, onCheckedChange = { Nutus.service?.setPaused(it) }, enabled = s.running)
        }
    }

    if (setup.statusNotificationOn && s.running) {
        Tile {
            Text(stringResource(R.string.status_notification_title), style = MaterialTheme.typography.titleSmall)
            Text(stringResource(R.string.status_notification_text), style = MaterialTheme.typography.bodySmall)
            TextButton(onClick = setup.onHideStatusNotification) { Text(stringResource(R.string.status_notification_hide)) }
        }
    }

    Activity(s, setup.onExport)
}

@Composable
private fun StatusCard(s: UiState, permissionsOk: Boolean) {
    val (title, text, good) = when {
        !permissionsOk || !s.running -> Triple(R.string.status_stopped, R.string.status_stopped_text, false)
        s.connectedLaptop != null -> Triple(R.string.status_connected, R.string.status_connected_text, true)
        s.laptops.isEmpty() -> Triple(R.string.status_unpaired, R.string.status_unpaired_text, false)
        else -> Triple(R.string.status_waiting, R.string.status_waiting_text, true)
    }
    val connected = s.connectedLaptop != null
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = if (connected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
        ),
    ) {
        Row(Modifier.padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier.size(48.dp).background(
                    if (good) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                    CircleShape,
                ),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    painterResource(if (connected) R.drawable.ic_tab_laptops else R.drawable.ic_tab_home),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onPrimary,
                )
            }
            Spacer(Modifier.width(16.dp))
            Column {
                Text(
                    stringResource(title, s.connectedLaptop ?: ""),
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(stringResource(text), style = MaterialTheme.typography.bodyMedium)
                s.lastPing?.takeIf { connected }?.let {
                    Text(
                        stringResource(R.string.last_ping, DateUtils.getRelativeTimeSpanString(it).toString()),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
        if (!s.keystoreBacked) {
            Text(
                stringResource(R.string.software_identity),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(start = 20.dp, end = 20.dp, bottom = 16.dp),
            )
        }
    }
}

@Composable
private fun Step(n: Int, done: Boolean, title: Int, text: Int, button: Int, enabled: Boolean, onClick: () -> Unit) {
    Tile {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                Modifier.size(32.dp).background(
                    if (done) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceVariant,
                    CircleShape,
                ),
                contentAlignment = Alignment.Center,
            ) {
                if (done) {
                    Icon(painterResource(R.drawable.ic_check), null, tint = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.size(20.dp))
                } else {
                    Text("$n", style = MaterialTheme.typography.titleSmall)
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(stringResource(title), style = MaterialTheme.typography.titleSmall)
                if (!done) Text(stringResource(text), style = MaterialTheme.typography.bodySmall)
            }
        }
        if (!done) {
            Button(onClick = onClick, enabled = enabled, modifier = Modifier.padding(start = 44.dp)) {
                Text(stringResource(button))
            }
        }
    }
}

/** The audit log, in words: what each laptop asked for and what happened. */
@Composable
private fun Activity(s: UiState, onExport: () -> Unit) {
    // Reload whenever something changes (a request ends with a state update).
    val entries by produceState(emptyList<JSONObject>(), s.lastPing, s.sshKeys, s.totpAccounts, s.running) {
        value = withContext(Dispatchers.IO) { Nutus.service?.recentActivity(20) ?: emptyList() }
    }
    Section(stringResource(R.string.activity_title), stringResource(R.string.activity_text)) {
        if (entries.isEmpty()) {
            Text(stringResource(R.string.activity_none), style = MaterialTheme.typography.bodyMedium)
            return@Section
        }
        Tile {
            entries.forEachIndexed { i, e ->
                if (i > 0) HorizontalDivider(Modifier.padding(vertical = 6.dp))
                ActivityRow(e)
            }
        }
        TextButton(onClick = onExport) { Text(stringResource(R.string.activity_export)) }
    }
}

@Composable
private fun ActivityRow(e: JSONObject) {
    val op = e.optString("op")
    val what = when (op) {
        "ssh" -> stringResource(R.string.activity_ssh, e.optString("key"))
        "git" -> when (e.optString("namespace")) {
            "openpgp" -> stringResource(R.string.activity_pgp, e.optString("key"))
            "pkcs11" -> stringResource(R.string.activity_pkcs11, e.optString("key"))
            else -> stringResource(R.string.activity_git, e.optString("key"))
        }
        "totp" -> stringResource(R.string.activity_totp, e.optString("account"))
        "import" -> stringResource(R.string.activity_import, e.optString("key"))
        "rotate" -> stringResource(R.string.activity_rotate, e.optString("key"))
        "pair" -> stringResource(R.string.activity_pair)
        "trimmed" -> pluralStringResource(R.plurals.activity_trimmed, e.optInt("dropped"), e.optInt("dropped"))
        "fido" -> when (e.optString("kind")) {
            "register" -> stringResource(R.string.activity_fido_register, e.optString("site"))
            "select" -> stringResource(R.string.activity_fido_select)
            else -> stringResource(R.string.activity_fido_sign_in, e.optString("site"))
        }
        else -> op
    }
    val outcome = e.optString("outcome")
    val ok = outcome == "approved" || outcome == "automatic"
    val outcomeText = stringResource(
        when (outcome) {
            "automatic" -> R.string.outcome_automatic
            "approved" -> R.string.outcome_approved
            "denied", "declined" -> R.string.outcome_declined
            "timeout" -> R.string.outcome_timeout
            "refused" -> R.string.outcome_refused
            else -> R.string.outcome_error
        },
    )
    val time = DateUtils.getRelativeTimeSpanString(e.optLong("time") * 1000).toString()
    Column {
        Text(what, style = MaterialTheme.typography.bodyLarge)
        if (op == "trimmed") {
            Text(time, style = MaterialTheme.typography.bodySmall)
            return@Column
        }
        Text(
            buildString {
                append(outcomeText)
                if (!ok) e.optString("reason").takeIf { it.isNotEmpty() }?.let { append(": ").append(it) }
                append(" · ").append(e.optString("laptop")).append(" · ").append(time)
            },
            style = MaterialTheme.typography.bodySmall,
            color = if (ok) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error,
        )
    }
}
