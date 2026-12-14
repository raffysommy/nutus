// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.unit.dp
import dev.nutus.app.keys.TotpStore
import dev.nutus.app.service.Nutus
import dev.nutus.app.service.UiState
import dev.nutus.core.decodeTotpSecret
import dev.nutus.core.normalizeOrigin
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.Storage
import dev.nutus.core.suggestTotpOrigins
import dev.nutus.core.totp.TotpAccount

/**
 * An account being enrolled. From a scanned `otpauth` URI the secret is
 * known (`secret`); typed by hand it is in `secretText`.
 */
class TotpDraft(
    val label: String,
    val issuer: String,
    val alg: Alg,
    val digits: Int,
    val period: Int,
    val secret: ByteArray?,
) {
    val suggested: List<String> = suggestTotpOrigins(issuer)

    fun wipe() {
        secret?.fill(0)
    }
}

@Composable
fun TotpSection(s: UiState, onScan: () -> Unit, onManual: () -> Unit) {
    var removing by remember { mutableStateOf<TotpAccount?>(null) }
    Text(stringResource(R.string.totp_accounts), style = MaterialTheme.typography.titleMedium)
    if (s.totpAccounts.isEmpty()) Text(stringResource(R.string.none))
    for (a in s.totpAccounts) {
        Card(Modifier.fillMaxWidth()) {
            Row(Modifier.padding(16.dp)) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(a.label, style = MaterialTheme.typography.titleSmall)
                    for (o in a.origins) Text(o, style = MaterialTheme.typography.bodySmall)
                    Text(
                        stringResource(R.string.totp_storage, storageName(a.storage)),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Spacer(Modifier.width(8.dp))
                TextButton(onClick = { removing = a }) { Text(stringResource(R.string.remove)) }
            }
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = onScan, enabled = s.running) { Text(stringResource(R.string.totp_scan)) }
        OutlinedButton(onClick = onManual, enabled = s.running) { Text(stringResource(R.string.totp_manual)) }
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(stringResource(R.string.paused))
            Text(stringResource(R.string.paused_text), style = MaterialTheme.typography.bodySmall)
        }
        Switch(checked = s.paused, onCheckedChange = { Nutus.service?.setPaused(it) }, enabled = s.running)
    }
    removing?.let { a ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(stringResource(R.string.totp_remove_title, a.label)) },
            text = { Text(stringResource(R.string.totp_remove_text)) },
            confirmButton = {
                Button(onClick = { Nutus.service?.removeTotp(a.idHex); removing = null }) {
                    Text(stringResource(R.string.remove))
                }
            },
            dismissButton = { TextButton(onClick = { removing = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

/** Confirms label and allowed sites, then imports the secret into the Keystore. */
@Composable
fun EnrolDialog(draft: TotpDraft, onDone: () -> Unit) {
    var label by remember { mutableStateOf(draft.label) }
    var origins by remember { mutableStateOf(draft.suggested.joinToString("\n")) }
    var secretText by remember { mutableStateOf("") }
    var algText by remember { mutableStateOf(TotpStore.algText(draft.alg).removePrefix("hmac-").uppercase()) }
    var digitsText by remember { mutableStateOf(draft.digits.toString()) }
    var periodText by remember { mutableStateOf(draft.period.toString()) }
    var error by remember { mutableStateOf<String?>(null) }
    val manual = draft.secret == null

    fun save() {
        val normalised = origins.lines().map { it.trim() }.filter { it.isNotEmpty() }.map {
            runCatching { normalizeOrigin(it) }.getOrElse { _ -> error = "Not an https site: $it"; return }
        }
        if (normalised.isEmpty()) {
            error = "Add at least one site"
            return
        }
        if (label.isBlank()) {
            error = "Give the account a name"
            return
        }
        val alg = when (algText.trim().uppercase()) {
            "SHA1", "" -> Alg.HmacSha1
            "SHA256" -> Alg.HmacSha256
            "SHA512" -> Alg.HmacSha512
            else -> { error = "Algorithm must be SHA1, SHA256 or SHA512"; return }
        }
        val digits = digitsText.toIntOrNull()?.takeIf { it in 6..8 } ?: run { error = "Digits must be 6 to 8"; return }
        val period = periodText.toIntOrNull()?.takeIf { it in 1..300 } ?: run { error = "Period must be 1 to 300 s"; return }
        val secret = draft.secret?.copyOf() ?: runCatching { decodeTotpSecret(secretText) }.getOrElse {
            error = "The key is not valid base32 (at least 16 characters)"
            return
        }
        secretText = ""
        Nutus.service?.addTotp(label.trim(), draft.issuer, alg, digits, period, normalised.distinct(), secret)
        draft.wipe()
        onDone()
    }

    AlertDialog(
        onDismissRequest = {},
        title = { Text(stringResource(R.string.totp_new)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(label, { label = it }, label = { Text(stringResource(R.string.totp_label)) })
                if (manual) {
                    OutlinedTextField(
                        secretText,
                        { secretText = it },
                        label = { Text(stringResource(R.string.totp_secret)) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false,
                        ),
                    )
                    OutlinedTextField(algText, { algText = it }, label = { Text(stringResource(R.string.totp_algorithm)) })
                    OutlinedTextField(
                        digitsText,
                        { digitsText = it },
                        label = { Text(stringResource(R.string.totp_digits)) },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    )
                    OutlinedTextField(
                        periodText,
                        { periodText = it },
                        label = { Text(stringResource(R.string.totp_period)) },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    )
                } else {
                    Text(
                        stringResource(R.string.totp_params, algText, draft.digits, draft.period),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                OutlinedTextField(
                    origins,
                    { origins = it },
                    label = { Text(stringResource(R.string.totp_origins)) },
                    supportingText = { Text(stringResource(R.string.totp_origins_hint)) },
                    minLines = 2,
                    // Autocorrect turns "example.com" into "example. com".
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
                )
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = { Button(onClick = ::save) { Text(stringResource(R.string.save)) } },
        dismissButton = {
            TextButton(onClick = {
                draft.wipe()
                onDone()
            }) { Text(stringResource(R.string.cancel)) }
        },
    )
}

internal fun storageName(s: Storage) = when (s) {
    Storage.StrongBox -> "StrongBox"
    Storage.Tee -> "Keystore (TEE)"
    else -> "software Keystore"
}
