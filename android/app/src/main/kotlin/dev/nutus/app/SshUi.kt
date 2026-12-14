// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.nutus.app.keys.SshKeys
import dev.nutus.app.service.Nutus
import dev.nutus.app.service.UiState
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.KeyOrigin
import dev.nutus.core.proto.Purpose
import dev.nutus.core.ssh.KnownHost
import dev.nutus.core.ssh.SshKey
import dev.nutus.core.sshAuthorizedKey
import dev.nutus.core.sshFingerprintSpki

/** SSH login and Git signing keys: create, copy the public key, known hosts, remove. */
@Composable
fun SshSection(s: UiState) {
    var creating by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf<SshKey?>(null) }
    var hosts by remember { mutableStateOf<SshKey?>(null) }
    val context = LocalContext.current
    Text(stringResource(R.string.ssh_keys), style = MaterialTheme.typography.titleMedium)
    if (s.sshKeys.isEmpty()) Text(stringResource(R.string.none))
    for (k in s.sshKeys) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    buildString {
                        append(k.label)
                        if (k.origin == KeyOrigin.Imported) append(" · ").append(stringResource(R.string.key_imported))
                        if (k.retiring) append(" · ").append(stringResource(R.string.key_retiring))
                    },
                    style = MaterialTheme.typography.titleSmall,
                    color = if (k.retiring) MaterialTheme.colorScheme.error else androidx.compose.ui.graphics.Color.Unspecified,
                )
                Text(
                    stringResource(R.string.ssh_key_line, purposeName(k.purpose), algName(k.alg), storageName(k.storage), SshKeys.protectionText(k.protection)),
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    runCatching { sshFingerprintSpki(k.spki) }.getOrDefault("?"),
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                )
                val login = k.purpose == Purpose.SshAuth
                if (login) Text(pluralStringResource(R.plurals.ssh_known_hosts, k.knownHosts.size, k.knownHosts.size), style = MaterialTheme.typography.bodySmall)
                Row {
                    TextButton(onClick = { copyPublicKey(context, k) }) { Text(stringResource(R.string.ssh_copy)) }
                    if (login) TextButton(onClick = { hosts = k }) { Text(stringResource(R.string.ssh_hosts)) }
                    TextButton(onClick = { removing = k }) { Text(stringResource(R.string.remove)) }
                }
            }
        }
    }
    Button(onClick = { creating = true }, enabled = s.running) { Text(stringResource(R.string.ssh_create)) }

    if (creating) CreateKeyDialog { creating = false }
    removing?.let { k ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(stringResource(R.string.ssh_remove_title, k.label)) },
            text = { Text(stringResource(R.string.ssh_remove_text)) },
            confirmButton = {
                Button(onClick = { Nutus.service?.removeKey(k.idHex); removing = null }) { Text(stringResource(R.string.remove)) }
            },
            dismissButton = { TextButton(onClick = { removing = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
    hosts?.let { shown ->
        // Follow updates while the dialog is open.
        val k = s.sshKeys.firstOrNull { it.idHex == shown.idHex } ?: shown
        AlertDialog(
            onDismissRequest = { hosts = null },
            title = { Text(stringResource(R.string.ssh_hosts_title, k.label)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (k.knownHosts.isEmpty()) Text(stringResource(R.string.none))
                    for (h in k.knownHosts) HostRow(k, h)
                }
            },
            confirmButton = { TextButton(onClick = { hosts = null }) { Text(stringResource(R.string.close)) } },
        )
    }
}

@Composable
private fun HostRow(k: SshKey, h: KnownHost) {
    Column {
        Text(h.fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        if (h.trusted) Text(stringResource(R.string.ssh_trusted), style = MaterialTheme.typography.bodySmall)
        Row {
            if (h.trusted) {
                TextButton(onClick = { Nutus.service?.untrustHost(k.idHex, h.fingerprint) }) { Text(stringResource(R.string.ssh_untrust)) }
            }
            TextButton(onClick = { Nutus.service?.forgetHost(k.idHex, h.fingerprint) }) { Text(stringResource(R.string.forget)) }
        }
    }
}

private fun copyPublicKey(context: Context, k: SshKey) {
    val line = runCatching { sshAuthorizedKey(k.spki, "${k.label} (nutus)") }.getOrNull() ?: return
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(k.label, line))
}

@Composable
private fun purposeName(p: Purpose) = when (p) {
    Purpose.SshAuth -> stringResource(R.string.purpose_login)
    Purpose.GitSsh -> stringResource(R.string.purpose_git)
    Purpose.OpenPgp -> stringResource(R.string.purpose_pgp)
    else -> p.toString()
}

private fun algName(alg: Alg) = when (alg) {
    Alg.Ed25519 -> "Ed25519"
    Alg.EcdsaP256 -> "ECDSA P-256"
    Alg.EcdsaP384 -> "ECDSA P-384"
    Alg.EcdsaP521 -> "ECDSA P-521"
    Alg.Rsa -> "RSA"
    else -> alg.toString()
}

/** Purpose (`ssh-auth`, `git-ssh` or `openpgp`), algorithm and protection: chosen once, at creation. */
@Composable
private fun CreateKeyDialog(onDone: () -> Unit) {
    var label by remember { mutableStateOf("") }
    var alg by remember { mutableStateOf<Alg>(Alg.EcdsaP256) }
    var purpose by remember { mutableStateOf<Purpose>(Purpose.SshAuth) }
    var protection by remember { mutableStateOf<Protection>(Protection.Window) }
    AlertDialog(
        onDismissRequest = onDone,
        title = { Text(stringResource(R.string.ssh_create)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(label, { label = it }, label = { Text(stringResource(R.string.ssh_label)) }, singleLine = true)
                Text(stringResource(R.string.ssh_purpose), style = MaterialTheme.typography.labelLarge)
                Choice(purpose == Purpose.SshAuth, stringResource(R.string.purpose_login_long)) {
                    purpose = Purpose.SshAuth
                    protection = Protection.Window
                }
                Choice(purpose == Purpose.GitSsh, stringResource(R.string.purpose_git_long)) {
                    purpose = Purpose.GitSsh
                    protection = Protection.AppPolicy
                }
                Choice(purpose == Purpose.OpenPgp, stringResource(R.string.purpose_pgp_long)) {
                    purpose = Purpose.OpenPgp
                    protection = Protection.AppPolicy
                }
                Text(stringResource(R.string.ssh_alg), style = MaterialTheme.typography.labelLarge)
                Choice(alg == Alg.EcdsaP256, stringResource(R.string.ssh_alg_p256)) { alg = Alg.EcdsaP256 }
                if (SshKeys.ed25519Available) Choice(alg == Alg.Ed25519, stringResource(R.string.ssh_alg_ed25519)) { alg = Alg.Ed25519 }
                Text(stringResource(R.string.ssh_protection), style = MaterialTheme.typography.labelLarge)
                if (purpose == Purpose.GitSsh || purpose == Purpose.OpenPgp) {
                    Choice(protection == Protection.AppPolicy, stringResource(R.string.git_app_policy)) { protection = Protection.AppPolicy }
                    Choice(protection == Protection.PerUse, stringResource(R.string.git_per_use)) { protection = Protection.PerUse }
                } else {
                    Choice(protection == Protection.Window, stringResource(R.string.ssh_window)) { protection = Protection.Window }
                    Choice(protection == Protection.PerUse, stringResource(R.string.ssh_per_use)) { protection = Protection.PerUse }
                    Choice(protection == Protection.AppPolicy, stringResource(R.string.ssh_app_policy)) { protection = Protection.AppPolicy }
                }
                Text(stringResource(R.string.ssh_fixed), style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = {
            Button(
                onClick = { Nutus.service?.generateKey(label.trim(), purpose, alg, protection); onDone() },
                enabled = label.isNotBlank(),
            ) { Text(stringResource(R.string.ssh_create_button)) }
        },
        dismissButton = { TextButton(onClick = onDone) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun Choice(selected: Boolean, text: String, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().selectable(selected, onClick = onClick), verticalAlignment = Alignment.CenterVertically) {
        RadioButton(selected = selected, onClick = onClick)
        Text(text, style = MaterialTheme.typography.bodyMedium)
    }
}
