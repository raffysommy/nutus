// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app

import androidx.compose.material3.AssistChip
import dev.nutus.app.ui.Section
import dev.nutus.app.ui.Tile
import dev.nutus.app.ui.algName
import dev.nutus.app.ui.protectionName
import dev.nutus.app.ui.purposeName
import dev.nutus.app.ui.storageName
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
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
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.KeyOrigin
import dev.nutus.core.proto.Purpose
import dev.nutus.core.ssh.KnownHost
import dev.nutus.core.ssh.SshKey
import dev.nutus.core.sshAuthorizedKey
import dev.nutus.core.sshFingerprintSpki

/** Keys for SSH logins, Git and OpenPGP signing, grouped by what they do. */
@Composable
fun KeysTab(s: UiState) {
    var removing by remember { mutableStateOf<SshKey?>(null) }
    var hosts by remember { mutableStateOf<SshKey?>(null) }
    Text(
        stringResource(R.string.keys_explain),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    if (s.sshKeys.isEmpty() && s.fidoCredentials.isEmpty()) {
        Tile {
            Text(stringResource(R.string.keys_none), style = MaterialTheme.typography.titleSmall)
            Text(stringResource(R.string.keys_none_text), style = MaterialTheme.typography.bodyMedium)
        }
    }
    val groups = listOf(
        Triple(Purpose.SshAuth, R.string.group_login, R.string.group_login_text),
        Triple(Purpose.GitSsh, R.string.group_git, R.string.group_git_text),
        Triple(Purpose.OpenPgp, R.string.group_pgp, R.string.group_pgp_text),
        Triple(Purpose.Pkcs11, R.string.group_pkcs11, R.string.group_pkcs11_text),
    )
    for ((purpose, title, text) in groups) {
        val keys = s.sshKeys.filter { it.purpose == purpose }
        if (keys.isEmpty()) continue
        Section(stringResource(title), stringResource(text)) {
            for (k in keys) KeyCard(k, onHosts = { hosts = k }, onRemove = { removing = k })
        }
    }

    var removingFido by remember { mutableStateOf<dev.nutus.core.fido.FidoCredential?>(null) }
    if (s.fidoCredentials.isNotEmpty()) {
        Section(stringResource(R.string.group_fido), stringResource(R.string.group_fido_text)) {
            for (c in s.fidoCredentials.sortedBy { it.label }) {
                Tile {
                    Text(c.label, style = MaterialTheme.typography.titleSmall)
                    Text(
                        stringResource(if (c.discoverable) R.string.fido_passkey else R.string.fido_key),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    TextButton(onClick = { removingFido = c }) { Text(stringResource(R.string.remove)) }
                }
            }
        }
    }
    removingFido?.let { c ->
        AlertDialog(
            onDismissRequest = { removingFido = null },
            title = { Text(stringResource(R.string.ssh_remove_title, c.label)) },
            text = { Text(stringResource(R.string.fido_remove_text)) },
            confirmButton = {
                Button(onClick = { Nutus.service?.removeFido(c.idHex); removingFido = null }) { Text(stringResource(R.string.remove)) }
            },
            dismissButton = { TextButton(onClick = { removingFido = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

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
                    Text(stringResource(R.string.ssh_hosts_explain), style = MaterialTheme.typography.bodySmall)
                    if (k.knownHosts.isEmpty()) Text(stringResource(R.string.none))
                    for (h in k.knownHosts) HostRow(k, h, s.laptops)
                }
            },
            confirmButton = { TextButton(onClick = { hosts = null }) { Text(stringResource(R.string.close)) } },
        )
    }
}

@Composable
private fun KeyCard(k: SshKey, onHosts: () -> Unit, onRemove: () -> Unit) {
    val context = LocalContext.current
    var details by remember { mutableStateOf(false) }
    Tile {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(k.label, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
            if (k.origin == KeyOrigin.Imported) AssistChip(onClick = {}, label = { Text(stringResource(R.string.key_imported)) })
            if (k.retiring) {
                AssistChip(
                    onClick = {},
                    label = { Text(stringResource(R.string.key_retiring), color = MaterialTheme.colorScheme.error) },
                )
            }
        }
        Text(protectionName(k.purpose, k.protection), style = MaterialTheme.typography.bodyMedium)
        Text(stringResource(R.string.stored_in, storageName(k.storage)), style = MaterialTheme.typography.bodySmall)
        if (k.retiring) {
            Text(stringResource(R.string.key_retiring_text), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
        val login = k.purpose == Purpose.SshAuth
        if (details) {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(stringResource(R.string.key_details, algName(k.alg), purposeName(k.purpose)), style = MaterialTheme.typography.bodySmall)
                Text(
                    runCatching { sshFingerprintSpki(k.spki) }.getOrDefault("?"),
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        Row {
            if (k.purpose == Purpose.SshAuth || k.purpose == Purpose.GitSsh) {
                TextButton(onClick = { copyPublicKey(context, k) }) { Text(stringResource(R.string.ssh_copy)) }
            }
            if (login) {
                TextButton(onClick = onHosts) {
                    Text(pluralStringResource(R.plurals.ssh_known_hosts, k.knownHosts.size, k.knownHosts.size))
                }
            }
        }
        Row {
            TextButton(onClick = { details = !details }) { Text(stringResource(if (details) R.string.less else R.string.details)) }
            TextButton(onClick = onRemove) { Text(stringResource(R.string.remove)) }
        }
    }
}

@Composable
private fun HostRow(k: SshKey, h: KnownHost, laptops: List<PairedLaptop>) {
    Column {
        Text(h.fingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        // Known hosts and trust-always rules count for one laptop each.
        val from = h.laptop?.let { fp -> laptops.firstOrNull { it.fingerprint == fp }?.name ?: fp }
        Text(
            if (from != null) stringResource(R.string.ssh_host_from, from) else stringResource(R.string.ssh_host_from_legacy),
            style = MaterialTheme.typography.bodySmall,
        )
        if (h.trusted) Text(stringResource(R.string.ssh_trusted), style = MaterialTheme.typography.bodySmall)
        Row {
            if (h.trusted) {
                TextButton(onClick = { Nutus.service?.untrustHost(k.idHex, h.fingerprint, h.laptop) }) { Text(stringResource(R.string.ssh_untrust)) }
            }
            TextButton(onClick = { Nutus.service?.forgetHost(k.idHex, h.fingerprint, h.laptop) }) { Text(stringResource(R.string.forget)) }
        }
    }
}

private fun copyPublicKey(context: Context, k: SshKey) {
    val line = runCatching { sshAuthorizedKey(k.spki, "${k.label} (nutus)") }.getOrNull() ?: return
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(k.label, line))
}

/** Purpose (`ssh-auth`, `git-ssh` or `openpgp`), algorithm and protection: chosen once, at creation. */
@Composable
fun CreateKeyDialog(onDone: () -> Unit) {
    var label by remember { mutableStateOf("") }
    var alg by remember { mutableStateOf<Alg>(Alg.EcdsaP256) }
    var purpose by remember { mutableStateOf<Purpose>(Purpose.SshAuth) }
    var protection by remember { mutableStateOf<Protection>(Protection.Window) }
    var advanced by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = onDone,
        title = { Text(stringResource(R.string.ssh_create)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.ssh_purpose), style = MaterialTheme.typography.labelLarge)
                Choice(purpose == Purpose.SshAuth, stringResource(R.string.purpose_login_long), stringResource(R.string.purpose_login_hint)) {
                    purpose = Purpose.SshAuth
                    protection = Protection.Window
                }
                Choice(purpose == Purpose.GitSsh, stringResource(R.string.purpose_git_long), stringResource(R.string.purpose_git_hint)) {
                    purpose = Purpose.GitSsh
                    protection = Protection.AppPolicy
                }
                Choice(purpose == Purpose.OpenPgp, stringResource(R.string.purpose_pgp_long), stringResource(R.string.purpose_pgp_hint)) {
                    purpose = Purpose.OpenPgp
                    protection = Protection.AppPolicy
                }
                Choice(purpose == Purpose.Pkcs11, stringResource(R.string.purpose_pkcs11_long), stringResource(R.string.purpose_pkcs11_hint)) {
                    purpose = Purpose.Pkcs11
                    protection = Protection.AppPolicy
                    alg = Alg.EcdsaP256
                }
                OutlinedTextField(
                    label,
                    { label = it },
                    label = { Text(stringResource(R.string.ssh_label)) },
                    supportingText = { Text(stringResource(R.string.ssh_label_hint)) },
                    singleLine = true,
                )
                Text(stringResource(R.string.ssh_protection), style = MaterialTheme.typography.labelLarge)
                if (purpose == Purpose.GitSsh || purpose == Purpose.OpenPgp || purpose == Purpose.Pkcs11) {
                    Choice(protection == Protection.AppPolicy, stringResource(R.string.git_app_policy)) { protection = Protection.AppPolicy }
                    Choice(protection == Protection.PerUse, stringResource(R.string.git_per_use)) { protection = Protection.PerUse }
                } else {
                    Choice(protection == Protection.Window, stringResource(R.string.ssh_window)) { protection = Protection.Window }
                    Choice(protection == Protection.PerUse, stringResource(R.string.ssh_per_use)) { protection = Protection.PerUse }
                    Choice(protection == Protection.AppPolicy, stringResource(R.string.ssh_app_policy)) { protection = Protection.AppPolicy }
                }
                TextButton(onClick = { advanced = !advanced }) {
                    Text(stringResource(if (advanced) R.string.advanced_hide else R.string.advanced_show))
                }
                if (advanced) {
                    Text(stringResource(R.string.ssh_alg), style = MaterialTheme.typography.labelLarge)
                    Choice(alg == Alg.EcdsaP256, stringResource(R.string.ssh_alg_p256)) { alg = Alg.EcdsaP256 }
                    if (SshKeys.ed25519Available && purpose != Purpose.Pkcs11) Choice(alg == Alg.Ed25519, stringResource(R.string.ssh_alg_ed25519)) { alg = Alg.Ed25519 }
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
private fun Choice(selected: Boolean, text: String, hint: String? = null, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth().selectable(selected, onClick = onClick), verticalAlignment = Alignment.CenterVertically) {
        RadioButton(selected = selected, onClick = onClick)
        Column {
            Text(text, style = MaterialTheme.typography.bodyMedium)
            hint?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
    }
}
