// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.nutus.app.R
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.Storage

/** An error or a notice, with a button to dismiss it. */
@Composable
fun Banner(text: String, error: Boolean, onDismiss: () -> Unit) {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = if (error) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.secondaryContainer,
        ),
    ) {
        Row(Modifier.padding(start = 16.dp, end = 4.dp, top = 4.dp, bottom = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(text, Modifier.weight(1f).padding(vertical = 8.dp))
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.ok)) }
        }
    }
}

/** A titled section with a short explanation. */
@Composable
fun Section(title: String, explanation: String? = null, content: @Composable ColumnScope.() -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(top = 8.dp))
        explanation?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        content()
    }
}

/** A card with the standard padding. */
@Composable
fun Tile(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Card(modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp), content = content)
    }
}

/** Where a key lives, in words. */
@Composable
fun storageName(s: Storage) = stringResource(
    when (s) {
        Storage.StrongBox -> R.string.storage_strongbox
        Storage.Tee -> R.string.storage_tee
        else -> R.string.storage_software
    },
)

/** When the phone asks before using a key, in words. */
@Composable
fun protectionName(purpose: Purpose, p: Protection) = stringResource(
    when (p) {
        Protection.PerUse -> R.string.protection_per_use
        Protection.Window -> R.string.protection_window
        else -> if (purpose == Purpose.SshAuth) R.string.protection_app_policy_ssh else R.string.protection_app_policy
    },
)

/** What a key is for. */
@Composable
fun purposeName(p: Purpose) = stringResource(
    when (p) {
        Purpose.SshAuth -> R.string.purpose_login
        Purpose.GitSsh -> R.string.purpose_git
        Purpose.OpenPgp -> R.string.purpose_pgp
        Purpose.Pkcs11 -> R.string.purpose_pkcs11
        else -> R.string.purpose_other
    },
)

fun algName(alg: Alg) = when (alg) {
    Alg.Ed25519 -> "Ed25519"
    Alg.EcdsaP256 -> "ECDSA P-256"
    Alg.EcdsaP384 -> "ECDSA P-384"
    Alg.EcdsaP521 -> "ECDSA P-521"
    Alg.Rsa -> "RSA"
    Alg.HmacSha1 -> "HMAC-SHA1"
    Alg.HmacSha256 -> "HMAC-SHA256"
    Alg.HmacSha512 -> "HMAC-SHA512"
    else -> alg.toString()
}
