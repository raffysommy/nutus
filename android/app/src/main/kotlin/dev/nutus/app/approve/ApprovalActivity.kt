// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.approve

import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.Bundle
import android.os.CancellationSignal
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Button
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.OutlinedCard
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.nutus.app.R

/**
 * Shows one pending request and asks for a biometric (or the device
 * credential) before approving: what the phone verified in one card, what
 * the laptop reported in another. Keys that need authentication on every
 * use are unlocked by this prompt (`CryptoObject`).
 */
class ApprovalActivity : ComponentActivity() {
    private var request: PendingApproval? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setShowWhenLocked(true)
        setTurnScreenOn(true)
        val p = intent.getStringExtra(EXTRA_ID)?.let { Approvals.pending[it] }
        if (p == null) {
            finish()
            return
        }
        request = p
        // Answered some other way (an approval that covers it, the timeout): nothing left to ask.
        p.close = { runOnUiThread { finish() } }
        if (p.isOver) {
            finish()
            return
        }
        setContent {
            dev.nutus.app.ui.NutusTheme {
                Surface(Modifier.fillMaxSize()) {
                    var trust by remember { mutableStateOf(false) }
                    var confirmed by remember { mutableStateOf(p.confirm == null) }
                    Column(
                        Modifier.fillMaxSize().safeDrawingPadding().padding(24.dp).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        Text(p.title, style = MaterialTheme.typography.headlineSmall)
                        p.warning?.let {
                            Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.titleSmall)
                        }
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(getString(R.string.verified_by_phone), style = MaterialTheme.typography.labelLarge)
                                Field(getString(R.string.field_laptop), p.laptop)
                                for ((k, v) in p.verified) Field(k, v)
                            }
                        }
                        if (p.reported.isNotEmpty()) {
                            OutlinedCard(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(getString(R.string.reported_by_laptop), style = MaterialTheme.typography.labelLarge)
                                    for ((k, v) in p.reported) Field(k, v)
                                }
                            }
                        }
                        Text(getString(R.string.approve_why, p.why), style = MaterialTheme.typography.bodySmall)
                        if (p.canTrust) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = trust, onCheckedChange = { trust = it })
                                Text(getString(R.string.trust_always))
                            }
                        }
                        p.confirm?.let { statement ->
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = confirmed, onCheckedChange = { confirmed = it })
                                Text(statement)
                            }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Button(onClick = { authenticate(trust) }, enabled = confirmed) { Text(getString(R.string.approve)) }
                            OutlinedButton(onClick = { answer(false) }) { Text(getString(R.string.decline)) }
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun Field(label: String, value: String) {
        Column {
            Text(label, style = MaterialTheme.typography.bodySmall)
            Text(value, fontFamily = if (value.startsWith("SHA256:")) FontFamily.Monospace else FontFamily.Default)
        }
    }

    private fun authenticate(trust: Boolean) {
        val r = request ?: return
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(r.title)
            .setSubtitle(r.laptop)
            .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
            .build()
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                UnlockTracker.mark()
                answer(true, trust, result.cryptoObject?.let { it.signature ?: it.cipher })
            }

            override fun onAuthenticationError(code: Int, message: CharSequence) {
                // Cancelling is the user's choice; any other error (no screen lock set, too
                // many attempts) would otherwise leave Approve doing nothing without a word.
                if (code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED ||
                    code == BiometricPrompt.BIOMETRIC_ERROR_CANCELED
                ) return
                Toast.makeText(this@ApprovalActivity, getString(R.string.auth_failed, message), Toast.LENGTH_LONG).show()
            }
        }
        when (val crypto = r.crypto) {
            is java.security.Signature ->
                prompt.authenticate(BiometricPrompt.CryptoObject(crypto), CancellationSignal(), mainExecutor, callback)
            is javax.crypto.Cipher ->
                prompt.authenticate(BiometricPrompt.CryptoObject(crypto), CancellationSignal(), mainExecutor, callback)
            else -> prompt.authenticate(CancellationSignal(), mainExecutor, callback)
        }
    }

    private fun answer(ok: Boolean, trust: Boolean = false, authenticated: Any? = null) {
        request?.answer(ok, trust, authenticated)
        finish()
    }

    companion object {
        const val EXTRA_ID = "id"
    }
}
