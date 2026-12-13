// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.approve

import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.Bundle
import android.os.CancellationSignal
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.nutus.app.R

/**
 * Shows one pending request and asks for a biometric (or the device
 * credential) before approving. Fields relayed by the laptop are marked as
 * reported by it.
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
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize()) {
                    Column(
                        Modifier.fillMaxSize().safeDrawingPadding().padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        Text(getString(R.string.approve_totp_title, p.account), style = MaterialTheme.typography.headlineSmall)
                        Card(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                Text(getString(R.string.approve_laptop, p.laptop))
                                Text(getString(R.string.approve_site_reported, p.origin))
                                Text(getString(R.string.approve_why, p.why), style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Button(onClick = ::authenticate) { Text(getString(R.string.approve)) }
                            OutlinedButton(onClick = { answer(false) }) { Text(getString(R.string.decline)) }
                        }
                    }
                }
            }
        }
    }

    private fun authenticate() {
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(getString(R.string.approve_totp_title, request?.account ?: ""))
            .setSubtitle(request?.origin ?: "")
            .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(
            CancellationSignal(),
            mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    UnlockTracker.mark()
                    answer(true)
                }
            },
        )
    }

    private fun answer(ok: Boolean) {
        request?.answer(ok)
        finish()
    }

    companion object {
        const val EXTRA_ID = "id"
    }
}
