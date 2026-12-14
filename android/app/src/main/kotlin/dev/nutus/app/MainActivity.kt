// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import dev.nutus.app.service.Nutus
import dev.nutus.app.service.NutusService
import dev.nutus.app.service.PairingUi
import dev.nutus.app.service.UiState
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.parseOtpauth
import dev.nutus.core.proto.Alg
import java.text.DateFormat
import java.util.Date

class MainActivity : ComponentActivity() {
    private val permissions = buildList {
        add(Manifest.permission.BLUETOOTH_CONNECT)
        add(Manifest.permission.BLUETOOTH_ADVERTISE)
        if (android.os.Build.VERSION.SDK_INT >= 33) add(Manifest.permission.POST_NOTIFICATIONS)
    }.toTypedArray()

    private val askPermissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        if (hasPermissions()) NutusService.start(this)
        refresh()
    }

    private val scan = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let { NutusService.pair(this, it) }
    }

    private val scanTotp = registerForActivityResult(ScanContract()) { result ->
        val text = result.contents ?: return@registerForActivityResult
        try {
            val o = parseOtpauth(text)
            val label = listOf(o.issuer, o.account).filter { it.isNotBlank() }.joinToString(": ")
            draft = TotpDraft(label, o.issuer, o.alg, o.digits.toInt(), o.period.toInt(), o.secret)
        } catch (e: Exception) {
            Nutus.update { it.copy(error = "Not an authenticator setup code: ${e.message}") }
        }
    }

    private var draft by mutableStateOf<TotpDraft?>(null)
    private var permissionsOk by mutableStateOf(false)
    private var batteryOk by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize()) {
                    val state by Nutus.state.collectAsState()
                    Screen(state)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refresh()
        if (hasPermissions()) NutusService.start(this)
    }

    private fun refresh() {
        permissionsOk = hasPermissions()
        batteryOk = getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)
    }

    private fun hasPermissions() = permissions.all { checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }

    private fun startScan() {
        scan.launch(
            ScanOptions()
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt(getString(R.string.scan_prompt))
                .setBeepEnabled(false)
                .setOrientationLocked(false),
        )
    }

    /** Away from Bluetooth: choose the UnifiedPush distributor, then register every laptop. */
    private fun setUpPush() {
        if (dev.nutus.app.push.Push.distributors(this).isEmpty()) {
            Nutus.update { it.copy(error = getString(R.string.away_no_distributor)) }
            return
        }
        dev.nutus.app.push.Push.setUp(this, Nutus.state.value.laptops) { ok ->
            if (ok) Nutus.service?.registerPush()
            Nutus.service?.pushChanged()
        }
    }

    private fun startTotpScan() {
        scanTotp.launch(
            ScanOptions()
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt(getString(R.string.totp_scan_prompt))
                .setBeepEnabled(false)
                .setOrientationLocked(false),
        )
    }

    @SuppressLint("BatteryLife") // The link must survive Doze; F-Droid app, no Play policy.
    private fun askBattery() {
        startActivity(
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")),
        )
    }

    @Composable
    private fun Screen(s: UiState) {
        var forgetting by remember { mutableStateOf<PairedLaptop?>(null) }
        Column(
            Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(getString(R.string.app_name), style = MaterialTheme.typography.headlineMedium)

            if (!permissionsOk) {
                Notice(getString(R.string.need_permissions)) {
                    Button(onClick = { askPermissions.launch(permissions) }) { Text(getString(R.string.grant)) }
                }
            }
            if (permissionsOk && !batteryOk) {
                Notice(getString(R.string.need_battery)) {
                    OutlinedButton(onClick = ::askBattery) { Text(getString(R.string.allow)) }
                }
            }
            s.error?.let { Notice(it) {} }
            s.notice?.let { Notice(it) {} }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    val status = when {
                        !s.running -> getString(R.string.status_stopped)
                        s.connectedLaptop != null -> getString(R.string.status_connected, s.connectedLaptop)
                        s.laptops.isEmpty() -> getString(R.string.status_unpaired)
                        else -> getString(R.string.status_waiting)
                    }
                    Text(status, style = MaterialTheme.typography.titleMedium)
                    s.lastPing?.let { Text(getString(R.string.last_ping, time(it))) }
                    if (!s.keystoreBacked) Text(getString(R.string.software_identity))
                }
            }

            Button(onClick = ::startScan, enabled = permissionsOk && s.running && s.pairing == null) {
                Text(getString(R.string.pair_laptop))
            }
            (s.pairing as? PairingUi.Waiting)?.let {
                Notice(getString(R.string.pairing_waiting, it.laptopName)) {
                    TextButton(onClick = { Nutus.service?.cancelPairing() }) { Text(getString(R.string.cancel)) }
                }
            }

            Text(getString(R.string.paired_laptops), style = MaterialTheme.typography.titleMedium)
            if (s.laptops.isEmpty()) Text(getString(R.string.none))
            for (l in s.laptops) {
                Card(Modifier.fillMaxWidth()) {
                    Row(Modifier.padding(16.dp)) {
                        Column(Modifier.weight(1f)) {
                            Text(l.name, style = MaterialTheme.typography.titleSmall)
                            Text(getString(R.string.key_fingerprint, l.fingerprint), fontFamily = FontFamily.Monospace)
                            Text(getString(R.string.paired_on, DateFormat.getDateInstance().format(Date(l.created * 1000))))
                            Text(
                                getString(
                                    when {
                                        l.idHex in s.pushEndpoints -> R.string.away_ready
                                        s.pushReady -> R.string.away_pending
                                        else -> R.string.away_off
                                    },
                                    l.ntfy,
                                ),
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        TextButton(onClick = { forgetting = l }) { Text(getString(R.string.forget)) }
                    }
                }
            }

            if (s.laptops.isNotEmpty() && s.laptops.any { it.idHex !in s.pushEndpoints }) {
                Text(getString(R.string.away_explain), style = MaterialTheme.typography.bodySmall)
                Button(onClick = ::setUpPush, enabled = s.running) { Text(getString(R.string.away_set_up)) }
            }

            SshSection(s)

            TotpSection(
                s,
                onScan = ::startTotpScan,
                onManual = { draft = TotpDraft("", "", Alg.HmacSha1, 6, 30, null) },
            )

            if (BuildConfig.DEBUG) {
                OutlinedButton(onClick = {
                    startActivity(Intent(this@MainActivity, dev.nutus.app.spike.SpikeActivity::class.java))
                }) { Text("Device spike (debug)") }
            }
        }

        (s.pairing as? PairingUi.Confirm)?.let { c ->
            AlertDialog(
                onDismissRequest = {},
                title = { Text(getString(R.string.confirm_title)) },
                text = {
                    Text(getString(R.string.confirm_text, c.laptopName, c.fingerprint))
                },
                confirmButton = { Button(onClick = { Nutus.service?.decide(true) }) { Text(getString(R.string.pair)) } },
                dismissButton = { TextButton(onClick = { Nutus.service?.decide(false) }) { Text(getString(R.string.reject)) } },
            )
        }
        draft?.let { d -> EnrolDialog(d) { draft = null } }
        forgetting?.let { l ->
            AlertDialog(
                onDismissRequest = { forgetting = null },
                title = { Text(getString(R.string.forget_title, l.name)) },
                text = { Text(getString(R.string.forget_text)) },
                confirmButton = {
                    Button(onClick = { Nutus.service?.forget(l.idHex); forgetting = null }) { Text(getString(R.string.forget)) }
                },
                dismissButton = { TextButton(onClick = { forgetting = null }) { Text(getString(R.string.cancel)) } },
            )
        }
    }

    @Composable
    private fun Notice(text: String, action: @Composable () -> Unit) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(text)
                action()
            }
        }
    }

    private fun time(ms: Long) = DateFormat.getTimeInstance(DateFormat.MEDIUM).format(Date(ms))
}
