// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.KeyguardManager
import android.app.NotificationManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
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
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import dev.nutus.app.service.Nutus
import dev.nutus.app.service.NutusService
import dev.nutus.app.service.PairingUi
import dev.nutus.app.service.UiState
import dev.nutus.app.ui.Banner
import dev.nutus.app.ui.NutusTheme
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.parseOtpauth
import dev.nutus.core.proto.Alg

/** The four tabs. */
enum class Tab(val label: Int, val title: Int, val icon: Int) {
    Home(R.string.tab_home, R.string.app_name, R.drawable.ic_tab_home),
    Keys(R.string.tab_keys, R.string.tab_keys_title, R.drawable.ic_tab_keys),
    Codes(R.string.tab_codes, R.string.tab_codes_title, R.drawable.ic_tab_codes),
    Laptops(R.string.tab_laptops, R.string.tab_laptops_title, R.drawable.ic_tab_laptops),
}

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

    /**
     * Pairing gives a laptop the phone's keys: it needs the owner's
     * fingerprint or PIN, not only an unlocked phone in someone's hand.
     */
    private fun confirmPairing(laptopName: String) {
        if (!getSystemService(KeyguardManager::class.java).isDeviceSecure) {
            Nutus.update { it.copy(error = getString(R.string.pair_needs_lock)) }
            Nutus.service?.decide(false)
            return
        }
        val prompt = BiometricPrompt.Builder(this)
            .setTitle(getString(R.string.pair_confirm_prompt, laptopName))
            .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(
            CancellationSignal(),
            mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    Nutus.service?.decide(true)
                }
            },
        )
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

    private val exportLog = registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        uri ?: return@registerForActivityResult
        val service = Nutus.service ?: return@registerForActivityResult
        Thread {
            val result = runCatching {
                contentResolver.openOutputStream(uri, "wt")!!.use { service.exportActivity(it) }
            }
            Nutus.update {
                result.fold(
                    { _ -> it.copy(notice = getString(R.string.activity_exported), error = null) },
                    { e -> it.copy(error = getString(R.string.activity_export_failed, e.message ?: "")) },
                )
            }
        }.start()
    }

    private var draft by mutableStateOf<TotpDraft?>(null)
    private var statusNotificationOn by mutableStateOf(true)
    private var permissionsOk by mutableStateOf(false)
    private var batteryOk by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            NutusTheme {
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
        statusNotificationOn = getSystemService(NotificationManager::class.java)
            .getNotificationChannel(NutusService.STATUS_CHANNEL)
            ?.let { it.importance != NotificationManager.IMPORTANCE_NONE } ?: true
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
        // The Google build is woken through Firebase: no distributor to choose.
        // Fetch the token again in case it failed, and refresh the screen.
        if (dev.nutus.app.push.PushFlavor.BUILT_IN) {
            dev.nutus.app.push.PushFlavor.start(this)
            Nutus.service?.pushChanged()
            return
        }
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

    private fun statusNotificationSettings() {
        startActivity(
            Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
                .putExtra(Settings.EXTRA_CHANNEL_ID, NutusService.STATUS_CHANNEL),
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
        var tab by rememberSaveable { mutableStateOf(Tab.Home) }
        var forgetting by remember { mutableStateOf<PairedLaptop?>(null) }
        var creatingKey by remember { mutableStateOf(false) }
        var addingCode by remember { mutableStateOf(false) }
        Scaffold(
            topBar = {
                Text(
                    stringResource(tab.title),
                    style = MaterialTheme.typography.headlineMedium,
                    modifier = Modifier.statusBarsPadding().padding(start = 20.dp, top = 16.dp, bottom = 8.dp),
                )
            },
            bottomBar = {
                NavigationBar {
                    for (t in Tab.entries) {
                        NavigationBarItem(
                            selected = tab == t,
                            onClick = { tab = t },
                            icon = { Icon(painterResource(t.icon), contentDescription = null) },
                            label = { Text(stringResource(t.label)) },
                        )
                    }
                }
            },
            floatingActionButton = {
                val fab: Pair<Int, () -> Unit>? = when (tab) {
                    Tab.Keys -> R.string.ssh_create to { creatingKey = true }
                    Tab.Codes -> R.string.codes_add to { addingCode = true }
                    Tab.Laptops -> R.string.pair_laptop to ::startScan
                    Tab.Home -> null
                }
                if (fab != null && s.running && permissionsOk) {
                    ExtendedFloatingActionButton(
                        onClick = fab.second,
                        icon = { Icon(painterResource(R.drawable.ic_add), contentDescription = null) },
                        text = { Text(stringResource(fab.first)) },
                    )
                }
            },
        ) { padding ->
            Column(
                Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                s.error?.let { Banner(it, error = true) { Nutus.update { st -> st.copy(error = null) } } }
                s.notice?.let { Banner(it, error = false) { Nutus.update { st -> st.copy(notice = null) } } }
                when (tab) {
                    Tab.Home -> HomeTab(
                        s,
                        Setup(
                            permissionsOk = permissionsOk,
                            batteryOk = batteryOk,
                            onPermissions = { askPermissions.launch(permissions) },
                            onBattery = ::askBattery,
                            onPair = { tab = Tab.Laptops; startScan() },
                            onKeys = { tab = Tab.Keys },
                            statusNotificationOn = statusNotificationOn,
                            onHideStatusNotification = ::statusNotificationSettings,
                            onExport = {
                                val day = java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.ROOT).format(java.util.Date())
                                exportLog.launch("nutus-activity-$day.json")
                            },
                        ),
                    )
                    Tab.Keys -> KeysTab(s)
                    Tab.Codes -> CodesTab(s)
                    Tab.Laptops -> LaptopsTab(
                        s,
                        onForget = { forgetting = it },
                        onAway = ::setUpPush,
                    )
                }
                if (BuildConfig.DEBUG && tab == Tab.Home) {
                    TextButton(onClick = {
                        startActivity(Intent(this@MainActivity, dev.nutus.app.spike.SpikeActivity::class.java))
                    }) { Text("Device spike (debug)") }
                }
                // Room for the floating button.
                Spacer(Modifier.height(72.dp))
            }
        }

        (s.pairing as? PairingUi.Waiting)?.let {
            AlertDialog(
                onDismissRequest = {},
                title = { Text(stringResource(R.string.pairing_waiting_title)) },
                text = { Text(stringResource(R.string.pairing_waiting, it.laptopName)) },
                confirmButton = {},
                dismissButton = { TextButton(onClick = { Nutus.service?.cancelPairing() }) { Text(stringResource(R.string.cancel)) } },
            )
        }
        (s.pairing as? PairingUi.Confirm)?.let { c ->
            AlertDialog(
                onDismissRequest = {},
                title = { Text(stringResource(R.string.confirm_title)) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (c.duplicate) {
                            Text(stringResource(R.string.confirm_duplicate, c.laptopName), color = MaterialTheme.colorScheme.error)
                        }
                        Text(stringResource(R.string.confirm_code))
                        Text(
                            c.code.chunked(3).joinToString(" "),
                            style = MaterialTheme.typography.displaySmall,
                            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                        )
                        Text(stringResource(R.string.confirm_text, c.laptopName, c.fingerprint))
                    }
                },
                confirmButton = { Button(onClick = { confirmPairing(c.laptopName) }) { Text(stringResource(R.string.pair)) } },
                dismissButton = { TextButton(onClick = { Nutus.service?.decide(false) }) { Text(stringResource(R.string.reject)) } },
            )
        }
        if (creatingKey) CreateKeyDialog { creatingKey = false }
        if (addingCode) {
            AlertDialog(
                onDismissRequest = { addingCode = false },
                title = { Text(stringResource(R.string.codes_add_title)) },
                text = { Text(stringResource(R.string.codes_add_text)) },
                confirmButton = {
                    Button(onClick = { addingCode = false; startTotpScan() }) { Text(stringResource(R.string.totp_scan)) }
                },
                dismissButton = {
                    TextButton(onClick = {
                        addingCode = false
                        draft = TotpDraft("", "", Alg.HmacSha1, 6, 30, null)
                    }) { Text(stringResource(R.string.totp_manual)) }
                },
            )
        }
        draft?.let { d -> EnrolDialog(d) { draft = null } }
        forgetting?.let { l ->
            AlertDialog(
                onDismissRequest = { forgetting = null },
                title = { Text(stringResource(R.string.forget_title, l.name)) },
                text = { Text(stringResource(R.string.forget_text)) },
                confirmButton = {
                    Button(onClick = { Nutus.service?.forget(l.idHex); forgetting = null }) { Text(stringResource(R.string.forget)) }
                },
                dismissButton = { TextButton(onClick = { forgetting = null }) { Text(stringResource(R.string.cancel)) } },
            )
        }
    }

}
