// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.app.service

import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.ssh.SshKey
import dev.nutus.core.totp.TotpAccount
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update

/** Pairing as the UI shows it. */
sealed interface PairingUi {
    /** Code scanned; waiting for that laptop to connect. */
    data class Waiting(val laptopName: String) : PairingUi

    /** Handshake done; the user must accept or reject. */
    /**
     * `code`: the 6-digit code to type on the laptop. `duplicate`: another
     * paired laptop has this name (a laptop chooses its own).
     */
    data class Confirm(val laptopName: String, val fingerprint: String, val code: String, val duplicate: Boolean = false) : PairingUi
}

/** What the screen shows. */
data class UiState(
    val running: Boolean = false,
    val keystoreBacked: Boolean = true,
    val laptops: List<PairedLaptop> = emptyList(),
    val connectedLaptop: String? = null,
    val sessionSince: Long? = null,
    val lastPing: Long? = null,
    val pairing: PairingUi? = null,
    val error: String? = null,
    val notice: String? = null,
    val totpAccounts: List<TotpAccount> = emptyList(),
    val sshKeys: List<SshKey> = emptyList(),
    /** Passkeys and security-key credentials. */
    val fidoCredentials: List<dev.nutus.core.fido.FidoCredential> = emptyList(),
    /** Kill switch: automatic approvals paused. */
    val paused: Boolean = false,
    /** Away from Bluetooth: push distributor chosen, and laptops with an endpoint (pairing id hex). */
    val pushReady: Boolean = false,
    val pushEndpoints: Set<String> = emptySet(),
)

/** Process-wide link state, shared by the service and the UI. */
object Nutus {
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state

    @Volatile
    var service: NutusService? = null

    fun update(f: (UiState) -> UiState) = _state.update(f)

    private val pendingWakes = linkedSetOf<String>()

    /** Keeps a wake (the pairing id) that arrived before the service ran. */
    @Synchronized
    fun queueWake(instance: String) {
        if (pendingWakes.size < 16) pendingWakes += instance
    }

    @Synchronized
    fun takePendingWakes(): List<String> = pendingWakes.toList().also { pendingWakes.clear() }
}
