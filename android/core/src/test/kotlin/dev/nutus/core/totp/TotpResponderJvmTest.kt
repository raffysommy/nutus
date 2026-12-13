// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.totp

import dev.nutus.core.Peer
import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.normalizeOrigin
import dev.nutus.core.parseOtpauth
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.FailureStatus
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.Storage
import dev.nutus.core.proto.TotpRequest
import dev.nutus.core.proto.TotpResponse
import dev.nutus.core.proto.Via
import dev.nutus.core.suggestTotpOrigins
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** TOTP rules through the Rust core, with a software HMAC in place of the Keystore. */
class TotpResponderJvmTest {
    private val ms = "https://login.microsoftonline.com"
    private val secret = "12345678901234567890".toByteArray()

    private fun account(alg: Alg = Alg.HmacSha1, digits: Int = 6) = TotpAccount(
        ByteArray(16) { 1 }, "Contoso", "Microsoft", alg, digits, 30, listOf(ms), 1_700_000_000, Storage.Tee,
    )

    private fun mac(a: TotpAccount, msg: ByteArray): ByteArray {
        val name = when (a.alg) {
            Alg.HmacSha256 -> "HmacSHA256"
            Alg.HmacSha512 -> "HmacSHA512"
            else -> "HmacSHA1"
        }
        val key = when (a.alg) {
            Alg.HmacSha256 -> "12345678901234567890123456789012".toByteArray()
            Alg.HmacSha512 -> "1234567890".repeat(7).take(64).toByteArray()
            else -> secret
        }
        return Mac.getInstance(name).apply { init(SecretKeySpec(key, name)) }.doFinal(msg)
    }

    private val laptop = PairedLaptop(ByteArray(16), "laptop", Peer(ByteArray(32), ByteArray(1184)), ByteArray(32), 0)

    private class Rig(
        val responder: TotpResponder,
        val events: MutableList<TotpEvent>,
        val asked: MutableList<String>,
    )

    private fun rig(
        time: Long = 1_234_567_890,
        sinceUnlock: Long? = 60,
        paused: Boolean = false,
        answer: Boolean? = true,
    ): Rig {
        val events = mutableListOf<TotpEvent>()
        val asked = mutableListOf<String>()
        val acc = account()
        val r = TotpResponder(
            accounts = { listOf(acc) },
            hmac = ::mac,
            now = { time },
            sinceUnlock = { sinceUnlock },
            unlockWindow = { 3600 },
            paused = { paused },
            approver = { _, _, _, why, done -> asked += why; done(answer) },
            record = { events += it },
        )
        return Rig(r, events, asked)
    }

    private fun ask(r: Rig, origin: String = ms, via: Via = Via.BLE, id: ByteArray = ByteArray(16) { 1 }): TotpResponse {
        var out: TotpResponse? = null
        r.responder.request(laptop, TotpRequest(id, origin), via) { out = it }
        return out ?: error("no reply")
    }

    @Test
    fun rfc6238Codes() {
        val r = rig().responder
        // RFC 6238 appendix B (8 digits), through the Kotlin path.
        for ((alg, t, code) in listOf(
            Triple(Alg.HmacSha1, 59L, "94287082"),
            Triple(Alg.HmacSha1, 1_111_111_109L, "07081804"),
            Triple(Alg.HmacSha256, 59L, "46119246"),
            Triple(Alg.HmacSha512, 59L, "90693936"),
        )) {
            // 59 s leaves 1 s: the phone returns the next code, so ask at the period's start.
            val start = t - t % 30
            assertEquals("$alg $t", code, r.code(account(alg, 8), start).code)
        }
    }

    @Test
    fun automaticWhenRecentlyUnlocked() {
        val r = rig()
        val c = ask(r) as TotpResponse.Code
        assertEquals(6, c.code.length)
        assertEquals("automatic", r.events.single().outcome)
        assertTrue(r.asked.isEmpty())
    }

    @Test
    fun refusals() {
        val r = rig()
        assertEquals(FailureStatus.Denied, (ask(r, origin = "https://evil.example") as TotpResponse.Failure).v1.status)
        assertEquals(FailureStatus.Denied, (ask(r, via = Via.NTFY) as TotpResponse.Failure).v1.status)
        assertEquals(FailureStatus.Denied, (ask(r, id = ByteArray(16)) as TotpResponse.Failure).v1.status)
        assertTrue(r.asked.isEmpty())
        assertTrue(r.events.all { it.outcome == "refused" })
    }

    @Test
    fun asksWhenLockedPausedOrOverTheLimit() {
        assertTrue(ask(rig(sinceUnlock = null)) is TotpResponse.Code)
        assertTrue(ask(rig(sinceUnlock = 4000, answer = false)) is TotpResponse.Failure)
        val timeout = ask(rig(paused = true, answer = null)) as TotpResponse.Failure
        assertEquals(FailureStatus.Timeout, timeout.v1.status)

        val r = rig()
        repeat(6) { ask(r) }
        assertTrue(r.asked.isEmpty())
        ask(r)
        assertEquals(1, r.asked.size)
        assertEquals(7, r.responder.codesLastHour(account().idHex))
    }

    @Test
    fun listsOnlyTotpAccounts() {
        val r = rig().responder
        assertEquals(1, r.keys(null).keys.size)
        assertEquals(listOf(ms), r.keys(Purpose.Totp).keys.single().totpOrigins)
        assertTrue(r.keys(Purpose.SshAuth).keys.isEmpty())
    }

    @Test
    fun enrolmentHelpers() {
        val o = parseOtpauth("otpauth://totp/Microsoft:alice@contoso.com?secret=JBSWY3DPEHPK3PXP&issuer=Microsoft")
        assertEquals("alice@contoso.com", o.account)
        assertEquals(listOf(ms, "https://login.live.com"), suggestTotpOrigins(o.issuer))
        assertEquals(ms, normalizeOrigin("Login.MicrosoftOnline.com"))
    }
}
