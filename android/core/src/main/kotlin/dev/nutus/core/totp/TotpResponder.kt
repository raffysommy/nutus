// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.totp

import dev.nutus.core.link.PairedLaptop
import dev.nutus.core.link.toHex
import dev.nutus.core.proto.Alg
import dev.nutus.core.proto.Decision
import dev.nutus.core.proto.Failure
import dev.nutus.core.proto.FailureStatus
import dev.nutus.core.proto.KeyInfo
import dev.nutus.core.proto.KeyOrigin
import dev.nutus.core.proto.Keys
import dev.nutus.core.proto.Protection
import dev.nutus.core.proto.Purpose
import dev.nutus.core.proto.Storage
import dev.nutus.core.proto.TotpFacts
import dev.nutus.core.proto.TotpRequest
import dev.nutus.core.proto.TotpResponse
import dev.nutus.core.proto.Via
import dev.nutus.core.totpCodeTime
import dev.nutus.core.totpCounterBytes
import dev.nutus.core.totpPolicy
import dev.nutus.core.totpTruncate

/** A TOTP account. The secret is not here: it lives in a Keystore HMAC key. */
class TotpAccount(
    val id: ByteArray,
    val label: String,
    val issuer: String,
    val alg: Alg,
    val digits: Int,
    val period: Int,
    /** Normalised origins (`https://host[:port]`). */
    val origins: List<String>,
    /** Unix time of enrolment. */
    val created: Long,
    val storage: Storage,
) {
    val idHex: String get() = id.toHex()

    fun keyInfo(): KeyInfo = KeyInfo(
        keyId = id,
        alg = alg,
        purpose = Purpose.Totp,
        protection = Protection.AppPolicy,
        storage = storage,
        origin = KeyOrigin.Imported,
        label = label,
        created = created.toULong(),
        publicKey = null,
        totpOrigins = origins,
        retiring = false,
    )
}

/** What happened to a TOTP request, for the notification and the audit log. */
data class TotpEvent(
    val time: Long,
    val laptop: String,
    val account: String,
    val origin: String,
    /** `automatic`, `approved`, `denied`, `timeout`, `refused` or `error`. */
    val outcome: String,
    val reason: String? = null,
)

/** Asks the user to approve one request; calls `done` exactly once. */
fun interface Approver {
    fun ask(laptop: PairedLaptop, account: TotpAccount, origin: String, why: String, done: (Boolean?) -> Unit)
}

/**
 * The phone's TOTP rules (docs/design/features.md, "TOTP autofill"): known account,
 * allow-listed origin, BLE only, policy from the Rust core (unlock window,
 * 6 codes per hour, kill switch), otherwise ask. The HMAC comes from
 * `hmac` (the Keystore in the app, a plain HMAC in tests).
 */
class TotpResponder(
    private val accounts: () -> List<TotpAccount>,
    private val hmac: (TotpAccount, ByteArray) -> ByteArray,
    /** Unix seconds, preferably network time. */
    private val now: () -> Long,
    /** Seconds since the last unlock or biometric, or null if unknown. */
    private val sinceUnlock: () -> Long?,
    private val unlockWindow: () -> Long,
    private val paused: () -> Boolean,
    private val approver: Approver,
    private val record: (TotpEvent) -> Unit,
) {
    /** Times codes were given, per account (hex id). */
    private val given = HashMap<String, ArrayDeque<Long>>()

    fun keys(purpose: Purpose?): Keys =
        Keys(if (purpose == null || purpose == Purpose.Totp) accounts().map { it.keyInfo() } else emptyList())

    /** Codes given for an account in the past hour. */
    @Synchronized
    fun codesLastHour(idHex: String): Int {
        val t = now()
        val q = given[idHex] ?: return 0
        while (q.isNotEmpty() && q.first() <= t - 3600) q.removeFirst()
        return q.size
    }

    /** Restores rate-limit history (unix times per account), e.g. after a restart. */
    @Synchronized
    fun restore(history: Map<String, List<Long>>) {
        history.forEach { (id, times) -> given[id] = ArrayDeque(times.sorted()) }
    }

    @Synchronized
    fun history(): Map<String, List<Long>> = given.mapValues { it.value.toList() }

    fun request(laptop: PairedLaptop, req: TotpRequest, via: Via, reply: (TotpResponse) -> Unit) {
        val account = accounts().firstOrNull { it.id.contentEquals(req.accountId) }
        val origin = req.origin
        if (account == null) {
            reply(failure(FailureStatus.Denied, "unknown account"))
            record(TotpEvent(now(), laptop.name, req.accountId.toHex(), origin, "refused", "unknown account"))
            return
        }
        val facts = TotpFacts(
            via = via,
            originAllowed = origin in account.origins,
            sinceUnlock = sinceUnlock()?.toULong(),
            unlockWindow = unlockWindow().toULong(),
            codesLastHour = codesLastHour(account.idHex).toUInt(),
            paused = paused(),
        )
        when (val d = totpPolicy(facts)) {
            is Decision.Allow -> give(laptop, account, origin, "automatic", null, reply)
            is Decision.Refuse -> {
                reply(failure(FailureStatus.Denied, d.why))
                record(TotpEvent(now(), laptop.name, account.label, origin, "refused", d.why))
            }
            is Decision.Ask -> approver.ask(laptop, account, origin, d.why) { ok ->
                when (ok) {
                    true -> give(laptop, account, origin, "approved", d.why, reply)
                    false -> {
                        reply(failure(FailureStatus.Denied, "declined on the phone"))
                        record(TotpEvent(now(), laptop.name, account.label, origin, "denied", d.why))
                    }
                    null -> {
                        reply(failure(FailureStatus.Timeout, null))
                        record(TotpEvent(now(), laptop.name, account.label, origin, "timeout", d.why))
                    }
                }
            }
        }
    }

    private fun give(
        laptop: PairedLaptop,
        account: TotpAccount,
        origin: String,
        outcome: String,
        why: String?,
        reply: (TotpResponse) -> Unit,
    ) {
        val r = try {
            code(account, now())
        } catch (e: Exception) {
            reply(failure(FailureStatus.Error, "keystore: ${e.message}"))
            record(TotpEvent(now(), laptop.name, account.label, origin, "error", e.message))
            return
        }
        synchronized(this) { given.getOrPut(account.idHex) { ArrayDeque() }.addLast(now()) }
        reply(r)
        record(TotpEvent(now(), laptop.name, account.label, origin, outcome, why))
    }

    /** The code to give at `unixTime` (the next one when fewer than 5 s remain). */
    fun code(account: TotpAccount, unixTime: Long): TotpResponse.Code {
        val t = totpCodeTime(unixTime.toULong(), account.period.toUInt())
        val mac = hmac(account, totpCounterBytes(t.counter))
        try {
            return TotpResponse.Code(totpTruncate(mac, account.digits.toUInt()), t.validFor)
        } finally {
            mac.fill(0)
        }
    }

    private fun failure(status: FailureStatus, reason: String?) = TotpResponse.Failure(Failure(status, reason))
}
