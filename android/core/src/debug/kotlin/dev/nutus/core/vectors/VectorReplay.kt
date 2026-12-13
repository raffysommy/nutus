// SPDX-License-Identifier: GPL-3.0-or-later
package dev.nutus.core.vectors

import dev.nutus.core.Identity
import dev.nutus.core.NutusException
import dev.nutus.core.Peer
import dev.nutus.core.decodeEnvelope
import dev.nutus.core.decodePairInit
import dev.nutus.core.decodePairingQr
import dev.nutus.core.encodeEnvelope
import dev.nutus.core.envelopeToJson
import dev.nutus.core.onewayOpen
import dev.nutus.core.onewaySealDeterministic
import dev.nutus.core.pairingInitiatorDeterministic
import dev.nutus.core.runVectorFile
import dev.nutus.core.sessionAcceptDeterministic
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * Replays protocol/vectors/ through the UniFFI bindings, in the phone's role:
 * pairing initiator, session responder, one-way receiver of requests and
 * sender of responses. Every frame produced on this side must match the
 * vector byte for byte. Debug builds only.
 */
object VectorReplay {
    val FILES = listOf(
        "cbor.json", "handshake-pair.json", "handshake-session.json", "handshake-oneway.json", "ble.json",
    )

    data class Result(val file: String, val vectors: Int, val checks: Int, val rustVectors: Int)

    class Mismatch(message: String) : AssertionError(message)

    /** Runs every file; `load` returns a file's JSON text. */
    fun runAll(load: (String) -> String): List<Result> = FILES.map { run(it, load(it)) }

    fun run(file: String, json: String): Result {
        val checks = Counter()
        val root = Json.parseToJsonElement(json).jsonObject
        if (file == "ble.json") return ble(root, json, checks)
        val vectors = root.getValue("vectors").jsonArray.map { it.jsonObject }
        for (v in vectors) {
            when (file) {
                "cbor.json" -> cbor(v, checks)
                "handshake-pair.json" -> pair(v, checks)
                "handshake-session.json" -> session(v, checks)
                "handshake-oneway.json" -> oneway(v, checks)
                else -> throw Mismatch("unknown file $file")
            }
        }
        // The Rust runner also plays the laptop's roles, on this device's CPU.
        val rust = runVectorFile(file, json).toInt()
        checks.expect(rust == vectors.size, "$file: Rust runner count")
        return Result(file, vectors.size, checks.n, rust)
    }

    private class Counter {
        var n = 0
        fun expect(ok: Boolean, what: String) {
            n++
            if (!ok) throw Mismatch(what)
        }
        fun bytes(got: ByteArray, wantHex: String, what: String) =
            expect(got.hex() == wantHex, "$what: got ${got.hex()}")
    }

    private fun cbor(v: JsonObject, c: Counter) {
        val name = v.str("name")
        val raw = v.str("cbor").unhex()
        val error = v["error"]?.jsonPrimitive?.content
        when (v.str("kind")) {
            "envelope" -> {
                if (error != null) {
                    val threw = try {
                        decodeEnvelope(raw); false
                    } catch (e: NutusException) {
                        true
                    }
                    c.expect(threw, "$name: expected $error")
                    return
                }
                val env = decodeEnvelope(raw)
                val json: JsonElement = Json.parseToJsonElement(envelopeToJson(env))
                c.expect(json == v.getValue("value"), "$name: decoded value differs: $json")
                val decodeOnly = v["decode_only"]?.jsonPrimitive?.boolean ?: false
                if (!decodeOnly) c.bytes(encodeEnvelope(env), v.str("cbor"), "$name: re-encoding")
            }
            "pairing-qr" -> {
                val qr = decodePairingQr(raw)
                val want = v.getValue("value").jsonObject
                c.bytes(qr.laptopX25519, want.str("laptop_x25519"), "$name: laptop_x25519")
                c.bytes(qr.laptopKemSha256, want.str("laptop_kem_sha256"), "$name: kem hash")
                c.expect(qr.laptopName == want.str("laptop_name"), "$name: laptop_name")
            }
            // pair-init, pair-resp, session-init: checked by the Rust runner.
        }
    }

    private fun identity(p: JsonObject, c: Counter): Identity {
        val id = Identity.fromSecrets(p.str("static_private").unhex(), p.str("kem_seed").unhex())
        c.bytes(id.x25519Public(), p.str("static_public"), "${p.str("device")}: static_public")
        return id
    }

    private fun messages(v: JsonObject) = v.getValue("messages").jsonArray.map { it.jsonObject }

    /** Transport messages after the handshake; `phoneIs` = "initiator" or "responder". */
    private fun transport(v: JsonObject, s: dev.nutus.core.Session, phoneIs: String, c: Counter) {
        messages(v).drop(2).forEachIndexed { i, m ->
            val payload = m.str("payload")
            if (m.str("sender") == phoneIs) {
                c.bytes(s.encrypt(payload.unhex()), m.str("frame"), "transport ${i + 2} frame")
            } else {
                c.bytes(s.decrypt(m.str("frame").unhex()), payload, "transport ${i + 2} payload")
            }
        }
    }

    private fun pair(v: JsonObject, c: Counter) {
        val (m1, m2) = messages(v)
        val phoneParty = v.getValue("initiator").jsonObject
        val laptopParty = v.getValue("responder").jsonObject
        val phone = identity(phoneParty, c)
        identity(laptopParty, c)
        val qr = decodePairingQr(v.str("qr").unhex())
        val fromText = dev.nutus.core.parsePairingQrText(v.str("qr_text"))
        c.expect(
            fromText.laptopX25519.contentEquals(qr.laptopX25519) &&
                fromText.laptopKemSha256.contentEquals(qr.laptopKemSha256) &&
                fromText.pairingSecret.contentEquals(qr.pairingSecret) &&
                fromText.copy(laptopX25519 = qr.laptopX25519, laptopKemSha256 = qr.laptopKemSha256,
                    pairingSecret = qr.pairingSecret) == qr,
            "qr_text decodes to qr",
        )
        val name = decodePairInit(m1.str("payload").unhex()).phoneName
        val initiator = pairingInitiatorDeterministic(
            phone, qr, name, phoneParty.str("ephemeral_private").unhex(),
        )
        c.bytes(initiator.firstFrame(), m1.str("frame"), "pair-1 frame")
        val result = initiator.finish(m2.str("frame").unhex())
        c.bytes(result.laptop.x25519, laptopParty.str("static_public"), "paired laptop key")
        c.bytes(result.session.handshakeHash(), v.str("handshake_hash"), "handshake hash")
        transport(v, result.session, "initiator", c)
    }

    private fun session(v: JsonObject, c: Counter) {
        val (m1, m2) = messages(v)
        val laptop = identity(v.getValue("initiator").jsonObject, c)
        val phoneParty = v.getValue("responder").jsonObject
        val phone = identity(phoneParty, c)
        val accepted = sessionAcceptDeterministic(
            phone, laptop.peer(), m1.str("frame").unhex(), phoneParty.str("ephemeral_private").unhex(),
        )
        c.bytes(accepted.frame, m2.str("frame"), "session-2 frame")
        c.bytes(accepted.session.handshakeHash(), v.str("handshake_hash"), "handshake hash")
        transport(v, accepted.session, "responder", c)
    }

    private fun oneway(v: JsonObject, c: Counter) {
        val m = messages(v).single()
        val sender = v.getValue("initiator").jsonObject
        val receiver = v.getValue("responder").jsonObject
        if (sender.str("device") == "phone") {
            val phone = identity(sender, c)
            val laptop: Peer = identity(receiver, c).peer()
            val frame = onewaySealDeterministic(
                phone, laptop, m.str("payload").unhex(),
                sender.str("ephemeral_private").unhex(), v.str("kem_encaps_rand").unhex(),
            )
            c.bytes(frame, m.str("frame"), "${v.str("name")}: frame")
        } else {
            val phone = identity(receiver, c)
            val payload = onewayOpen(phone, sender.str("static_public").unhex(), m.str("frame").unhex())
            c.bytes(payload, m.str("payload"), "${v.str("name")}: payload")
        }
    }

    /** BLE link layer through the bindings; the Rust runner counts checks here. */
    private fun ble(root: JsonObject, json: String, c: Counter): Result {
        var n = 0
        for (v in root.getValue("fragmentation").jsonArray.map { it.jsonObject }) {
            val name = v.str("name")
            val seq = v.str("seq_start").toInt().toUShort()
            val f = dev.nutus.core.BleFragmenter(v.str("att_mtu").toUInt()).apply { setNextSeq(seq) }
            val frags = f.fragment(v.str("frame").unhex()).map { it.hex() }
            val want = v.getValue("fragments").jsonArray.map { it.jsonPrimitive.content }
            c.expect(frags == want, "ble: $name: fragments")
            val r = dev.nutus.core.BleReassembler().apply { setNextSeq(seq) }
            val out = want.mapNotNull { r.push(it.unhex()) }
            c.expect(out.size == 1 && out[0].hex() == v.str("frame"), "ble: $name: reassembly")
            n++
        }
        for (v in root.getValue("reassembly_errors").jsonArray.map { it.jsonObject }) {
            val r = dev.nutus.core.BleReassembler()
            val frags = v.getValue("fragments").jsonArray.map { it.jsonPrimitive.content.unhex() }
            frags.dropLast(1).forEach { r.push(it) }
            c.expect(runCatching { r.push(frags.last()) }.isFailure, "ble: ${v.str("name")}: must fail")
            n++
        }
        for (v in root.getValue("adv_tags").jsonArray.map { it.jsonObject }) {
            val tag = dev.nutus.core.bleAdvTag(v.str("adv_key").unhex(), v.str("unix_time").toULong())
            c.bytes(tag, v.str("tag"), "ble: adv tag at ${v.str("unix_time")}")
            n++
        }
        for (v in root.getValue("pairing_adv_tags").jsonArray.map { it.jsonObject }) {
            c.bytes(dev.nutus.core.blePairingAdvTag(v.str("pairing_secret").unhex()), v.str("tag"), "ble: pairing tag")
            n++
        }
        val rust = runVectorFile("ble.json", json).toInt()
        c.expect(rust >= n, "ble.json: Rust runner count")
        return Result("ble.json", n, c.n, rust)
    }

    private fun JsonObject.str(key: String): String = getValue(key).jsonPrimitive.content

    private fun String.unhex(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
}
