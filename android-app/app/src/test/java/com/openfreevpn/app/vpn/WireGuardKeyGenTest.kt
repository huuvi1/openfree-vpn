package com.openfreevpn.app.vpn

import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Base64

class WireGuardKeyGenTest {

    @Test
    fun matchesRfc7748TestVector() {
        // Official RFC 7748 Section 6.1 X25519 test vector
        val scalarHex = "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
        val uHex = "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
        val expectedHex = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"

        val result = WireGuardKeyGen.scalarMult(hexToBytes(scalarHex), hexToBytes(uHex))
        assertEquals(expectedHex, bytesToHex(result))
    }

    @Test
    fun generatedKeyPairRoundTrips() {
        val kp = WireGuardKeyGen.generateKeyPair()
        val privBytes = Base64.getDecoder().decode(kp.privateKey)
        val pubBytes = Base64.getDecoder().decode(kp.publicKey)
        assertEquals(32, privBytes.size)
        assertEquals(32, pubBytes.size)
        assertEquals(kp.publicKey, WireGuardKeyGen.derivePublicKey(kp.privateKey))
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }
}
