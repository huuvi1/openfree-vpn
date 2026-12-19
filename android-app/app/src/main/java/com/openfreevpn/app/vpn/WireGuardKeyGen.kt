package com.openfreevpn.app.vpn

import java.math.BigInteger
import java.security.SecureRandom
import java.util.Base64

data class WireGuardKeyPair(
    val privateKey: String,
    val publicKey: String,
)

/**
 * Pure-Kotlin RFC 7748 X25519 (Curve25519) keypair generator for WireGuard.
 * Zero native dependencies; matches `wg genkey` / `wg pubkey` bit-for-bit.
 */
object WireGuardKeyGen {

    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)
    private val BASE_POINT = ByteArray(32).also { it[0] = 9 }
    private val secureRandom = SecureRandom()

    fun generateKeyPair(): WireGuardKeyPair {
        val priv = ByteArray(32)
        secureRandom.nextBytes(priv)
        clampPrivateKey(priv)
        val pub = scalarMult(priv, BASE_POINT)
        val enc = Base64.getEncoder()
        return WireGuardKeyPair(
            privateKey = enc.encodeToString(priv),
            publicKey = enc.encodeToString(pub),
        )
    }

    fun derivePublicKey(privateKeyBase64: String): String {
        val priv = Base64.getDecoder().decode(privateKeyBase64.trim())
        require(priv.size == 32) { "WireGuard private key must be 32 bytes" }
        val pub = scalarMult(priv, BASE_POINT)
        return Base64.getEncoder().encodeToString(pub)
    }

    internal fun clampPrivateKey(k: ByteArray) {
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()
    }

    internal fun scalarMult(scalar: ByteArray, uBytes: ByteArray): ByteArray {
        val k = scalar.copyOf(32)
        clampPrivateKey(k)

        val x1 = decodeUCoordinate(uBytes)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = (k[t ushr 3].toInt() ushr (t and 7)) and 1
            swap = swap xor kt
            if (swap != 0) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = kt

            val a = modP(x2.add(z2))
            val aa = modP(a.multiply(a))
            val b = modP(x2.subtract(z2))
            val bb = modP(b.multiply(b))
            val e = modP(aa.subtract(bb))
            val c = modP(x3.add(z3))
            val d = modP(x3.subtract(z3))
            val da = modP(d.multiply(a))
            val cb = modP(c.multiply(b))
            val daPlusCb = modP(da.add(cb))
            val daMinusCb = modP(da.subtract(cb))
            x3 = modP(daPlusCb.multiply(daPlusCb))
            z3 = modP(x1.multiply(modP(daMinusCb.multiply(daMinusCb))))
            x2 = modP(aa.multiply(bb))
            z2 = modP(e.multiply(modP(aa.add(modP(A24.multiply(e))))))
        }

        if (swap != 0) {
            val tmpX = x2; x2 = x3; x3 = tmpX
            val tmpZ = z2; z2 = z3; z3 = tmpZ
        }

        val result = modP(x2.multiply(z2.modInverse(P)))
        return encodeUCoordinate(result)
    }

    private fun modP(x: BigInteger): BigInteger {
        var r = x.mod(P)
        if (r.signum() < 0) r = r.add(P)
        return r
    }

    private fun decodeUCoordinate(u: ByteArray): BigInteger {
        val copy = u.copyOf(32)
        copy[31] = (copy[31].toInt() and 0x7F).toByte()
        // Little-endian bytes -> BigInteger
        val be = ByteArray(32)
        for (i in 0 until 32) {
            be[31 - i] = copy[i]
        }
        return modP(BigInteger(1, be))
    }

    private fun encodeUCoordinate(u: BigInteger): ByteArray {
        val normalized = modP(u)
        val be = normalized.toByteArray()
        val out = ByteArray(32)
        val start = if (be.size > 32) be.size - 32 else 0
        val len = minOf(be.size, 32)
        for (i in 0 until len) {
            val byteVal = be[be.size - 1 - i]
            out[i] = byteVal
        }
        return out
    }
}
