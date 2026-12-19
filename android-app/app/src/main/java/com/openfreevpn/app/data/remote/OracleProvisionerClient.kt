package com.openfreevpn.app.data.remote

import android.annotation.SuppressLint
import com.openfreevpn.app.BuildConfig
import com.openfreevpn.app.data.model.DeviceWireGuardIdentity
import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

@Serializable
data class OracleRegisterRequest(
    @SerialName("device_id") val deviceId: String,
    @SerialName("public_key") val publicKey: String,
)

@Serializable
data class OracleRegisterResponse(
    val endpoint: String,
    @SerialName("server_public_key") val serverPublicKey: String,
    @SerialName("assigned_ip") val assignedIp: String,
    val dns: List<String> = listOf("1.1.1.1", "1.0.0.1"),
    val mtu: Int = 1380,
    val keepalive: Int = 25,
    @SerialName("allowed_ips") val allowedIps: List<String> = listOf("0.0.0.0/0", "::/0"),
)

/**
 * Registers this device's locally generated WireGuard public key with the Oracle Singapore
 * provisioning API over TLS pinned to the exact SHA-256 fingerprint of the VPS certificate.
 */
class OracleProvisionerClient(
    private val baseUrl: String = BuildConfig.ORACLE_API_BASE_URL,
    private val apiKey: String = BuildConfig.ORACLE_API_KEY,
    private val pinnedSha256: String = BuildConfig.ORACLE_CERT_SHA256,
) {
    private val json = Json { ignoreUnknownKeys = true }
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    private val client: OkHttpClient by lazy { buildPinnedClient(pinnedSha256) }

    suspend fun registerDevice(identity: DeviceWireGuardIdentity): Result<OracleRegisterResponse> =
        withContext(Dispatchers.IO) {
            runCatching {
                val payload = json.encodeToString(
                    OracleRegisterRequest.serializer(),
                    OracleRegisterRequest(deviceId = identity.deviceId, publicKey = identity.publicKey),
                )
                val request = Request.Builder()
                    .url("${baseUrl.trimEnd('/')}/v1/peers/register")
                    .header("X-Api-Key", apiKey)
                    .post(payload.toRequestBody(jsonMediaType))
                    .build()

                client.newCall(request).execute().use { response ->
                    val body = response.body?.string().orEmpty()
                    check(response.isSuccessful) {
                        "Oracle VPS trả lỗi HTTP ${response.code}: $body"
                    }
                    json.decodeFromString(OracleRegisterResponse.serializer(), body)
                }
            }
        }

    companion object {
        const val ORACLE_SERVER_ID = "oracle-sg-official"
        const val ORACLE_SERVER_NAME = "⭐ Oracle Singapore (Chính thức)"

        fun buildPlaceholderOrReadyServer(
            privateKey: String = "",
            assignedIp: String = "",
            endpoint: String = BuildConfig.ORACLE_WG_ENDPOINT,
            serverPubKey: String = BuildConfig.ORACLE_WG_SERVER_PUBKEY,
            latencyMs: Int? = null,
        ): VpnServer {
            val host = endpoint.substringBeforeLast(":")
            val port = endpoint.substringAfterLast(":").toIntOrNull() ?: 51820
            val rawConfig = if (privateKey.isNotBlank() && assignedIp.isNotBlank()) {
                val encPriv = URLEncoder.encode(privateKey, "UTF-8")
                val encPub = URLEncoder.encode(serverPubKey, "UTF-8")
                val encAddr = URLEncoder.encode(assignedIp, "UTF-8")
                "wireguard://$encPriv@$host:$port?publickey=$encPub&address=$encAddr&mtu=1380#Oracle-SG"
            } else {
                // Will be auto-provisioned on connect via OracleProvisionerClient
                ""
            }
            return VpnServer(
                id = ORACLE_SERVER_ID,
                name = ORACLE_SERVER_NAME,
                protocol = VpnProtocol.WIREGUARD,
                host = host,
                port = port,
                countryCode = "SG",
                countryName = "Singapore",
                latencyMs = latencyMs,
                speedMbps = null,
                score = 9_999_999,
                source = "oracle_official",
                singboxOutboundJson = null,
                rawConfig = rawConfig,
                updatedAt = Instant.now().toString(),
                isFavorite = true,
                isCustom = true,
            )
        }

        private fun normalizeFingerprint(fp: String): String =
            fp.replace(":", "").trim().uppercase()

        @SuppressLint("CustomX509TrustManager")
        private fun buildPinnedClient(expectedFingerprint: String): OkHttpClient {
            val normalizedExpected = normalizeFingerprint(expectedFingerprint)
            val trustManager = object : X509TrustManager {
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = Unit
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                    val leaf = chain.firstOrNull()
                        ?: throw CertificateException("Empty server certificate chain")
                    val digest = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
                    val actual = digest.joinToString("") { "%02X".format(it) }
                    if (actual != normalizedExpected) {
                        throw CertificateException("Oracle VPS certificate SHA-256 mismatch!")
                    }
                }
            }
            val sslContext = SSLContext.getInstance("TLS").apply {
                init(null, arrayOf<TrustManager>(trustManager), SecureRandom())
            }
            val expectedHost = BuildConfig.ORACLE_WG_ENDPOINT.substringBeforeLast(":")
            return OkHttpClient.Builder()
                .sslSocketFactory(sslContext.socketFactory, trustManager)
                .hostnameVerifier { hostname, _ -> hostname == expectedHost }
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(15, TimeUnit.SECONDS)
                .build()
        }
    }
}
