package com.openfreevpn.app.data.remote

import android.util.Base64
import com.openfreevpn.app.data.model.ServerFeed
import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.Request
import java.security.MessageDigest
import java.time.Instant
import java.util.concurrent.TimeUnit

class ServerFeedClient(
    private val okHttpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build(),
) {
    private val json = Json { ignoreUnknownKeys = true }
    private val remoteRegex = Regex("""^\s*remote\s+(\S+)\s+(\d+)""", setOf(RegexOption.MULTILINE, RegexOption.IGNORE_CASE))

    suspend fun fetchAggregatedFeed(feedUrl: String): Result<List<VpnServer>> = withContext(Dispatchers.IO) {
        runCatching {
            val request = Request.Builder()
                .url(feedUrl)
                .header("User-Agent", "OpenFreeVPN-Android/1.0")
                .build()
            okHttpClient.newCall(request).execute().use { response ->
                check(response.isSuccessful) { "HTTP ${response.code}" }
                val body = response.body?.string().orEmpty()
                val feed = json.decodeFromString(ServerFeed.serializer(), body)
                feed.servers.map { dto ->
                    VpnServer(
                        id = dto.id,
                        name = dto.name,
                        protocol = VpnProtocol.fromWire(dto.protocol),
                        host = dto.host,
                        port = dto.port,
                        countryCode = dto.countryCode,
                        countryName = dto.countryName,
                        latencyMs = dto.latencyMs,
                        speedMbps = dto.speedMbps,
                        score = dto.score,
                        source = dto.source,
                        singboxOutboundJson = dto.singboxOutbound?.toString(),
                        rawConfig = dto.rawConfig,
                        updatedAt = dto.updatedAt,
                    )
                }
            }
        }
    }

    /** Fallback direct fetch from public multi-protocol GitHub feeds so sing-box servers work immediately. */
    suspend fun fetchPublicMultiProtocolFallback(maxTotal: Int = 60, maxPerProtocol: Int = 15): Result<List<VpnServer>> =
        withContext(Dispatchers.IO) {
            runCatching {
                val sources = listOf(
                    "barryfar_direct" to "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
                    "mahdibland_direct" to "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge_base64.txt",
                )
                val collected = mutableListOf<VpnServer>()
                for ((name, url) in sources) {
                    runCatching {
                        val req = Request.Builder()
                            .url(url)
                            .header("User-Agent", "OpenFreeVPN-Android/1.0")
                            .build()
                        okHttpClient.newCall(req).execute().use { response ->
                            if (!response.isSuccessful) return@use
                            val body = response.body?.string().orEmpty()
                            collected.addAll(ClientUriParser.parseSubscription(body, source = name))
                        }
                    }
                }
                val deduped = collected
                    .filter { it.protocol.supportsSingBox && it.singboxOutboundJson != null }
                    .distinctBy { Triple(it.protocol, it.host.lowercase(), it.port) }

                // Balance evenly across protocols
                val byProto = deduped.groupBy { it.protocol }
                val protoKeys = byProto.keys.sortedBy { it.ordinal }
                val indices = protoKeys.associateWith { 0 }.toMutableMap()
                val protoCounts = protoKeys.associateWith { 0 }.toMutableMap()
                val selected = mutableListOf<VpnServer>()

                while (selected.size < maxTotal) {
                    var progressed = false
                    for (proto in protoKeys) {
                        if (selected.size >= maxTotal) break
                        if ((protoCounts[proto] ?: 0) >= maxPerProtocol) continue
                        val list = byProto[proto].orEmpty()
                        val idx = indices[proto] ?: 0
                        if (idx < list.size) {
                            selected.add(list[idx])
                            indices[proto] = idx + 1
                            protoCounts[proto] = (protoCounts[proto] ?: 0) + 1
                            progressed = true
                        }
                    }
                    if (!progressed) break
                }
                check(selected.isNotEmpty()) { "Không tải được danh sách máy chủ công khai" }
                selected
            }
        }

    /** Fallback direct fetch from VPNGate so the app works immediately without custom backend setup. */
    suspend fun fetchVpnGateDirect(limit: Int = 50): Result<List<VpnServer>> = withContext(Dispatchers.IO) {
        runCatching {
            val request = Request.Builder()
                .url("https://www.vpngate.net/api/iphone/")
                .header("User-Agent", "OpenFreeVPN-Android/1.0")
                .build()
            okHttpClient.newCall(request).execute().use { response ->
                check(response.isSuccessful) { "VPNGate HTTP ${response.code}" }
                val body = response.body?.string().orEmpty()
                parseVpnGateCsv(body, limit)
            }
        }
    }

    suspend fun fetchSubscriptionUrl(url: String): Result<List<VpnServer>> = withContext(Dispatchers.IO) {
        runCatching {
            val request = Request.Builder()
                .url(url.trim())
                .header("User-Agent", "OpenFreeVPN-Android/1.0")
                .build()
            okHttpClient.newCall(request).execute().use { response ->
                check(response.isSuccessful) { "HTTP ${response.code}" }
                val body = response.body?.string().orEmpty()
                ClientUriParser.parseSubscription(body, source = "custom")
            }
        }
    }

    private fun parseVpnGateCsv(csv: String, limit: Int): List<VpnServer> {
        val now = Instant.now().toString()
        val parsed = mutableListOf<VpnServer>()
        for (line in csv.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("*") || trimmed.startsWith("#")) continue
            val cols = trimmed.split(",")
            if (cols.size < 15) continue
            val hostname = cols[0].trim()
            val ip = cols[1].trim()
            val score = cols[2].trim().toIntOrNull() ?: 0
            val ping = cols[3].trim().toIntOrNull()?.takeIf { it > 0 }
            val speedMbps = cols[4].trim().toLongOrNull()?.takeIf { it > 0 }?.let { it / 1_000_000.0 }
            val countryLong = cols[5].trim().ifEmpty { "Unknown" }
            val countryShort = cols[6].trim().uppercase().take(2).ifEmpty { "ZZ" }
            val b64 = cols[14].trim()
            if (b64.isEmpty()) continue
            val ovpn = runCatching {
                String(Base64.decode(b64, Base64.DEFAULT), Charsets.UTF_8)
            }.getOrNull() ?: continue
            val match = remoteRegex.find(ovpn)
            val host = match?.groupValues?.get(1) ?: ip
            val port = match?.groupValues?.get(2)?.toIntOrNull() ?: 1194
            if (host.isEmpty()) continue

            val idRaw = "openvpn|$host|$port"
            val id = MessageDigest.getInstance("SHA-1").digest(idRaw.toByteArray())
                .joinToString("") { "%02x".format(it) }.take(16)

            parsed.add(
                VpnServer(
                    id = id,
                    name = "$countryLong · $hostname",
                    protocol = VpnProtocol.OPENVPN,
                    host = host,
                    port = port,
                    countryCode = countryShort,
                    countryName = countryLong,
                    latencyMs = ping,
                    speedMbps = speedMbps,
                    score = score,
                    source = "vpngate_direct",
                    singboxOutboundJson = null,
                    rawConfig = ovpn,
                    updatedAt = now,
                )
            )
        }
        return parsed.sortedByDescending { it.score }.take(limit)
    }
}
