package com.openfreevpn.app.vpn

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import com.openfreevpn.app.data.model.UserPreferences
import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import com.openfreevpn.app.data.model.VpnServerDto
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import java.io.File

/**
 * Unified VPN controller routing every supported protocol (VLESS, VMess, Trojan,
 * Shadowsocks, Hysteria2, WireGuard, OpenVPN) through the single sing-box/libbox core
 * for 100% 16 KB page-size compliance on Android 15+.
 */
class VpnController(private val context: Context) {

    private val json = Json { ignoreUnknownKeys = true }

    fun connectWithFailover(candidates: List<VpnServer>, prefs: UserPreferences) {
        val singboxCandidates = candidates.filter { it.protocol.supportsSingBox }
        if (singboxCandidates.isEmpty()) {
            VpnEngineState.setError("Chưa có máy chủ khả dụng.")
            return
        }
        val dtos = singboxCandidates.map { s ->
            VpnServerDto(
                id = s.id,
                name = s.name,
                protocol = s.protocol.wireName,
                host = s.host,
                port = s.port,
                countryCode = s.countryCode,
                countryName = s.countryName,
                latencyMs = s.latencyMs,
                speedMbps = s.speedMbps,
                score = s.score,
                source = s.source,
                singboxOutbound = s.singboxOutboundJson?.let {
                    runCatching { json.parseToJsonElement(it).jsonObject }.getOrNull()
                },
                rawConfig = s.rawConfig,
                updatedAt = s.updatedAt,
            )
        }
        val payload = json.encodeToString(ListSerializer(VpnServerDto.serializer()), dtos)
        val intent = Intent(context, SingBoxVpnService::class.java).apply {
            action = SingBoxVpnService.ACTION_CONNECT_FAILOVER
            putExtra(SingBoxVpnService.EXTRA_CANDIDATES_JSON, payload)
            putExtra(SingBoxVpnService.EXTRA_DNS, prefs.selectedDns)
            putStringArrayListExtra(
                SingBoxVpnService.EXTRA_EXCLUDED_PACKAGES,
                ArrayList(prefs.excludedPackages),
            )
        }
        ContextCompat.startForegroundService(context, intent)
    }

    fun connect(server: VpnServer, prefs: UserPreferences) {
        if (!server.protocol.supportsSingBox) {
            VpnEngineState.setError("Giao thức chưa được hỗ trợ", server)
            return
        }
        val intent = Intent(context, SingBoxVpnService::class.java).apply {
            action = SingBoxVpnService.ACTION_CONNECT
            putExtra(SingBoxVpnService.EXTRA_SERVER_ID, server.id)
            putExtra(SingBoxVpnService.EXTRA_SERVER_NAME, server.name)
            putExtra(SingBoxVpnService.EXTRA_PROTOCOL, server.protocol.wireName)
            putExtra(SingBoxVpnService.EXTRA_HOST, server.host)
            putExtra(SingBoxVpnService.EXTRA_PORT, server.port)
            putExtra(SingBoxVpnService.EXTRA_COUNTRY_CODE, server.countryCode)
            putExtra(SingBoxVpnService.EXTRA_COUNTRY_NAME, server.countryName)
            putExtra(SingBoxVpnService.EXTRA_OUTBOUND_JSON, server.singboxOutboundJson)
            putExtra(SingBoxVpnService.EXTRA_RAW_CONFIG, server.rawConfig)
            putExtra(SingBoxVpnService.EXTRA_DNS, prefs.selectedDns)
            putStringArrayListExtra(
                SingBoxVpnService.EXTRA_EXCLUDED_PACKAGES,
                ArrayList(prefs.excludedPackages),
            )
        }
        ContextCompat.startForegroundService(context, intent)
    }

    fun disconnect() {
        val intent = Intent(context, SingBoxVpnService::class.java).apply {
            action = SingBoxVpnService.ACTION_DISCONNECT
        }
        runCatching { context.startService(intent) }
        VpnEngineState.setDisconnected()
    }

    fun saveOvpnProfileToCache(server: VpnServer): File? {
        if (server.protocol != VpnProtocol.OPENVPN || server.rawConfig.isBlank()) return null
        val dir = File(context.cacheDir, "ovpn").apply { mkdirs() }
        val safeName = server.id.replace(Regex("[^a-zA-Z0-9_-]"), "_")
        val file = File(dir, "$safeName.ovpn")
        file.writeText(server.rawConfig, Charsets.UTF_8)
        return file
    }
}
