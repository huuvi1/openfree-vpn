package com.openfreevpn.app.data.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject

@Serializable
data class ServerFeed(
    val version: Int = 1,
    val feed: String = "unified",
    @SerialName("generated_at") val generatedAt: String = "",
    val total: Int = 0,
    val protocols: Map<String, Int> = emptyMap(),
    val servers: List<VpnServerDto> = emptyList(),
)

@Serializable
data class VpnServerDto(
    val id: String,
    val name: String,
    val protocol: String,
    val host: String,
    val port: Int,
    @SerialName("country_code") val countryCode: String = "ZZ",
    @SerialName("country_name") val countryName: String = "Global",
    @SerialName("latency_ms") val latencyMs: Int? = null,
    @SerialName("speed_mbps") val speedMbps: Double? = null,
    val score: Int = 0,
    val source: String = "",
    @SerialName("singbox_outbound") val singboxOutbound: JsonObject? = null,
    @SerialName("raw_config") val rawConfig: String = "",
    @SerialName("updated_at") val updatedAt: String = "",
)

enum class VpnProtocol(val wireName: String, val displayName: String, val supportsSingBox: Boolean) {
    VLESS("vless", "VLESS", true),
    VMESS("vmess", "VMess", true),
    TROJAN("trojan", "Trojan", true),
    SHADOWSOCKS("shadowsocks", "Shadowsocks", true),
    HYSTERIA2("hysteria2", "Hysteria2", true),
    WIREGUARD("wireguard", "WireGuard", true),
    OPENVPN("openvpn", "OpenVPN", true),
    UNKNOWN("unknown", "Other", false);

    companion object {
        fun fromWire(value: String): VpnProtocol {
            return when (value.lowercase().trim()) {
                "vless" -> VLESS
                "vmess" -> VMESS
                "trojan" -> TROJAN
                "shadowsocks", "ss" -> SHADOWSOCKS
                "hysteria2", "hy2" -> HYSTERIA2
                "wireguard", "wg" -> WIREGUARD
                "openvpn", "ovpn" -> OPENVPN
                else -> UNKNOWN
            }
        }
    }
}

data class VpnServer(
    val id: String,
    val name: String,
    val protocol: VpnProtocol,
    val host: String,
    val port: Int,
    val countryCode: String,
    val countryName: String,
    val latencyMs: Int?,
    val speedMbps: Double?,
    val score: Int,
    val source: String,
    val singboxOutboundJson: String?,
    val rawConfig: String,
    val updatedAt: String,
    val isFavorite: Boolean = false,
    val isCustom: Boolean = false,
) {
    fun countryFlag(): String {
        val code = countryCode.uppercase()
        if (code.length != 2 || code == "ZZ" || !code.all { it in 'A'..'Z' }) return "🌐"
        val base = 0x1F1E6
        val first = Character.toChars(base + (code[0] - 'A'))
        val second = Character.toChars(base + (code[1] - 'A'))
        return String(first) + String(second)
    }
}

sealed interface ConnectionState {
    data object Disconnected : ConnectionState
    data class Connecting(
        val server: VpnServer,
        val statusDetail: String = "Đang thiết lập đường hầm...",
    ) : ConnectionState
    data class Connected(
        val server: VpnServer,
        val connectedAtEpochMs: Long,
        val engineLabel: String,
    ) : ConnectionState
    data object Disconnecting : ConnectionState
    data class Error(val message: String, val server: VpnServer? = null) : ConnectionState
}

data class TrafficStats(
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
)

data class UserPreferences(
    val vpnDisclosureAccepted: Boolean = false,
    val feedUrl: String = "",
    val selectedDns: String = "1.1.1.1",
    val excludedPackages: Set<String> = emptySet(),
    val selectedServerId: String? = null,
    val deviceId: String = "",
    val wgPrivateKey: String = "",
    val wgPublicKey: String = "",
    val oracleAssignedIp: String = "",
    val oracleEndpoint: String = "",
    val oracleServerPubKey: String = "",
)

data class DeviceWireGuardIdentity(
    val deviceId: String,
    val privateKey: String,
    val publicKey: String,
)
