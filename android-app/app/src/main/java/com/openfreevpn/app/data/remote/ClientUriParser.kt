package com.openfreevpn.app.data.remote

import android.util.Base64
import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.time.Instant

object ClientUriParser {

    private val json = Json { ignoreUnknownKeys = true }
    private val supportedSchemes = listOf(
        "vmess://", "vless://", "trojan://", "ss://", "hy2://", "hysteria2://", "wireguard://", "wg://"
    )

    fun parseSubscription(rawText: String, source: String = "custom"): List<VpnServer> {
        val decoded = decodeSubscriptionIfNeeded(rawText)
        return decoded.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .mapNotNull { parseUri(it, source) }
            .toList()
    }

    fun decodeSubscriptionIfNeeded(rawText: String): String {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return ""
        if (supportedSchemes.any { trimmed.contains(it, ignoreCase = true) }) return trimmed
        return runCatching {
            val decoded = decodeBase64(trimmed)
            if (supportedSchemes.any { decoded.contains(it, ignoreCase = true) }) decoded else trimmed
        }.getOrDefault(trimmed)
    }

    fun parseUri(uri: String, source: String = "custom"): VpnServer? {
        val clean = uri.trim()
        val lower = clean.lowercase()
        return runCatching {
            when {
                lower.startsWith("vmess://") -> parseVmess(clean, source)
                lower.startsWith("vless://") -> parseVless(clean, source)
                lower.startsWith("trojan://") -> parseTrojan(clean, source)
                lower.startsWith("ss://") -> parseShadowsocks(clean, source)
                lower.startsWith("hy2://") || lower.startsWith("hysteria2://") -> parseHysteria2(clean, source)
                lower.startsWith("wireguard://") || lower.startsWith("wg://") -> parseWireGuard(clean, source)
                else -> null
            }
        }.getOrNull()
    }

    private fun parseVmess(uri: String, source: String): VpnServer? {
        val body = uri.removePrefix("vmess://").substringBefore("#").trim()
        val obj = json.parseToJsonElement(decodeBase64(body)).jsonObject
        val host = obj["add"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
        val port = obj["port"]?.jsonPrimitive?.intOrNull
            ?: obj["port"]?.jsonPrimitive?.contentOrNull?.toIntOrNull()
            ?: return null
        val uuid = obj["id"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
        if (host.isEmpty() || uuid.isEmpty() || port !in 1..65535) return null

        val name = obj["ps"]?.jsonPrimitive?.contentOrNull?.trim().takeUnless { it.isNullOrEmpty() }
            ?: "VMess $host:$port"
        val net = obj["net"]?.jsonPrimitive?.contentOrNull?.lowercase() ?: "tcp"
        val tlsFlag = obj["tls"]?.jsonPrimitive?.contentOrNull?.lowercase().orEmpty()
        val wsHost = obj["host"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
        val sni = obj["sni"]?.jsonPrimitive?.contentOrNull?.trim().takeUnless { it.isNullOrEmpty() }
            ?: wsHost.ifEmpty { host }
        val path = obj["path"]?.jsonPrimitive?.contentOrNull?.trim().takeUnless { it.isNullOrEmpty() } ?: "/"
        val aid = obj["aid"]?.jsonPrimitive?.intOrNull ?: 0
        val scy = obj["scy"]?.jsonPrimitive?.contentOrNull?.trim().takeUnless { it.isNullOrEmpty() } ?: "auto"

        val outbound = buildJsonObject {
            put("type", "vmess")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("uuid", uuid)
            put("security", scy)
            put("alter_id", aid)
            if (tlsFlag == "tls") {
                put("tls", buildJsonObject {
                    put("enabled", true)
                    put("server_name", sni)
                    put("insecure", true)
                })
            }
            buildTransport(net, wsHost, path, path)?.let { put("transport", it) }
        }

        return VpnServer(
            id = makeId("vmess", host, port, uuid.take(8)),
            name = name,
            protocol = VpnProtocol.VMESS,
            host = host,
            port = port,
            countryCode = "ZZ",
            countryName = "Custom",
            latencyMs = null,
            speedMbps = null,
            score = 0,
            source = source,
            singboxOutboundJson = outbound.toString(),
            rawConfig = uri,
            updatedAt = Instant.now().toString(),
            isCustom = source == "custom",
        )
    }

    private fun parseVless(uri: String, source: String): VpnServer? {
        val parsed = URI(uri)
        val uuid = urlDecode(parsed.userInfo.orEmpty()).trim()
        val host = parsed.host.orEmpty().trim()
        val port = if (parsed.port > 0) parsed.port else 443
        if (uuid.isEmpty() || host.isEmpty()) return null

        val params = parseQuery(parsed.rawQuery)
        val name = urlDecode(parsed.rawFragment.orEmpty()).trim().ifEmpty { "VLESS $host:$port" }
        val security = params["security"] ?: "none"
        val net = params["type"] ?: "tcp"
        val sni = params["sni"] ?: params["host"] ?: host
        val wsHost = params["host"].orEmpty()
        val path = urlDecode(params["path"] ?: "/")
        val serviceName = urlDecode(params["serviceName"].orEmpty())
        val pbk = params["pbk"].orEmpty()
        val sid = params["sid"].orEmpty()
        val fp = params["fp"]?.takeIf { it.isNotBlank() } ?: "chrome"
        val flow = params["flow"].orEmpty()

        val outbound = buildJsonObject {
            put("type", "vless")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("uuid", uuid)
            if (flow.isNotEmpty()) put("flow", flow)
            if (security == "tls" || security == "reality") {
                put("tls", buildJsonObject {
                    put("enabled", true)
                    put("server_name", sni)
                    if (fp.isNotEmpty()) {
                        put("utls", buildJsonObject {
                            put("enabled", true)
                            put("fingerprint", fp)
                        })
                    }
                    if (security == "reality" && pbk.isNotEmpty()) {
                        put("reality", buildJsonObject {
                            put("enabled", true)
                            put("public_key", pbk)
                            put("short_id", sid)
                        })
                    }
                })
            }
            buildTransport(net, wsHost, path, serviceName)?.let { put("transport", it) }
        }

        return VpnServer(
            id = makeId("vless", host, port, uuid.take(8)),
            name = name,
            protocol = VpnProtocol.VLESS,
            host = host,
            port = port,
            countryCode = "ZZ",
            countryName = "Custom",
            latencyMs = null,
            speedMbps = null,
            score = 0,
            source = source,
            singboxOutboundJson = outbound.toString(),
            rawConfig = uri,
            updatedAt = Instant.now().toString(),
            isCustom = source == "custom",
        )
    }

    private fun parseTrojan(uri: String, source: String): VpnServer? {
        val parsed = URI(uri)
        val password = urlDecode(parsed.userInfo.orEmpty()).trim()
        val host = parsed.host.orEmpty().trim()
        val port = if (parsed.port > 0) parsed.port else 443
        if (password.isEmpty() || host.isEmpty()) return null

        val params = parseQuery(parsed.rawQuery)
        val name = urlDecode(parsed.rawFragment.orEmpty()).trim().ifEmpty { "Trojan $host:$port" }
        val net = params["type"] ?: "tcp"
        val sni = params["sni"] ?: params["peer"] ?: host
        val wsHost = params["host"].orEmpty()
        val path = urlDecode(params["path"] ?: "/")
        val serviceName = urlDecode(params["serviceName"].orEmpty())
        val insecure = params["allowInsecure"] == "1" || params["allowInsecure"] == "true"

        val outbound = buildJsonObject {
            put("type", "trojan")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("password", password)
            put("tls", buildJsonObject {
                put("enabled", true)
                put("server_name", sni)
                if (insecure) put("insecure", true)
            })
            buildTransport(net, wsHost, path, serviceName)?.let { put("transport", it) }
        }

        return VpnServer(
            id = makeId("trojan", host, port, password.take(8)),
            name = name,
            protocol = VpnProtocol.TROJAN,
            host = host,
            port = port,
            countryCode = "ZZ",
            countryName = "Custom",
            latencyMs = null,
            speedMbps = null,
            score = 0,
            source = source,
            singboxOutboundJson = outbound.toString(),
            rawConfig = uri,
            updatedAt = Instant.now().toString(),
            isCustom = source == "custom",
        )
    }

    private fun parseShadowsocks(uri: String, source: String): VpnServer? {
        var body = uri.removePrefix("ss://")
        val fragment = if (body.contains("#")) {
            val parts = body.split("#", limit = 2)
            body = parts[0]
            urlDecode(parts[1]).trim()
        } else ""
        body = body.substringBefore("?")

        val method: String
        val password: String
        val hostPort: String

        if (body.contains("@")) {
            val userinfo = body.substringBeforeLast("@")
            hostPort = body.substringAfterLast("@")
            val decodedUi = if (userinfo.contains(":")) urlDecode(userinfo) else decodeBase64(userinfo)
            if (!decodedUi.contains(":")) return null
            method = decodedUi.substringBefore(":")
            password = decodedUi.substringAfter(":")
        } else {
            val decoded = decodeBase64(body)
            if (!decoded.contains("@")) return null
            val userinfo = decoded.substringBeforeLast("@")
            hostPort = decoded.substringAfterLast("@")
            if (!userinfo.contains(":")) return null
            method = userinfo.substringBefore(":")
            password = userinfo.substringAfter(":")
        }

        val hp = URI("ss://$hostPort")
        val host = hp.host.orEmpty()
        val port = hp.port
        if (host.isEmpty() || port !in 1..65535) return null

        val outbound = buildJsonObject {
            put("type", "shadowsocks")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("method", method)
            put("password", password)
        }

        return VpnServer(
            id = makeId("shadowsocks", host, port, method),
            name = fragment.ifEmpty { "SS $host:$port" },
            protocol = VpnProtocol.SHADOWSOCKS,
            host = host,
            port = port,
            countryCode = "ZZ",
            countryName = "Custom",
            latencyMs = null,
            speedMbps = null,
            score = 0,
            source = source,
            singboxOutboundJson = outbound.toString(),
            rawConfig = uri,
            updatedAt = Instant.now().toString(),
            isCustom = source == "custom",
        )
    }

    private fun parseHysteria2(uri: String, source: String): VpnServer? {
        val normalized = if (uri.startsWith("hy2://", true)) "hysteria2://" + uri.substring(6) else uri
        val parsed = URI(normalized)
        val password = urlDecode(parsed.userInfo.orEmpty()).trim()
        val host = parsed.host.orEmpty().trim()
        val port = if (parsed.port > 0) parsed.port else 443
        if (password.isEmpty() || host.isEmpty()) return null

        val params = parseQuery(parsed.rawQuery)
        val name = urlDecode(parsed.rawFragment.orEmpty()).trim().ifEmpty { "Hysteria2 $host:$port" }
        val sni = params["sni"] ?: host
        val insecure = params["insecure"] == "1" || params["insecure"] == "true"

        val outbound = buildJsonObject {
            put("type", "hysteria2")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("password", password)
            put("tls", buildJsonObject {
                put("enabled", true)
                put("server_name", sni)
                if (insecure) put("insecure", true)
            })
            val obfs = params["obfs"].orEmpty()
            if (obfs.isNotEmpty() && obfs != "none") {
                put("obfs", buildJsonObject {
                    put("type", obfs)
                    put("password", params["obfs-password"].orEmpty())
                })
            }
        }

        return VpnServer(
            id = makeId("hysteria2", host, port, password.take(8)),
            name = name,
            protocol = VpnProtocol.HYSTERIA2,
            host = host,
            port = port,
            countryCode = "ZZ",
            countryName = "Custom",
            latencyMs = null,
            speedMbps = null,
            score = 0,
            source = source,
            singboxOutboundJson = outbound.toString(),
            rawConfig = uri,
            updatedAt = Instant.now().toString(),
            isCustom = source == "custom",
        )
    }

    private fun parseWireGuard(uri: String, source: String): VpnServer? {
        val normalized = if (uri.startsWith("wg://", true)) "wireguard://" + uri.substring(5) else uri
        val parsed = URI(normalized)
        // URI.userInfo already percent-decodes once; calling urlDecode() again turns '+' into ' '.
        val privateKey = parsed.userInfo.orEmpty().trim().replace(' ', '+')
        val host = parsed.host.orEmpty().trim()
        val port = if (parsed.port > 0) parsed.port else 51820
        val params = parseQuery(parsed.rawQuery)
        val publicKey = urlDecode(params["publickey"] ?: params["publicKey"].orEmpty()).trim().replace(' ', '+')
        if (privateKey.isEmpty() || publicKey.isEmpty() || host.isEmpty()) return null

        val name = urlDecode(parsed.rawFragment.orEmpty()).trim().ifEmpty { "WireGuard $host:$port" }
        val addresses = (params["address"] ?: "10.0.0.2/32")
            .split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        val mtu = params["mtu"]?.toIntOrNull() ?: 1420

        val outbound = buildJsonObject {
            put("type", "wireguard")
            put("tag", "proxy")
            put("server", host)
            put("server_port", port)
            put("local_address", buildJsonArray { addresses.forEach { add(JsonPrimitive(it)) } })
            put("private_key", privateKey)
            put("peer_public_key", publicKey)
            put("mtu", mtu)
        }

        return VpnServer(
            id = makeId("wireguard", host, port, publicKey.take(8)),
            name = name,
            protocol = VpnProtocol.WIREGUARD,
            host = host,
            port = port,
            countryCode = "ZZ",
            countryName = "Custom",
            latencyMs = null,
            speedMbps = null,
            score = 0,
            source = source,
            singboxOutboundJson = outbound.toString(),
            rawConfig = uri,
            updatedAt = Instant.now().toString(),
            isCustom = source == "custom",
        )
    }

    private fun buildTransport(net: String, wsHost: String, path: String, serviceName: String): JsonObject? {
        return when (net.lowercase()) {
            "ws" -> buildJsonObject {
                put("type", "ws")
                put("path", path.ifEmpty { "/" })
                if (wsHost.isNotEmpty()) {
                    put("headers", buildJsonObject { put("Host", wsHost) })
                }
            }
            "grpc" -> buildJsonObject {
                put("type", "grpc")
                put("service_name", serviceName.ifEmpty { path })
            }
            "http", "h2" -> buildJsonObject {
                put("type", "http")
                put("path", path.ifEmpty { "/" })
            }
            else -> null
        }
    }

    private fun parseQuery(query: String?): Map<String, String> {
        if (query.isNullOrBlank()) return emptyMap()
        return query.split("&").mapNotNull { pair ->
            val idx = pair.indexOf('=')
            if (idx <= 0) null
            else pair.substring(0, idx) to pair.substring(idx + 1)
        }.toMap()
    }

    private fun urlDecode(value: String): String =
        runCatching { URLDecoder.decode(value, "UTF-8") }.getOrDefault(value)

    private fun decodeBase64(data: String): String {
        val cleaned = data.trim().replace('-', '+').replace('_', '/').filterNot { it.isWhitespace() }
        val padded = when (cleaned.length % 4) {
            2 -> "$cleaned=="
            3 -> "$cleaned="
            else -> cleaned
        }
        return String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8)
    }

    private fun makeId(protocol: String, host: String, port: Int, extra: String): String {
        val raw = "${protocol.lowercase()}|${host.lowercase()}|$port|$extra"
        val digest = MessageDigest.getInstance("SHA-1").digest(raw.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(16)
    }
}
