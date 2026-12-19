package com.openfreevpn.app.vpn

import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.net.URI
import java.net.URLDecoder

/**
 * Generates Google Play compliant sing-box 1.14+ configurations.
 * Deliberately excludes any ad-blocking / ad-manipulation routing rules to stay compliant
 * with Google Play VpnService policy.
 */
object SingBoxConfigBuilder {

    private val json = Json { prettyPrint = false; ignoreUnknownKeys = true }

    fun buildConfig(
        server: VpnServer,
        dnsServer: String = "1.1.1.1",
        excludedPackages: Set<String> = emptySet(),
    ): String {
        val cleanDns = dnsServer.trim().ifEmpty { "1.1.1.1" }
        val isOpenVpn = server.protocol == VpnProtocol.OPENVPN
        val isWireGuard = server.protocol == VpnProtocol.WIREGUARD
        val tunMtu = if (isWireGuard) 1380 else 1420

        val root = buildJsonObject {
            put("log", buildJsonObject {
                put("level", "info")
                put("timestamp", true)
            })
            put("dns", buildJsonObject {
                put("servers", buildJsonArray {
                    add(buildJsonObject {
                        put("type", "https")
                        put("tag", "remote_dns")
                        put("server", cleanDns)
                        put("server_port", 443)
                        put("path", "/dns-query")
                        put("detour", "proxy")
                    })
                    add(buildJsonObject {
                        put("type", "udp")
                        put("tag", "direct_dns")
                        put("server", cleanDns)
                        put("server_port", 53)
                    })
                })
                put("final", "remote_dns")
                put("strategy", "ipv4_only")
            })
            put("inbounds", buildJsonArray {
                add(buildJsonObject {
                    put("type", "tun")
                    put("tag", "tun-in")
                    put("interface_name", "tun0")
                    put("address", buildJsonArray {
                        add(JsonPrimitive("172.19.0.1/30"))
                        // Capture IPv6 default route (::/0) into tun0 to prevent IPv6 leaks
                        add(JsonPrimitive("fdfe:dcba:9876::1/126"))
                    })
                    put("mtu", tunMtu)
                    put("auto_route", true)
                    put("strict_route", true)
                    put("stack", "gvisor")
                    if (excludedPackages.isNotEmpty()) {
                        put("exclude_package", buildJsonArray {
                            excludedPackages.forEach { add(JsonPrimitive(it)) }
                        })
                    }
                })
            })
            if (isOpenVpn) {
                put("endpoints", buildJsonArray {
                    add(buildOpenVpnEndpoint(server))
                })
                put("outbounds", buildJsonArray {
                    add(buildJsonObject {
                        put("type", "direct")
                        put("tag", "direct")
                    })
                })
            } else if (isWireGuard) {
                put("endpoints", buildJsonArray {
                    add(buildWireGuardEndpoint(server))
                })
                put("outbounds", buildJsonArray {
                    add(buildJsonObject {
                        put("type", "direct")
                        put("tag", "direct")
                    })
                })
            } else {
                val outboundRaw = server.singboxOutboundJson
                    ?: error("Máy chủ ${server.name} chưa có cấu hình sing-box outbound.")
                val proxyOutbound: JsonObject = json.parseToJsonElement(outboundRaw).jsonObject
                put("outbounds", buildJsonArray {
                    add(proxyOutbound)
                    add(buildJsonObject {
                        put("type", "direct")
                        put("tag", "direct")
                    })
                })
            }
            put("route", buildJsonObject {
                put("auto_detect_interface", true)
                put("default_domain_resolver", "direct_dns")
                put("final", "proxy")
                put("rules", buildJsonArray {
                    add(buildJsonObject {
                        put("action", "sniff")
                    })
                    add(buildJsonObject {
                        put("protocol", "dns")
                        put("action", "hijack-dns")
                    })
                    add(buildJsonObject {
                        put("ip_is_private", true)
                        put("outbound", "direct")
                    })
                    if (isWireGuard) {
                        // VPS provides IPv4 egress only; reject IPv6 cleanly inside tun0 so it never leaks to ISP
                        add(buildJsonObject {
                            put("ip_version", 6)
                            put("action", "reject")
                        })
                    }
                })
            })
        }
        return json.encodeToString(JsonObject.serializer(), root)
    }

    /**
     * Converts an OpenVPN (.ovpn) profile (such as VPNGate) into a sing-box 1.14
     * `openvpn-client` endpoint configuration.
     */
    private fun buildOpenVpnEndpoint(server: VpnServer): JsonObject {
        val ovpn = server.rawConfig
        if (ovpn.isBlank()) {
            error("Máy chủ OpenVPN ${server.name} thiếu nội dung file .ovpn.")
        }

        val caPem = extractPemBlock(ovpn, "ca")
            ?: error("Hồ sơ OpenVPN thiếu chứng chỉ <ca>.")
        val certPem = extractPemBlock(ovpn, "cert")
        val keyPem = extractPemBlock(ovpn, "key")
        val tlsAuthPem = extractPemBlock(ovpn, "tls-auth")
        val tlsCryptPem = extractPemBlock(ovpn, "tls-crypt")

        var host = server.host
        var port = server.port
        var network = "udp"
        var cipher: String? = null
        var dataCiphers: List<String> = emptyList()
        var auth = "SHA1"
        var keyDirection: String? = null
        var remoteCertTlsServer = false
        var hasCompression = false

        for (rawLine in ovpn.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";") || line.startsWith("<")) continue
            val parts = line.split(Regex("\\s+"))
            when (parts[0].lowercase()) {
                "proto" -> {
                    val p = parts.getOrNull(1)?.lowercase().orEmpty()
                    network = if (p.startsWith("tcp")) "tcp" else "udp"
                }
                "remote" -> {
                    parts.getOrNull(1)?.takeIf { it.isNotBlank() }?.let { host = it }
                    parts.getOrNull(2)?.toIntOrNull()?.let { port = it }
                }
                "cipher" -> {
                    parts.getOrNull(1)?.takeIf { it.isNotBlank() }?.let { cipher = it }
                }
                "data-ciphers", "ncp-ciphers" -> {
                    val rawList = parts.getOrNull(1).orEmpty()
                    dataCiphers = rawList.split(":").map { it.trim() }.filter { it.isNotEmpty() }
                }
                "auth" -> {
                    parts.getOrNull(1)?.takeIf { it.isNotBlank() }?.let { auth = it }
                }
                "key-direction" -> {
                    keyDirection = when (parts.getOrNull(1)) {
                        "0" -> "server"
                        "1" -> "client"
                        else -> null
                    }
                }
                "remote-cert-tls" -> {
                    if (parts.getOrNull(1)?.equals("server", ignoreCase = true) == true) {
                        remoteCertTlsServer = true
                    }
                }
                "comp-lzo", "compress" -> {
                    val arg = parts.getOrNull(1)?.lowercase().orEmpty()
                    if (arg !in listOf("no", "none", "off", "disabled")) {
                        hasCompression = true
                    }
                }
            }
        }

        val effectiveCiphers = when {
            dataCiphers.isNotEmpty() -> dataCiphers
            !cipher.isNullOrBlank() -> listOf(cipher!!)
            else -> listOf("AES-128-CBC", "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305")
        }

        return buildJsonObject {
            put("type", "openvpn-client")
            put("tag", "proxy")
            put("mode", "tls")
            put("server", host)
            put("server_port", port)
            put("network", network)
            put("tls", buildJsonObject {
                put("certificate", buildJsonArray { add(JsonPrimitive(caPem)) })
                if (!certPem.isNullOrBlank() && !keyPem.isNullOrBlank()) {
                    put("client_certificate", buildJsonArray { add(JsonPrimitive(certPem)) })
                    put("client_key", buildJsonArray { add(JsonPrimitive(keyPem)) })
                }
                put("remote_certificate_tls", if (remoteCertTlsServer) "server" else "none")
                put("certificate_profile", "insecure")
                put("version_min", "1.0")
                if (!tlsCryptPem.isNullOrBlank()) {
                    put("control_wrap", buildJsonObject {
                        put("type", "tls_crypt")
                        put("key", buildJsonArray { add(JsonPrimitive(tlsCryptPem)) })
                    })
                } else if (!tlsAuthPem.isNullOrBlank()) {
                    put("control_wrap", buildJsonObject {
                        put("type", "tls_auth")
                        put("key", buildJsonArray { add(JsonPrimitive(tlsAuthPem)) })
                        if (keyDirection != null) {
                            put("direction", keyDirection!!)
                        }
                    })
                }
            })
            put("data_ciphers", buildJsonArray {
                effectiveCiphers.forEach { add(JsonPrimitive(it)) }
            })
            if (!cipher.isNullOrBlank()) {
                put("data_ciphers_fallback", cipher!!)
            }
            put("auth", auth)
            if (hasCompression) {
                put("allow_compression", "asym")
            }
        }
    }

    /**
     * Converts either a WireGuard URI (`wireguard://` / `wg://`) or a standard `.conf`
     * (`[Interface]` / `[Peer]`) into a sing-box 1.14 `wireguard` endpoint configuration.
     */
    private fun buildWireGuardEndpoint(server: VpnServer): JsonObject {
        val raw = server.rawConfig.trim()
        var privateKey = ""
        var publicKey = ""
        var preSharedKey: String? = null
        var addresses = mutableListOf<String>()
        var host = server.host
        var port = server.port
        var mtu = 1408
        var reserved: List<Int> = emptyList()

        if (raw.contains("[Interface]") && raw.contains("[Peer]")) {
            var section = ""
            for (lineRaw in raw.lineSequence()) {
                val line = lineRaw.substringBefore("#").trim()
                if (line.isEmpty()) continue
                if (line.startsWith("[") && line.endsWith("]")) {
                    section = line.lowercase()
                    continue
                }
                val idx = line.indexOf('=')
                if (idx <= 0) continue
                val key = line.substring(0, idx).trim().lowercase()
                val value = line.substring(idx + 1).trim()
                when (section) {
                    "[interface]" -> when (key) {
                        "privatekey" -> privateKey = value
                        "address" -> addresses = value.split(",").map { it.trim() }.filter { it.isNotEmpty() }.toMutableList()
                        "mtu" -> value.toIntOrNull()?.let { mtu = it }
                    }
                    "[peer]" -> when (key) {
                        "publickey" -> publicKey = value
                        "presharedkey" -> preSharedKey = value.takeIf { it.isNotBlank() }
                        "endpoint" -> {
                            val lastColon = value.lastIndexOf(':')
                            if (lastColon > 0) {
                                host = value.substring(0, lastColon).trim('[', ']')
                                value.substring(lastColon + 1).toIntOrNull()?.let { port = it }
                            }
                        }
                    }
                }
            }
        } else {
            val normalized = if (raw.startsWith("wg://", true)) "wireguard://" + raw.substring(5) else raw
            val parsed = URI(normalized)
            // URI.userInfo already percent-decodes once; calling URLDecoder.decode() again turns '+' into ' '.
            privateKey = parsed.userInfo.orEmpty().trim().replace(' ', '+')
            if (!parsed.host.isNullOrBlank()) host = parsed.host
            if (parsed.port > 0) port = parsed.port
            val params = parsed.rawQuery.orEmpty().split("&").mapNotNull {
                val idx = it.indexOf('=')
                if (idx <= 0) null
                else it.substring(0, idx).lowercase() to runCatching { URLDecoder.decode(it.substring(idx + 1), "UTF-8") }.getOrDefault(it.substring(idx + 1))
            }.toMap()
            publicKey = params["publickey"].orEmpty().trim().replace(' ', '+')
            preSharedKey = params["presharedkey"]?.trim()?.replace(' ', '+')?.takeIf { it.isNotBlank() }
            addresses = (params["address"] ?: "10.0.0.2/32")
                .split(",").map { it.trim() }.filter { it.isNotEmpty() }.toMutableList()
            params["mtu"]?.toIntOrNull()?.let { mtu = it }
            params["reserved"]?.let { r ->
                reserved = r.split(",").mapNotNull { it.trim().toIntOrNull() }
            }
        }

        if (privateKey.isBlank() || publicKey.isBlank()) {
            error("Cấu hình WireGuard thiếu private_key hoặc public_key.")
        }
        if (addresses.isEmpty()) {
            addresses.add("10.0.0.2/32")
        }

        return buildJsonObject {
            put("type", "wireguard")
            put("tag", "proxy")
            put("system", false)
            put("mtu", mtu)
            put("address", buildJsonArray { addresses.forEach { add(JsonPrimitive(it)) } })
            put("private_key", privateKey)
            put("peers", buildJsonArray {
                add(buildJsonObject {
                    put("address", host)
                    put("port", port)
                    put("public_key", publicKey)
                    if (!preSharedKey.isNullOrBlank()) {
                        put("pre_shared_key", preSharedKey!!)
                    }
                    put("allowed_ips", buildJsonArray {
                        add(JsonPrimitive("0.0.0.0/0"))
                        add(JsonPrimitive("::/0"))
                    })
                    put("persistent_keepalive_interval", 25)
                    if (reserved.size == 3) {
                        put("reserved", buildJsonArray { reserved.forEach { add(JsonPrimitive(it)) } })
                    }
                })
            })
        }
    }

    private fun extractPemBlock(ovpn: String, tagName: String): String? {
        val regex = Regex("<$tagName>\\s*([\\s\\S]*?)\\s*</$tagName>", RegexOption.IGNORE_CASE)
        return regex.find(ovpn)?.groupValues?.get(1)?.trim()?.takeIf { it.isNotEmpty() }
    }
}
