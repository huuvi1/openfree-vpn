package com.openfreevpn.app.data.remote

import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import com.openfreevpn.app.vpn.SingBoxConfigBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.Socket
import java.security.SecureRandom

data class ServerCheckResult(
    val serverId: String,
    val isUsable: Boolean,
    val latencyMs: Int?,
    val reason: String? = null,
)

object LatencyTester {

    private val random = SecureRandom()
    private val protoRegex = Regex("""^\s*proto\s+([a-z0-9\-]+)""", setOf(RegexOption.MULTILINE, RegexOption.IGNORE_CASE))

    suspend fun measureTcpLatency(host: String, port: Int, timeoutMs: Int = 2500): Int? =
        withContext(Dispatchers.IO) {
            val start = System.nanoTime()
            runCatching {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(host, port), timeoutMs)
                }
                val elapsedMs = ((System.nanoTime() - start) / 1_000_000L).toInt()
                elapsedMs.coerceAtLeast(1)
            }.getOrNull()
        }

    suspend fun checkServer(server: VpnServer, timeoutMs: Int = 2500): ServerCheckResult =
        withContext(Dispatchers.IO) {
            // 1. Validate config structure first (skip unprovisioned official Oracle placeholder)
            if (server.protocol.supportsSingBox && server.rawConfig.isNotBlank()) {
                val cfgCheck = runCatching { SingBoxConfigBuilder.buildConfig(server) }
                if (cfgCheck.isFailure) {
                    return@withContext ServerCheckResult(
                        serverId = server.id,
                        isUsable = false,
                        latencyMs = null,
                        reason = "Cấu hình lỗi",
                    )
                }
            }

            // 2. Protocol-appropriate network probe
            when (server.protocol) {
                VpnProtocol.OPENVPN -> {
                    val isTcp = protoRegex.find(server.rawConfig)
                        ?.groupValues?.get(1)
                        ?.lowercase()
                        ?.startsWith("tcp") == true
                    if (isTcp) {
                        val rtt = measureTcpLatency(server.host, server.port, timeoutMs)
                        if (rtt != null) {
                            ServerCheckResult(server.id, true, rtt)
                        } else {
                            ServerCheckResult(server.id, false, null, "Không phản hồi TCP")
                        }
                    } else {
                        val rtt = probeOpenVpnUdp(server.host, server.port, timeoutMs)
                        if (rtt != null) {
                            ServerCheckResult(server.id, true, rtt)
                        } else {
                            ServerCheckResult(server.id, false, null, "Không phản hồi OpenVPN UDP")
                        }
                    }
                }
                VpnProtocol.HYSTERIA2 -> {
                    val addr = runCatching { InetAddress.getByName(server.host) }.getOrNull()
                        ?: return@withContext ServerCheckResult(server.id, false, null, "Lỗi DNS")
                    val tcpRtt = measureTcpLatency(addr.hostAddress ?: server.host, server.port, minOf(timeoutMs, 1500))
                    if (tcpRtt != null) {
                        return@withContext ServerCheckResult(server.id, true, tcpRtt)
                    }
                    // Pure QUIC/UDP fallback: fail only if ICMP port unreachable or DNS fails
                    val udpReachable = probeUdpNoIcmpError(addr, server.port, minOf(timeoutMs, 800))
                    if (udpReachable) {
                        ServerCheckResult(server.id, true, null)
                    } else {
                        ServerCheckResult(server.id, false, null, "Cổng UDP không khả dụng")
                    }
                }
                VpnProtocol.WIREGUARD -> {
                    val addr = runCatching { InetAddress.getByName(server.host) }.getOrNull()
                        ?: return@withContext ServerCheckResult(server.id, false, null, "Lỗi DNS")
                    val udpReachable = probeUdpNoIcmpError(addr, server.port, minOf(timeoutMs, 800))
                    if (udpReachable) {
                        ServerCheckResult(server.id, true, null)
                    } else {
                        ServerCheckResult(server.id, false, null, "Cổng UDP không khả dụng")
                    }
                }
                VpnProtocol.VLESS,
                VpnProtocol.VMESS,
                VpnProtocol.TROJAN,
                VpnProtocol.SHADOWSOCKS -> {
                    val rtt = measureTcpLatency(server.host, server.port, timeoutMs)
                    if (rtt != null) {
                        ServerCheckResult(server.id, true, rtt)
                    } else {
                        ServerCheckResult(server.id, false, null, "Không phản hồi TCP")
                    }
                }
                VpnProtocol.UNKNOWN -> ServerCheckResult(server.id, false, null, "Giao thức không hỗ trợ")
            }
        }

    /** Sends an OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 packet over UDP and measures reply RTT. */
    private fun probeOpenVpnUdp(host: String, port: Int, timeoutMs: Int): Int? {
        return runCatching {
            val address = InetAddress.getByName(host)
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                val payload = ByteArray(14)
                payload[0] = 0x38.toByte() // opcode P_CONTROL_HARD_RESET_CLIENT_V2 (7) << 3 | key_id 0
                val sid = ByteArray(8)
                random.nextBytes(sid)
                System.arraycopy(sid, 0, payload, 1, 8)
                // bytes 9..12 = packet-id array len (0), byte 13 = message packet id (0)
                val start = System.nanoTime()
                socket.send(DatagramPacket(payload, payload.size, address, port))
                val buf = ByteArray(256)
                val reply = DatagramPacket(buf, buf.size)
                socket.receive(reply)
                ((System.nanoTime() - start) / 1_000_000L).toInt().coerceAtLeast(1)
            }
        }.getOrNull()
    }

    /** Sends a small UDP datagram on a connected socket; returns false on ICMP PortUnreachable. */
    private fun probeUdpNoIcmpError(address: InetAddress, port: Int, timeoutMs: Int): Boolean {
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.connect(address, port)
                val dummy = byteArrayOf(0x00)
                socket.send(DatagramPacket(dummy, dummy.size))
                val buf = ByteArray(64)
                try {
                    socket.receive(DatagramPacket(buf, buf.size))
                } catch (_: java.net.SocketTimeoutException) {
                    // Timeout is normal for silent UDP/QUIC/WireGuard endpoints
                }
                true
            }
        } catch (_: PortUnreachableException) {
            false
        } catch (_: Exception) {
            false
        }
    }

    suspend fun checkAll(
        servers: List<VpnServer>,
        maxConcurrency: Int = 16,
        timeoutMs: Int = 2500,
        onEachResult: suspend (ServerCheckResult) -> Unit,
    ): List<ServerCheckResult> = coroutineScope {
        val semaphore = Semaphore(maxConcurrency)
        servers.map { server ->
            async {
                semaphore.withPermit {
                    val result = checkServer(server, timeoutMs)
                    onEachResult(result)
                    result
                }
            }
        }.awaitAll()
    }

    suspend fun testAll(
        servers: List<VpnServer>,
        maxConcurrency: Int = 16,
        timeoutMs: Int = 2000,
        onResult: suspend (String, Int?) -> Unit,
    ) {
        checkAll(servers, maxConcurrency, timeoutMs) { result ->
            onResult(result.serverId, result.latencyMs)
        }
    }
}
