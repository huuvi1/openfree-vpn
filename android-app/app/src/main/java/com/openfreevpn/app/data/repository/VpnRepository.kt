package com.openfreevpn.app.data.repository

import com.openfreevpn.app.data.local.PreferencesRepository
import com.openfreevpn.app.data.local.ServerDao
import com.openfreevpn.app.data.local.VpnServerEntity
import com.openfreevpn.app.data.model.UserPreferences
import com.openfreevpn.app.data.model.VpnServer
import com.openfreevpn.app.data.remote.ClientUriParser
import com.openfreevpn.app.data.remote.LatencyTester
import com.openfreevpn.app.data.remote.OracleProvisionerClient
import com.openfreevpn.app.data.remote.ServerFeedClient
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.util.concurrent.atomic.AtomicInteger

data class PingPruneSummary(
    val total: Int,
    val alive: Int,
    val removed: Int,
)

class VpnRepository(
    private val serverDao: ServerDao,
    private val preferencesRepository: PreferencesRepository,
    private val feedClient: ServerFeedClient = ServerFeedClient(),
    private val oracleClient: OracleProvisionerClient = OracleProvisionerClient(),
) {
    val servers: Flow<List<VpnServer>> = serverDao.observeAll().map { list -> list.map { it.toDomain() } }
    val preferences: Flow<UserPreferences> = preferencesRepository.preferences

    suspend fun ensureOracleServerSeeded() {
        val prefs = preferencesRepository.preferences.first()
        val existing = serverDao.getById(OracleProvisionerClient.ORACLE_SERVER_ID)
        val server = OracleProvisionerClient.buildPlaceholderOrReadyServer(
            privateKey = prefs.wgPrivateKey,
            assignedIp = prefs.oracleAssignedIp,
            endpoint = prefs.oracleEndpoint.ifBlank { com.openfreevpn.app.BuildConfig.ORACLE_WG_ENDPOINT },
            serverPubKey = prefs.oracleServerPubKey.ifBlank { com.openfreevpn.app.BuildConfig.ORACLE_WG_SERVER_PUBKEY },
            latencyMs = existing?.latencyMs,
        )
        serverDao.upsertAll(listOf(VpnServerEntity.fromDomain(server)))
    }

    /**
     * Generates a device-local X25519 keypair (if needed) and registers ONLY the public key
     * with the Oracle Singapore VPS to obtain a unique 10.77.29.x/32 IP.
     */
    suspend fun provisionOracleServer(): Result<VpnServer> {
        val prefs = preferencesRepository.preferences.first()
        if (prefs.wgPrivateKey.isNotBlank() && prefs.oracleAssignedIp.isNotBlank()) {
            val ready = OracleProvisionerClient.buildPlaceholderOrReadyServer(
                privateKey = prefs.wgPrivateKey,
                assignedIp = prefs.oracleAssignedIp,
                endpoint = prefs.oracleEndpoint.ifBlank { com.openfreevpn.app.BuildConfig.ORACLE_WG_ENDPOINT },
                serverPubKey = prefs.oracleServerPubKey.ifBlank { com.openfreevpn.app.BuildConfig.ORACLE_WG_SERVER_PUBKEY },
            )
            serverDao.upsertAll(listOf(VpnServerEntity.fromDomain(ready)))
            return Result.success(ready)
        }

        val identity = preferencesRepository.getOrCreateWireGuardIdentity()
        val regResult = oracleClient.registerDevice(identity)
        return regResult.map { resp ->
            preferencesRepository.saveOracleAssignment(
                assignedIp = resp.assignedIp,
                endpoint = resp.endpoint,
                serverPubKey = resp.serverPublicKey,
            )
            val ready = OracleProvisionerClient.buildPlaceholderOrReadyServer(
                privateKey = identity.privateKey,
                assignedIp = resp.assignedIp,
                endpoint = resp.endpoint,
                serverPubKey = resp.serverPublicKey,
            )
            serverDao.upsertAll(listOf(VpnServerEntity.fromDomain(ready)))
            ready
        }
    }

    suspend fun refreshServers(): Result<String> {
        ensureOracleServerSeeded()
        val prefs = preferencesRepository.preferences.first()
        val favIds = serverDao.getFavoriteIds().toSet()

        val feedResult = feedClient.fetchAggregatedFeed(prefs.feedUrl)
        val (fetched, label) = if (feedResult.isSuccess && !feedResult.getOrNull().isNullOrEmpty()) {
            feedResult.getOrThrow() to "GitHub Actions Feed"
        } else {
            val multiResult = feedClient.fetchPublicMultiProtocolFallback(maxTotal = 60, maxPerProtocol = 15)
            val vpngateResult = feedClient.fetchVpnGateDirect(limit = 15)
            val combined = buildList {
                multiResult.getOrNull()?.let { addAll(it) }
                vpngateResult.getOrNull()?.let { addAll(it) }
            }
            if (combined.isNotEmpty()) {
                val srcLabel = if (multiResult.isSuccess) "nguồn công khai đa giao thức" else "VPNGate trực tiếp (fallback)"
                combined to srcLabel
            } else {
                return Result.failure(
                    feedResult.exceptionOrNull()
                        ?: multiResult.exceptionOrNull()
                        ?: vpngateResult.exceptionOrNull()
                        ?: IllegalStateException("Không tải được máy chủ")
                )
            }
        }

        serverDao.clearNonPinnedRemote()
        val entities = fetched.map { server ->
            VpnServerEntity.fromDomain(server.copy(isFavorite = server.id in favIds))
        }
        serverDao.upsertAll(entities)
        return Result.success("Đã cập nhật ${entities.size} máy chủ từ $label")
    }

    suspend fun pingAllServers(currentServers: List<VpnServer>) {
        LatencyTester.testAll(currentServers) { id, latency ->
            serverDao.updateLatency(id, latency)
        }
    }

    suspend fun pingAndPruneServers(
        currentServers: List<VpnServer>,
        removeDead: Boolean,
        activeServerId: String? = null,
        onProgress: (tested: Int, total: Int, alive: Int, removed: Int) -> Unit,
    ): PingPruneSummary {
        val total = currentServers.size
        val testedCount = AtomicInteger(0)
        val aliveCount = AtomicInteger(0)
        val removedCount = AtomicInteger(0)

        LatencyTester.checkAll(currentServers, maxConcurrency = 16, timeoutMs = 2500) { result ->
            if (result.isUsable) {
                serverDao.updateLatency(result.serverId, result.latencyMs)
                aliveCount.incrementAndGet()
            } else if (
                removeDead &&
                result.serverId != activeServerId &&
                result.serverId != OracleProvisionerClient.ORACLE_SERVER_ID
            ) {
                serverDao.deleteById(result.serverId)
                removedCount.incrementAndGet()
            } else {
                serverDao.updateLatency(result.serverId, null)
            }
            val tested = testedCount.incrementAndGet()
            onProgress(tested, total, aliveCount.get(), removedCount.get())
        }

        return PingPruneSummary(
            total = total,
            alive = aliveCount.get(),
            removed = removedCount.get(),
        )
    }

    suspend fun importFromInput(input: String): Result<Int> {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("Vui lòng nhập URI hoặc link subscription"))
        }

        val parsed = if (trimmed.startsWith("http://", true) || trimmed.startsWith("https://", true)) {
            feedClient.fetchSubscriptionUrl(trimmed).getOrElse {
                return Result.failure(it)
            }
        } else {
            ClientUriParser.parseSubscription(trimmed, source = "custom")
        }

        if (parsed.isEmpty()) {
            return Result.failure(IllegalArgumentException("Không tìm thấy cấu hình VPN hợp lệ"))
        }

        serverDao.upsertAll(parsed.map { VpnServerEntity.fromDomain(it.copy(isCustom = true)) })
        return Result.success(parsed.size)
    }

    suspend fun toggleFavorite(server: VpnServer) {
        serverDao.setFavorite(server.id, !server.isFavorite)
    }

    suspend fun markServerVerified(serverId: String, realPingMs: Int) {
        serverDao.updateLatency(serverId, realPingMs)
        preferencesRepository.setSelectedServerId(serverId)
    }

    suspend fun markServerFailed(serverId: String) {
        if (serverId == OracleProvisionerClient.ORACLE_SERVER_ID) return
        val existing = serverDao.getById(serverId) ?: return
        if (!existing.isFavorite && !existing.isCustom) {
            serverDao.deleteById(serverId)
        } else {
            serverDao.updateLatency(serverId, null)
        }
    }

    suspend fun deleteCustomServer(serverId: String) {
        serverDao.deleteById(serverId)
    }

    suspend fun selectServer(serverId: String?) {
        preferencesRepository.setSelectedServerId(serverId)
    }

    suspend fun setDisclosureAccepted(accepted: Boolean) {
        preferencesRepository.setDisclosureAccepted(accepted)
    }

    suspend fun setFeedUrl(url: String) {
        preferencesRepository.setFeedUrl(url)
    }

    suspend fun setSelectedDns(dns: String) {
        preferencesRepository.setSelectedDns(dns)
    }

    suspend fun toggleExcludedPackage(packageName: String) {
        preferencesRepository.toggleExcludedPackage(packageName)
    }
}
