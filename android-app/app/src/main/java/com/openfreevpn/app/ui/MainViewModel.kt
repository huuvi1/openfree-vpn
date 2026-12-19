package com.openfreevpn.app.ui

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.openfreevpn.app.OpenFreeVpnApp
import com.openfreevpn.app.data.model.ConnectionState
import com.openfreevpn.app.data.model.TrafficStats
import com.openfreevpn.app.data.model.UserPreferences
import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import com.openfreevpn.app.data.remote.OracleProvisionerClient
import com.openfreevpn.app.vpn.VpnEngineState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class PingProgress(
    val isRunning: Boolean = false,
    val tested: Int = 0,
    val total: Int = 0,
    val alive: Int = 0,
    val removed: Int = 0,
)

data class MainUiState(
    val servers: List<VpnServer> = emptyList(),
    val filteredServers: List<VpnServer> = emptyList(),
    val selectedServer: VpnServer? = null,
    val searchQuery: String = "",
    val selectedProtocolFilter: VpnProtocol? = null,
    val isRefreshing: Boolean = false,
    val isPinging: Boolean = false,
    val pingProgress: PingProgress = PingProgress(),
    val statusBanner: String? = null,
    val showDisclosureDialog: Boolean = false,
    val pendingConnectServer: VpnServer? = null,
    val connectionState: ConnectionState = ConnectionState.Disconnected,
    val trafficStats: TrafficStats = TrafficStats(),
    val preferences: UserPreferences = UserPreferences(),
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as OpenFreeVpnApp
    private val repo = app.repository
    private val vpnController = app.vpnController

    private val searchQuery = MutableStateFlow("")
    private val protocolFilter = MutableStateFlow<VpnProtocol?>(null)
    private val isRefreshing = MutableStateFlow(false)
    private val pingProgress = MutableStateFlow(PingProgress())
    private val statusBanner = MutableStateFlow<String?>(null)
    private val showDisclosureDialog = MutableStateFlow(false)
    private val pendingConnectServer = MutableStateFlow<VpnServer?>(null)

    private val _vpnPermissionRequest = MutableStateFlow<List<VpnServer>?>(null)
    val vpnPermissionRequest: StateFlow<List<VpnServer>?> = _vpnPermissionRequest.asStateFlow()

    val uiState: StateFlow<MainUiState> = combine(
        repo.servers,
        repo.preferences,
        VpnEngineState.connectionState,
        VpnEngineState.trafficStats,
        combine(
            searchQuery,
            protocolFilter,
            isRefreshing,
            pingProgress,
            combine(statusBanner, showDisclosureDialog, pendingConnectServer) { banner, showDisc, pending ->
                Triple(banner, showDisc, pending)
            },
        ) { q, proto, refreshing, pProgress, extra ->
            FilterBundle(q, proto, refreshing, pProgress, extra.first, extra.second, extra.third)
        },
    ) { servers, prefs, connState, traffic, fb ->
        val filtered = servers.filter { server ->
            val matchProto = fb.proto == null || server.protocol == fb.proto
            val matchQuery = fb.query.isBlank() ||
                server.name.contains(fb.query, ignoreCase = true) ||
                server.countryName.contains(fb.query, ignoreCase = true) ||
                server.countryCode.contains(fb.query, ignoreCase = true) ||
                server.protocol.displayName.contains(fb.query, ignoreCase = true)
            matchProto && matchQuery
        }
        val selected = servers.firstOrNull { it.id == prefs.selectedServerId }
            ?: servers.firstOrNull { it.protocol.supportsSingBox }
            ?: servers.firstOrNull()

        MainUiState(
            servers = servers,
            filteredServers = filtered,
            selectedServer = selected,
            searchQuery = fb.query,
            selectedProtocolFilter = fb.proto,
            isRefreshing = fb.refreshing,
            isPinging = fb.pingProgress.isRunning,
            pingProgress = fb.pingProgress,
            statusBanner = fb.banner,
            showDisclosureDialog = fb.showDisclosure,
            pendingConnectServer = fb.pendingServer,
            connectionState = connState,
            trafficStats = traffic,
            preferences = prefs,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), MainUiState())

    init {
        viewModelScope.launch { repo.ensureOracleServerSeeded() }
        refreshServers()
        viewModelScope.launch {
            VpnEngineState.verifiedServerLatency.collect { (serverId, realPingMs) ->
                repo.markServerVerified(serverId, realPingMs)
            }
        }
        viewModelScope.launch {
            VpnEngineState.failedServerIds.collect { serverId ->
                repo.markServerFailed(serverId)
            }
        }
    }

    fun refreshServers() {
        if (isRefreshing.value) return
        viewModelScope.launch {
            isRefreshing.value = true
            statusBanner.value = null
            val res = repo.refreshServers()
            res.onSuccess { msg -> statusBanner.value = msg }
                .onFailure { err -> statusBanner.value = "Lỗi tải danh sách: ${err.message}" }
            isRefreshing.value = false
        }
    }

    fun pingAllServers() = pingAndPruneServers(removeDead = false)

    fun pingAndPruneServers(removeDead: Boolean = true) {
        if (pingProgress.value.isRunning) return
        val current = uiState.value.servers
        if (current.isEmpty()) {
            statusBanner.value = "Chưa có máy chủ nào để kiểm tra."
            return
        }
        val activeServerId = when (val st = uiState.value.connectionState) {
            is ConnectionState.Connected -> st.server.id
            is ConnectionState.Connecting -> st.server.id
            else -> null
        }

        viewModelScope.launch {
            pingProgress.value = PingProgress(isRunning = true, tested = 0, total = current.size, alive = 0, removed = 0)
            val summary = repo.pingAndPruneServers(
                currentServers = current,
                removeDead = removeDead,
                activeServerId = activeServerId,
            ) { tested, total, alive, removed ->
                pingProgress.value = PingProgress(
                    isRunning = true,
                    tested = tested,
                    total = total,
                    alive = alive,
                    removed = removed,
                )
            }
            pingProgress.value = PingProgress(isRunning = false)

            // If previously selected server was pruned, auto-select fastest remaining
            val remaining = uiState.value.servers
            val prevSelectedId = uiState.value.preferences.selectedServerId
            if (prevSelectedId != null && remaining.none { it.id == prevSelectedId }) {
                val best = remaining
                    .filter { it.protocol.supportsSingBox }
                    .sortedWith(compareBy({ it.latencyMs ?: Int.MAX_VALUE }, { -it.score }))
                    .firstOrNull()
                repo.selectServer(best?.id)
            }

            statusBanner.value = if (removeDead) {
                "Kiểm tra xong: giữ ${summary.alive} máy chủ sống, đã loại ${summary.removed} máy chủ chết."
            } else {
                "Đã đo ping xong: ${summary.alive}/${summary.total} máy chủ phản hồi."
            }
        }
    }

    fun updateSearchQuery(query: String) {
        searchQuery.value = query
    }

    fun updateProtocolFilter(protocol: VpnProtocol?) {
        protocolFilter.value = protocol
    }

    fun selectServer(server: VpnServer) {
        viewModelScope.launch {
            repo.selectServer(server.id)
        }
    }

    fun toggleFavorite(server: VpnServer) {
        viewModelScope.launch {
            repo.toggleFavorite(server)
        }
    }

    fun requestConnect(server: VpnServer?) {
        val target = server ?: uiState.value.selectedServer ?: run {
            statusBanner.value = "Chưa có máy chủ nào. Hãy tải danh sách trước."
            return
        }
        viewModelScope.launch { repo.selectServer(target.id) }
        if (!uiState.value.preferences.vpnDisclosureAccepted) {
            pendingConnectServer.value = target
            showDisclosureDialog.value = true
        } else {
            _vpnPermissionRequest.value = listOf(target)
        }
    }

    fun connectFastestServer() {
        val candidates = pickDiverseFailoverCandidates(uiState.value.servers, maxCount = 6)
        if (candidates.isEmpty()) {
            statusBanner.value = "Chưa có máy chủ nào. Hãy tải danh sách trước."
            return
        }
        viewModelScope.launch { repo.selectServer(candidates.first().id) }
        if (!uiState.value.preferences.vpnDisclosureAccepted) {
            pendingConnectServer.value = candidates.first()
            showDisclosureDialog.value = true
        } else {
            _vpnPermissionRequest.value = candidates
        }
    }

    /** Picks up to maxCount candidates interleaved across protocols so blocked protocols fail over fast. */
    private fun pickDiverseFailoverCandidates(servers: List<VpnServer>, maxCount: Int = 6): List<VpnServer> {
        val pool = servers
            .filter {
                it.protocol.supportsSingBox &&
                    (it.id != OracleProvisionerClient.ORACLE_SERVER_ID || it.rawConfig.isNotBlank())
            }
            .sortedWith(compareBy({ it.latencyMs ?: Int.MAX_VALUE }, { -it.score }))
        if (pool.size <= maxCount) return pool

        val byProto = pool.groupBy { it.protocol }
        val protoOrder = byProto.keys.sortedBy { proto ->
            byProto[proto]?.firstOrNull()?.latencyMs ?: Int.MAX_VALUE
        }
        val selected = mutableListOf<VpnServer>()
        var round = 0
        while (selected.size < maxCount) {
            var added = false
            for (proto in protoOrder) {
                if (selected.size >= maxCount) break
                val item = byProto[proto]?.getOrNull(round) ?: continue
                selected.add(item)
                added = true
            }
            if (!added) break
            round++
        }
        return selected
    }

    fun acceptDisclosureAndContinue() {
        viewModelScope.launch {
            repo.setDisclosureAccepted(true)
            val target = pendingConnectServer.value
            showDisclosureDialog.value = false
            pendingConnectServer.value = null
            if (target != null) {
                _vpnPermissionRequest.value = listOf(target)
            }
        }
    }

    fun dismissDisclosure() {
        showDisclosureDialog.value = false
        pendingConnectServer.value = null
    }

    fun onVpnPermissionResult(granted: Boolean) {
        val targets = _vpnPermissionRequest.value
        _vpnPermissionRequest.value = null
        if (!granted) {
            statusBanner.value = "Bạn cần cấp quyền VPN để kết nối."
            return
        }
        if (targets.isNullOrEmpty()) return
        if (targets.size > 1) {
            vpnController.connectWithFailover(targets, uiState.value.preferences)
        } else {
            val single = targets.first()
            if (single.id == OracleProvisionerClient.ORACLE_SERVER_ID && single.rawConfig.isBlank()) {
                viewModelScope.launch {
                    VpnEngineState.setConnecting(single, "Đang tạo khóa & đăng ký IP riêng với Oracle Singapore...")
                    val provisioned = repo.provisionOracleServer()
                    provisioned.onSuccess { readyServer ->
                        vpnController.connect(readyServer, uiState.value.preferences)
                    }.onFailure { err ->
                        val msg = "Chưa kết nối được API cấp IP Oracle (cổng TCP 8443): ${err.message}"
                        VpnEngineState.setError(msg, single)
                        statusBanner.value = msg
                    }
                }
            } else {
                vpnController.connect(single, uiState.value.preferences)
            }
        }
    }

    fun disconnect() {
        vpnController.disconnect()
    }

    fun importConfig(input: String, onDone: (Result<Int>) -> Unit) {
        viewModelScope.launch {
            val result = repo.importFromInput(input)
            result.onSuccess { count ->
                statusBanner.value = "Đã nhập thành công $count cấu hình"
            }
            onDone(result)
        }
    }

    fun saveFeedUrl(url: String) {
        viewModelScope.launch {
            repo.setFeedUrl(url)
            statusBanner.value = "Đã lưu URL nguồn feed"
        }
    }

    fun saveDns(dns: String) {
        viewModelScope.launch {
            repo.setSelectedDns(dns)
        }
    }

    fun toggleExcludedPackage(packageName: String) {
        viewModelScope.launch {
            repo.toggleExcludedPackage(packageName)
        }
    }

    fun clearStatusBanner() {
        statusBanner.value = null
    }

    fun buildVpnSettingsIntent(): Intent =
        Intent("android.settings.VPN_SETTINGS").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    private data class FilterBundle(
        val query: String,
        val proto: VpnProtocol?,
        val refreshing: Boolean,
        val pingProgress: PingProgress,
        val banner: String?,
        val showDisclosure: Boolean,
        val pendingServer: VpnServer?,
    )
}
