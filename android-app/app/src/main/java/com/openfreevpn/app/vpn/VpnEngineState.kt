package com.openfreevpn.app.vpn

import com.openfreevpn.app.data.model.ConnectionState
import com.openfreevpn.app.data.model.TrafficStats
import com.openfreevpn.app.data.model.VpnServer
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow

object VpnEngineState {
    private val _connectionState = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _trafficStats = MutableStateFlow(TrafficStats())
    val trafficStats: StateFlow<TrafficStats> = _trafficStats.asStateFlow()

    private val _verifiedServerLatency = MutableSharedFlow<Pair<String, Int>>(extraBufferCapacity = 16)
    val verifiedServerLatency: SharedFlow<Pair<String, Int>> = _verifiedServerLatency.asSharedFlow()

    private val _failedServerIds = MutableSharedFlow<String>(extraBufferCapacity = 32)
    val failedServerIds: SharedFlow<String> = _failedServerIds.asSharedFlow()

    fun setConnecting(server: VpnServer, statusDetail: String = "Đang thiết lập đường hầm...") {
        _connectionState.value = ConnectionState.Connecting(server, statusDetail)
    }

    fun setConnected(server: VpnServer, engineLabel: String) {
        _connectionState.value = ConnectionState.Connected(
            server = server,
            connectedAtEpochMs = System.currentTimeMillis(),
            engineLabel = engineLabel,
        )
    }

    fun setDisconnecting() {
        _connectionState.value = ConnectionState.Disconnecting
    }

    fun setDisconnected() {
        _connectionState.value = ConnectionState.Disconnected
        _trafficStats.value = TrafficStats()
    }

    fun setError(message: String, server: VpnServer? = null) {
        _connectionState.value = ConnectionState.Error(message, server)
    }

    fun updateTraffic(rxBytes: Long, txBytes: Long) {
        _trafficStats.value = TrafficStats(rxBytes = rxBytes, txBytes = txBytes)
    }

    fun reportVerified(serverId: String, realPingMs: Int) {
        if (serverId.isNotBlank()) {
            _verifiedServerLatency.tryEmit(serverId to realPingMs)
        }
    }

    fun reportFailed(serverId: String) {
        if (serverId.isNotBlank()) {
            _failedServerIds.tryEmit(serverId)
        }
    }
}
