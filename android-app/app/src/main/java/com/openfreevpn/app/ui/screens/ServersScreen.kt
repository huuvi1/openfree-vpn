package com.openfreevpn.app.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.Favorite
import androidx.compose.material.icons.rounded.FavoriteBorder
import androidx.compose.material.icons.rounded.NetworkPing
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import com.openfreevpn.app.ui.MainUiState
import com.openfreevpn.app.ui.theme.AmberConnecting
import com.openfreevpn.app.ui.theme.EmeraldConnected
import com.openfreevpn.app.ui.theme.RoseError
import com.openfreevpn.app.ui.theme.SlateDisconnected

@Composable
fun ServersScreen(
    uiState: MainUiState,
    onSearchChange: (String) -> Unit,
    onProtocolFilter: (VpnProtocol?) -> Unit,
    onRefresh: () -> Unit,
    onPingAndPrune: (removeDead: Boolean) -> Unit,
    onSelectAndConnect: (VpnServer) -> Unit,
    onToggleFavorite: (VpnServer) -> Unit,
) {
    val protocolOptions = listOf(
        null to "Tất cả",
        VpnProtocol.VLESS to "VLESS",
        VpnProtocol.VMESS to "VMess",
        VpnProtocol.TROJAN to "Trojan",
        VpnProtocol.SHADOWSOCKS to "SS",
        VpnProtocol.HYSTERIA2 to "HY2",
        VpnProtocol.WIREGUARD to "WG",
        VpnProtocol.OPENVPN to "OpenVPN",
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "Danh sách máy chủ (${uiState.filteredServers.size})",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Row {
                IconButton(onClick = { onPingAndPrune(false) }, enabled = !uiState.isPinging) {
                    if (uiState.isPinging) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Rounded.NetworkPing, contentDescription = "Chỉ đo ping")
                    }
                }
                IconButton(onClick = onRefresh, enabled = !uiState.isRefreshing) {
                    if (uiState.isRefreshing) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Làm mới")
                    }
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        OutlinedTextField(
            value = uiState.searchQuery,
            onValueChange = onSearchChange,
            modifier = Modifier.fillMaxWidth(),
            placeholder = { Text("Tìm quốc gia, tên máy chủ, giao thức...") },
            leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
            singleLine = true,
            shape = RoundedCornerShape(14.dp),
        )

        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            protocolOptions.forEach { (proto, label) ->
                FilterChip(
                    selected = uiState.selectedProtocolFilter == proto,
                    onClick = { onProtocolFilter(proto) },
                    label = { Text(label) },
                )
            }
        }

        Spacer(Modifier.height(8.dp))

        // Ping & Auto-Prune toolbar
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            FilledTonalButton(
                onClick = { onPingAndPrune(true) },
                enabled = !uiState.isPinging && uiState.servers.isNotEmpty(),
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
            ) {
                Icon(Icons.Rounded.CleaningServices, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Test ping & Lọc máy chủ chết", maxLines = 1)
            }
            OutlinedButton(
                onClick = { onPingAndPrune(false) },
                enabled = !uiState.isPinging && uiState.servers.isNotEmpty(),
                shape = RoundedCornerShape(12.dp),
            ) {
                Icon(Icons.Rounded.NetworkPing, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(4.dp))
                Text("Chỉ đo")
            }
        }

        if (uiState.pingProgress.isRunning) {
            val progress = uiState.pingProgress
            val fraction = if (progress.total > 0) progress.tested.toFloat() / progress.total else 0f
            Spacer(Modifier.height(8.dp))
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                shape = RoundedCornerShape(12.dp),
            ) {
                Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
                    LinearProgressIndicator(
                        progress = { fraction },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Đang kiểm tra ${progress.tested}/${progress.total} · Sống: ${progress.alive} · Đã loại: ${progress.removed}",
                        style = MaterialTheme.typography.labelMedium,
                    )
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        if (uiState.filteredServers.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 48.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    text = "Chưa có máy chủ phù hợp",
                    style = MaterialTheme.typography.titleMedium,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Nhấn nút Làm mới ở góc phải hoặc nhập cấu hình riêng.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            LazyColumn(
                contentPadding = PaddingValues(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(uiState.filteredServers, key = { it.id }) { server ->
                    ServerCard(
                        server = server,
                        isSelected = uiState.selectedServer?.id == server.id,
                        onClick = { onSelectAndConnect(server) },
                        onFavoriteClick = { onToggleFavorite(server) },
                    )
                }
            }
        }
    }
}

@Composable
private fun ServerCard(
    server: VpnServer,
    isSelected: Boolean,
    onClick: () -> Unit,
    onFavoriteClick: () -> Unit,
) {
    val pingColor = when {
        server.latencyMs == null -> SlateDisconnected
        server.latencyMs < 120 -> EmeraldConnected
        server.latencyMs < 300 -> AmberConnecting
        else -> RoseError
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onClick() },
        colors = CardDefaults.cardColors(
            containerColor = if (isSelected) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
            } else {
                MaterialTheme.colorScheme.surface
            },
        ),
        shape = RoundedCornerShape(16.dp),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(text = server.countryFlag(), style = MaterialTheme.typography.headlineSmall)
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = server.name,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
                Spacer(Modifier.height(4.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = RoundedCornerShape(6.dp),
                    ) {
                        Text(
                            text = server.protocol.displayName,
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                    Text(
                        text = server.latencyMs?.let { "${it} ms" } ?: "-- ms",
                        style = MaterialTheme.typography.labelSmall,
                        color = pingColor,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (server.isCustom) {
                        Text(
                            text = "Tự nhập",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
            IconButton(onClick = onFavoriteClick) {
                Icon(
                    imageVector = if (server.isFavorite) Icons.Rounded.Favorite else Icons.Rounded.FavoriteBorder,
                    contentDescription = "Yêu thích",
                    tint = if (server.isFavorite) RoseError else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
