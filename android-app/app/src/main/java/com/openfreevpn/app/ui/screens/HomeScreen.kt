package com.openfreevpn.app.ui.screens

import android.net.TrafficStats
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.openfreevpn.app.data.model.ConnectionState
import com.openfreevpn.app.ui.MainUiState
import com.openfreevpn.app.ui.theme.AmberConnecting
import com.openfreevpn.app.ui.theme.EmeraldConnected
import com.openfreevpn.app.ui.theme.RoseError
import com.openfreevpn.app.ui.theme.SlateDisconnected
import kotlinx.coroutines.delay

@Composable
fun HomeScreen(
    uiState: MainUiState,
    onConnectToggle: () -> Unit,
    onQuickConnect: () -> Unit,
    onOpenServers: () -> Unit,
) {
    val connState = uiState.connectionState
    val statusColor by animateColorAsState(
        targetValue = when (connState) {
            is ConnectionState.Connected -> EmeraldConnected
            is ConnectionState.Connecting, ConnectionState.Disconnecting -> AmberConnecting
            is ConnectionState.Error -> RoseError
            ConnectionState.Disconnected -> SlateDisconnected
        },
        label = "vpnStatusColor",
    )

    var elapsedSeconds by remember { mutableLongStateOf(0L) }
    var sessionRxBytes by remember { mutableLongStateOf(0L) }
    var sessionTxBytes by remember { mutableLongStateOf(0L) }
    LaunchedEffect(connState) {
        if (connState is ConnectionState.Connected) {
            val baseRx = TrafficStats.getTotalRxBytes().takeIf { it != TrafficStats.UNSUPPORTED.toLong() } ?: 0L
            val baseTx = TrafficStats.getTotalTxBytes().takeIf { it != TrafficStats.UNSUPPORTED.toLong() } ?: 0L
            while (true) {
                elapsedSeconds = ((System.currentTimeMillis() - connState.connectedAtEpochMs) / 1000L).coerceAtLeast(0L)
                val curRx = TrafficStats.getTotalRxBytes().takeIf { it != TrafficStats.UNSUPPORTED.toLong() } ?: baseRx
                val curTx = TrafficStats.getTotalTxBytes().takeIf { it != TrafficStats.UNSUPPORTED.toLong() } ?: baseTx
                sessionRxBytes = (curRx - baseRx).coerceAtLeast(0L)
                sessionTxBytes = (curTx - baseTx).coerceAtLeast(0L)
                delay(1000L)
            }
        } else {
            elapsedSeconds = 0L
            sessionRxBytes = 0L
            sessionTxBytes = 0L
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.Shield,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(28.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "OpenFreeVPN",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                )
            }
            Surface(
                shape = RoundedCornerShape(50),
                color = MaterialTheme.colorScheme.surfaceVariant,
            ) {
                Text(
                    text = "${uiState.servers.size} máy chủ",
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    style = MaterialTheme.typography.labelMedium,
                )
            }
        }

        Spacer(modifier = Modifier.weight(1f))

        // Animated Connect Button
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(196.dp)
                .clip(CircleShape)
                .background(statusColor.copy(alpha = 0.16f))
                .clickable { onConnectToggle() },
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(152.dp)
                    .clip(CircleShape)
                    .background(statusColor),
            ) {
                if (connState is ConnectionState.Connecting || connState is ConnectionState.Disconnecting) {
                    CircularProgressIndicator(
                        color = Color.White,
                        strokeWidth = 4.dp,
                        modifier = Modifier.size(56.dp),
                    )
                } else {
                    Icon(
                        imageVector = Icons.Rounded.PowerSettingsNew,
                        contentDescription = "Bật hoặc tắt VPN",
                        tint = Color.White,
                        modifier = Modifier.size(64.dp),
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        val statusTitle = when (connState) {
            is ConnectionState.Connected -> "Đã kết nối an toàn"
            is ConnectionState.Connecting -> "Đang thiết lập đường hầm..."
            ConnectionState.Disconnecting -> "Đang ngắt kết nối..."
            is ConnectionState.Error -> "Không thể kết nối"
            ConnectionState.Disconnected -> "Chưa kết nối"
        }

        Text(
            text = statusTitle,
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.Bold,
            color = statusColor,
        )

        Spacer(modifier = Modifier.height(6.dp))

        val subtitle = when (connState) {
            is ConnectionState.Connected -> "${formatDuration(elapsedSeconds)} · ${connState.engineLabel}"
            is ConnectionState.Error -> connState.message
            is ConnectionState.Connecting -> connState.statusDetail
            else -> "Nhấn nút nguồn để bật VPN miễn phí"
        }

        Text(
            text = subtitle,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(horizontal = 16.dp),
        )

        if (connState is ConnectionState.Connected) {
            Spacer(modifier = Modifier.height(10.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Surface(
                    shape = RoundedCornerShape(50),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                ) {
                    Text(
                        text = "↓ ${formatBytes(sessionRxBytes)}",
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                        style = MaterialTheme.typography.labelMedium,
                        color = EmeraldConnected,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                Surface(
                    shape = RoundedCornerShape(50),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                ) {
                    Text(
                        text = "↑ ${formatBytes(sessionTxBytes)}",
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }

        Spacer(modifier = Modifier.weight(1f))

        // Selected Server Card
        val server = uiState.selectedServer
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { onOpenServers() },
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(18.dp),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = server?.countryFlag() ?: "🌐",
                    style = MaterialTheme.typography.headlineMedium,
                )
                Spacer(modifier = Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = server?.name ?: "Chưa chọn máy chủ",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                    )
                    Text(
                        text = if (server != null) {
                            val ping = server.latencyMs?.let { "${it} ms" } ?: "-- ms"
                            "${server.protocol.displayName} · $ping · ${server.countryName}"
                        } else {
                            "Nhấn để chọn hoặc tải danh sách"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Icon(
                    imageVector = Icons.Rounded.ChevronRight,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        OutlinedButton(
            onClick = onQuickConnect,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
        ) {
            Icon(Icons.Rounded.Bolt, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Kết nối nhanh (Tự động)", maxLines = 1)
        }
    }
}

private fun formatDuration(totalSec: Long): String {
    val h = totalSec / 3600
    val m = (totalSec % 3600) / 60
    val s = totalSec % 60
    return "%02d:%02d:%02d".format(h, m, s)
}

private fun formatBytes(bytes: Long): String {
    val b = bytes.toDouble()
    return when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> "%.1f KB".format(b / 1024.0)
        bytes < 1024L * 1024L * 1024L -> "%.2f MB".format(b / (1024.0 * 1024.0))
        else -> "%.2f GB".format(b / (1024.0 * 1024.0 * 1024.0))
    }
}
