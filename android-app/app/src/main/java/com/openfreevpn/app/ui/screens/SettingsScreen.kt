package com.openfreevpn.app.ui.screens

import android.content.Intent
import android.content.pm.PackageManager
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.openfreevpn.app.ui.MainUiState

@Composable
fun SettingsScreen(
    uiState: MainUiState,
    onSaveFeedUrl: (String) -> Unit,
    onSelectDns: (String) -> Unit,
    onToggleExcludedApp: (String) -> Unit,
    onOpenSystemVpnSettings: () -> Unit,
) {
    val context = LocalContext.current
    var feedUrlInput by remember(uiState.preferences.feedUrl) {
        mutableStateOf(uiState.preferences.feedUrl)
    }
    var showAppPicker by remember { mutableStateOf(false) }
    var showPolicyDialog by remember { mutableStateOf(false) }

    val dnsOptions = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Text(
                text = "Cài đặt",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
        }

        // Feed URL
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(16.dp),
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Nguồn danh sách server (JSON Feed)", fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Trỏ đến file public/servers.json trên GitHub Raw hoặc GitHub Pages do GitHub Actions tạo tự động.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = feedUrlInput,
                        onValueChange = { feedUrlInput = it },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                    )
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = { onSaveFeedUrl(feedUrlInput) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Lưu URL Feed")
                    }
                }
            }
        }

        // DNS
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(16.dp),
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Máy chủ DNS (DoH)", fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        dnsOptions.forEach { dns ->
                            FilterChip(
                                selected = uiState.preferences.selectedDns == dns,
                                onClick = { onSelectDns(dns) },
                                label = { Text(dns) },
                            )
                        }
                    }
                }
            }
        }

        // Split Tunneling
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(16.dp),
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Split Tunneling (Loại trừ ứng dụng)", fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Đang loại trừ ${uiState.preferences.excludedPackages.size} ứng dụng (đi thẳng không qua VPN).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = { showAppPicker = true },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Chọn ứng dụng loại trừ")
                    }
                }
            }
        }

        // Always-on VPN & Compliance
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                shape = RoundedCornerShape(16.dp),
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Hệ thống & Chính sách Google Play", fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = onOpenSystemVpnSettings,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Mở Always-On VPN / Kill Switch")
                    }
                    Spacer(Modifier.height(8.dp))
                    TextButton(
                        onClick = { showPolicyDialog = true },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Xem chính sách quyền riêng tư & VpnService")
                    }
                }
            }
        }
    }

    if (showAppPicker) {
        val pm = context.packageManager
        val installedApps = remember {
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
            pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
                .map { info ->
                    info.activityInfo.packageName to info.loadLabel(pm).toString()
                }
                .filter { (pkg, _) -> pkg != context.packageName }
                .distinctBy { it.first }
                .sortedBy { it.second.lowercase() }
        }

        AlertDialog(
            onDismissRequest = { showAppPicker = false },
            title = { Text("Loại trừ ứng dụng khỏi VPN") },
            text = {
                LazyColumn(modifier = Modifier.height(340.dp)) {
                    items(installedApps, key = { it.first }) { (pkg, label) ->
                        val checked = pkg in uiState.preferences.excludedPackages
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onToggleExcludedApp(pkg) }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { onToggleExcludedApp(pkg) },
                            )
                            Column {
                                Text(label, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    pkg,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = { showAppPicker = false }) {
                    Text("Xong")
                }
            },
        )
    }

    if (showPolicyDialog) {
        AlertDialog(
            onDismissRequest = { showPolicyDialog = false },
            title = { Text("Chính sách quyền riêng tư") },
            text = {
                Text(
                    "• Ứng dụng sử dụng VpnService chỉ để tạo đường hầm VPN được mã hóa.\n" +
                        "• Không ghi log lịch sử truy cập, không bán dữ liệu người dùng.\n" +
                        "• Không chặn, chèn hoặc thao túng quảng cáo của bên thứ ba (tuân thủ chính sách Google Play).\n" +
                        "• Danh sách server miễn phí đến từ nguồn cộng đồng công khai.",
                    style = MaterialTheme.typography.bodySmall,
                )
            },
            confirmButton = {
                Button(onClick = { showPolicyDialog = false }) { Text("Đóng") }
            },
        )
    }
}
