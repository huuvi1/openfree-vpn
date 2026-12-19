package com.openfreevpn.app

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AddCircleOutline
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.core.content.ContextCompat
import com.openfreevpn.app.data.model.ConnectionState
import com.openfreevpn.app.ui.MainViewModel
import com.openfreevpn.app.ui.components.VpnDisclosureDialog
import com.openfreevpn.app.ui.screens.HomeScreen
import com.openfreevpn.app.ui.screens.ImportScreen
import com.openfreevpn.app.ui.screens.ServersScreen
import com.openfreevpn.app.ui.screens.SettingsScreen
import com.openfreevpn.app.ui.theme.OpenFreeVpnTheme

private enum class AppTab(val label: String, val icon: ImageVector) {
    HOME("Trang chủ", Icons.Rounded.Shield),
    SERVERS("Máy chủ", Icons.Rounded.Public),
    IMPORT("Nhập URI", Icons.Rounded.AddCircleOutline),
    SETTINGS("Cài đặt", Icons.Rounded.Settings),
}

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            OpenFreeVpnTheme {
                val uiState by viewModel.uiState.collectAsState()
                val pendingPermissionServer by viewModel.vpnPermissionRequest.collectAsState()
                val snackbarHostState = remember { SnackbarHostState() }
                var currentTab by remember { mutableStateOf(AppTab.HOME) }

                val vpnPrepareLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.StartActivityForResult(),
                ) { result ->
                    viewModel.onVpnPermissionResult(result.resultCode == Activity.RESULT_OK)
                }

                val notificationPermissionLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.RequestPermission(),
                ) { /* Notification permission is optional for VPN core; foreground notification still runs */ }

                LaunchedEffect(Unit) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        val granted = ContextCompat.checkSelfPermission(
                            this@MainActivity,
                            Manifest.permission.POST_NOTIFICATIONS,
                        ) == PackageManager.PERMISSION_GRANTED
                        if (!granted) {
                            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                    }
                }

                LaunchedEffect(pendingPermissionServer) {
                    if (pendingPermissionServer != null) {
                        val prepareIntent = VpnService.prepare(this@MainActivity)
                        if (prepareIntent != null) {
                            vpnPrepareLauncher.launch(prepareIntent)
                        } else {
                            viewModel.onVpnPermissionResult(granted = true)
                        }
                    }
                }

                LaunchedEffect(uiState.statusBanner) {
                    val message = uiState.statusBanner ?: return@LaunchedEffect
                    snackbarHostState.showSnackbar(message)
                    viewModel.clearStatusBanner()
                }

                Scaffold(
                    snackbarHost = { SnackbarHost(snackbarHostState) },
                    bottomBar = {
                        NavigationBar {
                            AppTab.entries.forEach { tab ->
                                NavigationBarItem(
                                    selected = currentTab == tab,
                                    onClick = { currentTab = tab },
                                    icon = { Icon(tab.icon, contentDescription = tab.label) },
                                    label = { Text(tab.label) },
                                )
                            }
                        }
                    },
                ) { innerPadding ->
                    androidx.compose.foundation.layout.Box(
                        modifier = Modifier.padding(innerPadding),
                    ) {
                        when (currentTab) {
                            AppTab.HOME -> HomeScreen(
                                uiState = uiState,
                                onConnectToggle = {
                                    when (uiState.connectionState) {
                                        is ConnectionState.Connected,
                                        is ConnectionState.Connecting -> viewModel.disconnect()
                                        else -> viewModel.requestConnect(uiState.selectedServer)
                                    }
                                },
                                onQuickConnect = { viewModel.connectFastestServer() },
                                onOpenServers = { currentTab = AppTab.SERVERS },
                            )
                            AppTab.SERVERS -> ServersScreen(
                                uiState = uiState,
                                onSearchChange = viewModel::updateSearchQuery,
                                onProtocolFilter = viewModel::updateProtocolFilter,
                                onRefresh = viewModel::refreshServers,
                                onPingAndPrune = viewModel::pingAndPruneServers,
                                onSelectAndConnect = { server ->
                                    viewModel.requestConnect(server)
                                    currentTab = AppTab.HOME
                                },
                                onToggleFavorite = viewModel::toggleFavorite,
                            )
                            AppTab.IMPORT -> ImportScreen(
                                onImport = viewModel::importConfig,
                            )
                            AppTab.SETTINGS -> SettingsScreen(
                                uiState = uiState,
                                onSaveFeedUrl = viewModel::saveFeedUrl,
                                onSelectDns = viewModel::saveDns,
                                onToggleExcludedApp = viewModel::toggleExcludedPackage,
                                onOpenSystemVpnSettings = {
                                    runCatching { startActivity(viewModel.buildVpnSettingsIntent()) }
                                },
                            )
                        }
                    }
                }

                if (uiState.showDisclosureDialog) {
                    VpnDisclosureDialog(
                        onAccept = viewModel::acceptDisclosureAndContinue,
                        onDecline = viewModel::dismissDisclosure,
                    )
                }
            }
        }
    }
}
