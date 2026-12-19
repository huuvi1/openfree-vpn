package com.openfreevpn.app.vpn

import android.app.Notification as AndroidNotification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import android.util.Log
import androidx.core.app.NotificationCompat
import com.openfreevpn.app.MainActivity
import com.openfreevpn.app.R
import com.openfreevpn.app.data.model.VpnProtocol
import com.openfreevpn.app.data.model.VpnServer
import com.openfreevpn.app.data.model.VpnServerDto
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterface as LibboxNetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification as LibboxNotification
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.RoutePrefixIterator
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface

class SingBoxVpnService : VpnService(), PlatformInterface, CommandServerHandler {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val json = Json { ignoreUnknownKeys = true }
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }

    @Volatile
    private var connectJob: Job? = null

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var commandServer: CommandServer? = null

    @Volatile
    private var activeServer: VpnServer? = null

    @Volatile
    private var activeExcludedPackages: Set<String> = emptySet()

    @Volatile
    private var interfaceListener: InterfaceUpdateListener? = null

    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val server = VpnServer(
                    id = intent.getStringExtra(EXTRA_SERVER_ID).orEmpty(),
                    name = intent.getStringExtra(EXTRA_SERVER_NAME) ?: "VPN Server",
                    protocol = VpnProtocol.fromWire(intent.getStringExtra(EXTRA_PROTOCOL).orEmpty()),
                    host = intent.getStringExtra(EXTRA_HOST).orEmpty(),
                    port = intent.getIntExtra(EXTRA_PORT, 443),
                    countryCode = intent.getStringExtra(EXTRA_COUNTRY_CODE) ?: "ZZ",
                    countryName = intent.getStringExtra(EXTRA_COUNTRY_NAME) ?: "Global",
                    latencyMs = null,
                    speedMbps = null,
                    score = 0,
                    source = "active",
                    singboxOutboundJson = intent.getStringExtra(EXTRA_OUTBOUND_JSON),
                    rawConfig = intent.getStringExtra(EXTRA_RAW_CONFIG).orEmpty(),
                    updatedAt = "",
                )
                val dnsServer = intent.getStringExtra(EXTRA_DNS) ?: "1.1.1.1"
                val excluded = intent.getStringArrayListExtra(EXTRA_EXCLUDED_PACKAGES)?.toSet() ?: emptySet()

                activeServer = server
                activeExcludedPackages = excluded + packageName

                startForeground(NOTIFICATION_ID, buildNotification("Đang kết nối: ${server.name}"))
                VpnEngineState.setConnecting(server, "Đang thiết lập đường hầm...")

                connectJob?.cancel()
                connectJob = scope.launch {
                    startSingBoxCandidates(listOf(server), dnsServer, activeExcludedPackages)
                }
            }
            ACTION_CONNECT_FAILOVER -> {
                val candidatesJson = intent.getStringExtra(EXTRA_CANDIDATES_JSON).orEmpty()
                val candidates = runCatching {
                    json.decodeFromString(ListSerializer(VpnServerDto.serializer()), candidatesJson)
                        .map { dto ->
                            VpnServer(
                                id = dto.id,
                                name = dto.name,
                                protocol = VpnProtocol.fromWire(dto.protocol),
                                host = dto.host,
                                port = dto.port,
                                countryCode = dto.countryCode,
                                countryName = dto.countryName,
                                latencyMs = dto.latencyMs,
                                speedMbps = dto.speedMbps,
                                score = dto.score,
                                source = dto.source,
                                singboxOutboundJson = dto.singboxOutbound?.toString(),
                                rawConfig = dto.rawConfig,
                                updatedAt = dto.updatedAt,
                            )
                        }
                }.getOrDefault(emptyList())

                if (candidates.isEmpty()) {
                    VpnEngineState.setError("Không có máy chủ nào để thử kết nối.")
                    stopSelfCleanly()
                    return START_NOT_STICKY
                }

                val dnsServer = intent.getStringExtra(EXTRA_DNS) ?: "1.1.1.1"
                val excluded = intent.getStringArrayListExtra(EXTRA_EXCLUDED_PACKAGES)?.toSet() ?: emptySet()
                activeServer = candidates.first()
                activeExcludedPackages = excluded + packageName

                startForeground(NOTIFICATION_ID, buildNotification("Đang tự động tìm máy chủ sống..."))
                VpnEngineState.setConnecting(candidates.first(), "Đang thử (1/${candidates.size}): ${candidates.first().name}")

                connectJob?.cancel()
                connectJob = scope.launch {
                    startSingBoxCandidates(candidates, dnsServer, activeExcludedPackages)
                }
            }
        }
        return START_STICKY
    }

    private suspend fun startSingBoxCandidates(
        candidates: List<VpnServer>,
        dnsServer: String,
        excludedPackages: Set<String>,
    ) {
        try {
            LibboxRuntime.ensureSetup(applicationContext)
            stopCommandServerInternal()

            val serverInstance = Libbox.newCommandServer(this, this)
            commandServer = serverInstance
            serverInstance.start()

            val overrideOptions = OverrideOptions().apply {
                autoRedirect = false
                excludePackage = stringIterator(excludedPackages.toList())
            }

            var lastError: String? = null
            for ((idx, candidate) in candidates.withIndex()) {
                if (!scope.isActive) return
                activeServer = candidate
                val labelIndex = "(${idx + 1}/${candidates.size})"

                val configJson = try {
                    SingBoxConfigBuilder.buildConfig(
                        server = candidate,
                        dnsServer = dnsServer,
                        excludedPackages = excludedPackages,
                    )
                } catch (err: Exception) {
                    lastError = err.message
                    Log.w(TAG, "Skipping invalid candidate ${candidate.name}: ${err.message}")
                    VpnEngineState.reportFailed(candidate.id)
                    continue
                }

                val valid = LibboxRuntime.checkConfig(configJson)
                if (valid.isFailure) {
                    lastError = valid.exceptionOrNull()?.message
                    Log.w(TAG, "Config check failed for ${candidate.name}: $lastError")
                    VpnEngineState.reportFailed(candidate.id)
                    continue
                }

                val attemptText = if (candidates.size > 1) {
                    "Đang thử $labelIndex: ${candidate.name}"
                } else {
                    "Đang thiết lập đường hầm: ${candidate.name}"
                }
                VpnEngineState.setConnecting(candidate, attemptText)
                updateNotification(attemptText)

                try {
                    serverInstance.startOrReloadService(configJson, overrideOptions)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    lastError = e.message
                    Log.w(TAG, "startOrReloadService failed for ${candidate.name}: ${e.message}")
                    VpnEngineState.reportFailed(candidate.id)
                    continue
                }

                if (!scope.isActive) return
                val verifyText = if (candidates.size > 1) {
                    "Đang xác thực Internet $labelIndex..."
                } else {
                    "Đang xác thực kết nối Internet thật..."
                }
                VpnEngineState.setConnecting(candidate, verifyText)
                updateNotification(verifyText)

                // Small settle window for TUN/outbound initialization
                delay(350L)

                val realRtt = verifyRealInternet(serverInstance, timeoutMs = 6000L)
                if (realRtt != null) {
                    VpnEngineState.reportVerified(candidate.id, realRtt)
                    VpnEngineState.setConnected(
                        server = candidate,
                        engineLabel = "Sing-box ${Libbox.version()} · ${realRtt}ms ✓",
                    )
                    updateNotification("Đã kết nối (${realRtt}ms): ${candidate.name}")
                    Log.i(TAG, "Verified real Internet via ${candidate.name} (${candidate.protocol.wireName}) in ${realRtt}ms")
                    return
                } else {
                    lastError = "Không truy cập được Internet qua ${candidate.name}"
                    Log.w(TAG, "URL-test failed for ${candidate.name} (${candidate.protocol.wireName})")
                    VpnEngineState.reportFailed(candidate.id)
                }
            }

            stopCommandServerInternal()
            val errorMsg = if (candidates.size > 1) {
                "Đã thử ${candidates.size} máy chủ nhưng không vào được Internet thật. Hãy bấm 'Test ping & Lọc máy chủ chết' rồi thử lại."
            } else {
                lastError ?: "Máy chủ không vào được Internet thật."
            }
            VpnEngineState.setError(errorMsg, candidates.lastOrNull())
            stopSelfCleanly()
        } catch (_: CancellationException) {
            Log.i(TAG, "Connection/failover cancelled by user")
        } catch (ex: Exception) {
            Log.e(TAG, "Failed to start sing-box tunnel", ex)
            stopCommandServerInternal()
            VpnEngineState.setError(ex.message ?: "Không thể khởi động kết nối Sing-box", activeServer)
            stopSelfCleanly()
        }
    }

    /**
     * Routes a real HTTP GET request through the active sing-box tunnel using CommandServer.newHTTPClient()
     * so dead/broken nodes never report a fake "Connected" state.
     */
    private suspend fun verifyRealInternet(serverInstance: CommandServer, timeoutMs: Long = 6000L): Int? {
        val testUrls = listOf(
            "http://captive.apple.com/hotspot-detect.html",
            "http://www.gstatic.com/generate_204",
        )
        return withTimeoutOrNull(timeoutMs) {
            withContext(Dispatchers.IO) {
                for (url in testUrls) {
                    val client = runCatching { serverInstance.newHTTPClient() }.getOrNull() ?: return@withContext null
                    val startNs = System.nanoTime()
                    try {
                        val req = client.newRequest()
                        req.setMethod("GET")
                        req.setURL(url)
                        req.execute()
                        val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                        return@withContext elapsedMs
                    } catch (e: Exception) {
                        val msg = e.message.orEmpty()
                        // libbox HTTPRequest.execute() throws on non-200 status codes such as HTTP 204 No Content.
                        // Receiving HTTP 200/204/301/302 proves traffic reached the real Internet through the tunnel.
                        if (
                            msg.contains("HTTP 204") ||
                            msg.contains("HTTP 200") ||
                            msg.contains("HTTP 301") ||
                            msg.contains("HTTP 302")
                        ) {
                            val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt().coerceAtLeast(1)
                            return@withContext elapsedMs
                        }
                        Log.d(TAG, "verifyRealInternet failed for $url: $msg")
                    } finally {
                        runCatching { client.close() }
                    }
                }
                null
            }
        }
    }

    private fun stopCommandServerInternal() {
        val srv = commandServer
        commandServer = null
        if (srv != null) {
            runCatching { srv.closeService() }.onFailure { Log.w(TAG, "closeService: ${it.message}") }
            runCatching { srv.close() }.onFailure { Log.w(TAG, "close: ${it.message}") }
        }
        unregisterNetworkCallback()
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    private fun stopTunnel() {
        VpnEngineState.setDisconnecting()
        connectJob?.cancel()
        connectJob = null
        scope.launch {
            stopCommandServerInternal()
            activeServer = null
            VpnEngineState.setDisconnected()
            stopSelfCleanly()
        }
    }

    private fun stopSelfCleanly() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopCommandServerInternal()
        scope.cancel()
        super.onDestroy()
    }

    // ------------------------------------------------------------------
    // PlatformInterface implementation for sing-box v1.14.10
    // ------------------------------------------------------------------

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        protect(fd)
    }

    override fun openTun(options: TunOptions): Int {
        if (prepare(this) != null) {
            error("Thiếu quyền VPN hoặc đã bị thu hồi")
        }

        val builder = Builder()
            .setSession("OpenFreeVPN")
            .setMtu(if (options.mtu > 0) options.mtu else 1420)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val inet4Addresses = options.inet4Address.toList()
        for (addr in inet4Addresses) {
            builder.addAddress(addr.address(), addr.prefix())
        }

        val inet6Addresses = options.inet6Address.toList()
        for (addr in inet6Addresses) {
            builder.addAddress(addr.address(), addr.prefix())
        }

        if (options.autoRoute) {
            val dnsMode = options.dnsMode?.value
            if (dnsMode != Libbox.DNSModeDisabled) {
                runCatching { options.dnsServerAddress?.toList() }.getOrNull()?.forEach { dns ->
                    runCatching { builder.addDnsServer(dns) }
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val routes4 = options.inet4RouteAddress.toList()
                if (routes4.isNotEmpty()) {
                    routes4.forEach { r -> builder.addRoute(IpPrefix(InetAddress.getByName(r.address()), r.prefix())) }
                } else if (inet4Addresses.isNotEmpty()) {
                    builder.addRoute("0.0.0.0", 0)
                }

                val routes6 = options.inet6RouteAddress.toList()
                if (routes6.isNotEmpty()) {
                    routes6.forEach { r -> builder.addRoute(IpPrefix(InetAddress.getByName(r.address()), r.prefix())) }
                } else if (inet6Addresses.isNotEmpty()) {
                    builder.addRoute("::", 0)
                }

                options.inet4RouteExcludeAddress.toList().forEach { r ->
                    runCatching { builder.excludeRoute(IpPrefix(InetAddress.getByName(r.address()), r.prefix())) }
                }
                options.inet6RouteExcludeAddress.toList().forEach { r ->
                    runCatching { builder.excludeRoute(IpPrefix(InetAddress.getByName(r.address()), r.prefix())) }
                }
            } else {
                val range4 = options.inet4RouteRange.toList()
                if (range4.isNotEmpty()) {
                    range4.forEach { r -> builder.addRoute(r.address(), r.prefix()) }
                } else if (inet4Addresses.isNotEmpty()) {
                    builder.addRoute("0.0.0.0", 0)
                }
                options.inet6RouteRange.toList().forEach { r ->
                    builder.addRoute(r.address(), r.prefix())
                }
            }

            val excludes = options.excludePackage?.toList().orEmpty().toSet() + activeExcludedPackages + packageName
            excludes.forEach { pkg ->
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }

        val pfd = builder.establish() ?: error("Không thể mở giao diện TUN (VpnService.Builder.establish() returned null)")
        tunInterface = pfd
        Log.i(TAG, "Opened TUN fd=${pfd.fd}")
        return pfd.fd
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        interfaceListener = listener
        unregisterNetworkCallback()
        if (listener == null) return

        // Report current active network immediately
        notifyDefaultInterface(connectivity.activeNetwork, listener)

        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                notifyDefaultInterface(network, interfaceListener)
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                notifyDefaultInterface(network, interfaceListener)
            }

            override fun onLost(network: Network) {
                val active = connectivity.activeNetwork
                if (active != null && active != network) {
                    notifyDefaultInterface(active, interfaceListener)
                } else {
                    interfaceListener?.updateDefaultInterface("", -1, false, false)
                }
            }
        }
        networkCallback = callback
        runCatching {
            connectivity.registerNetworkCallback(request, callback)
        }.onFailure {
            Log.w(TAG, "registerNetworkCallback failed: ${it.message}")
        }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        unregisterNetworkCallback()
        interfaceListener = null
    }

    private fun unregisterNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        runCatching { connectivity.unregisterNetworkCallback(cb) }
    }

    private fun notifyDefaultInterface(network: Network?, listener: InterfaceUpdateListener?) {
        if (listener == null) return
        if (network == null) {
            listener.updateDefaultInterface("", -1, false, false)
            return
        }
        val linkProps = connectivity.getLinkProperties(network) ?: return
        val caps = connectivity.getNetworkCapabilities(network)
        val ifName = linkProps.interfaceName ?: return
        val ifIndex = runCatching { NetworkInterface.getByName(ifName)?.index ?: -1 }.getOrDefault(-1)
        val isExpensive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
        listener.updateDefaultInterface(ifName, ifIndex, isExpensive, false)
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val result = mutableListOf<LibboxNetworkInterface>()
        val allSysInterfaces = runCatching { NetworkInterface.getNetworkInterfaces()?.toList() }.getOrNull().orEmpty()

        for (network in connectivity.allNetworks) {
            val lp = connectivity.getLinkProperties(network) ?: continue
            val caps = connectivity.getNetworkCapabilities(network) ?: continue
            val name = lp.interfaceName ?: continue
            val sysIf = allSysInterfaces.firstOrNull { it.name == name } ?: continue

            val type = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                else -> Libbox.InterfaceTypeOther
            }
            var flags = 0
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
            }
            if (sysIf.isLoopback) flags = flags or OsConstants.IFF_LOOPBACK
            if (sysIf.isPointToPoint) flags = flags or OsConstants.IFF_POINTOPOINT
            if (runCatching { sysIf.supportsMulticast() }.getOrDefault(false)) {
                flags = flags or OsConstants.IFF_MULTICAST
            }

            val addresses = sysIf.interfaceAddresses.map { ia ->
                val host = if (ia.address is Inet6Address) {
                    Inet6Address.getByAddress(ia.address.address).hostAddress
                } else {
                    ia.address.hostAddress
                }
                "$host/${ia.networkPrefixLength}"
            }
            val dnsList = lp.dnsServers.mapNotNull { it.hostAddress }
            val gateways = lp.routes
                .filter { it.destination.prefixLength == 0 }
                .mapNotNull { it.gateway }
                .filterNot { it.isAnyLocalAddress }
                .mapNotNull { it.hostAddress }

            result.add(
                LibboxNetworkInterface().apply {
                    index = sysIf.index
                    mtu = runCatching { sysIf.mtu }.getOrDefault(1500)
                    setName(name)
                    setAddresses(stringIterator(addresses))
                    setFlags(flags)
                    setType(type)
                    setDNSServer(stringIterator(dnsList))
                    setGateway(stringIterator(gateways))
                    metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                }
            )
        }
        return object : NetworkInterfaceIterator {
            private val iter = result.iterator()
            override fun hasNext(): Boolean = iter.hasNext()
            override fun next(): LibboxNetworkInterface = iter.next()
        }
    }

    override fun localDNSTransport(): LocalDNSTransport? = null
    override fun underNetworkExtension(): Boolean = false
    override fun underAppStore(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun clearDNSCache() {}
    override fun readWIFIState(): WIFIState = Libbox.newWIFIState("", "")
    override fun registerMyInterface(name: String?) {}
    override fun sendNotification(notification: LibboxNotification?) {
        val title = notification?.title ?: return
        val body = notification.body.orEmpty()
        updateNotification(if (body.isNotBlank()) "$title: $body" else title)
    }
    override fun cancelNotification(identifier: String?, typeID: Int) {}
    override fun startNeighborMonitor(listener: NeighborUpdateListener?) {}
    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) {}
    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String?,
        sourcePort: Int,
        destinationAddress: String?,
        destinationPort: Int,
    ): ConnectionOwner = error("findConnectionOwner not used")
    override fun usePlatformShell(): Boolean = false
    override fun checkPlatformShell() = error("platform shell disabled")
    override fun openShellSession(
        user: PlatformUser?,
        command: String?,
        environ: StringIterator?,
        term: String?,
        rows: Int,
        cols: Int,
    ): ShellSession = error("platform shell disabled")
    override fun lookupUser(username: String?): PlatformUser = error("lookupUser disabled")
    override fun lookupSFTPServer(): String = error("sftp disabled")
    override fun readSystemSSHHostKey(): String = error("ssh host key disabled")
    override fun tailscaleHostname(): String = Build.MODEL
    override fun usePlatformBridge(): Boolean = false
    override fun createBridge(options: BridgeOptions?): BridgeSession = error("bridge disabled")

    // ------------------------------------------------------------------
    // CommandServerHandler implementation
    // ------------------------------------------------------------------

    override fun serviceStop() {
        stopTunnel()
    }

    override fun serviceReload() {}

    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus().apply {
        available = false
        enabled = false
    }

    override fun setSystemProxyEnabled(enabled: Boolean) {}

    override fun triggerNativeCrash() {}

    override fun writeDebugMessage(message: String?) {
        if (!message.isNullOrBlank()) Log.d(TAG, message)
    }

    override fun connectSSHAgent(): Int = -1

    // ------------------------------------------------------------------
    // Notification helpers
    // ------------------------------------------------------------------

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.vpn_channel_description)
                setShowBadge(false)
            }
            manager.createNotificationChannel(channel)
        }
    }

    private fun updateNotification(statusText: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(statusText))
    }

    private fun buildNotification(statusText: String): AndroidNotification {
        val openAppIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val disconnectIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, SingBoxVpnService::class.java).apply { action = ACTION_DISCONNECT },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(statusText)
            .setOngoing(true)
            .setContentIntent(openAppIntent)
            .addAction(
                R.drawable.ic_vpn_notification,
                getString(R.string.vpn_action_disconnect),
                disconnectIntent,
            )
            .build()
    }

    // ------------------------------------------------------------------
    // Iterator helpers
    // ------------------------------------------------------------------

    private fun stringIterator(items: List<String>): StringIterator = object : StringIterator {
        private var idx = 0
        override fun hasNext(): Boolean = idx < items.size
        override fun len(): Int = items.size
        override fun next(): String = items[idx++]
    }

    private fun StringIterator?.toList(): List<String> {
        if (this == null) return emptyList()
        val out = mutableListOf<String>()
        while (hasNext()) out.add(next())
        return out
    }

    private fun RoutePrefixIterator?.toList(): List<io.nekohasekai.libbox.RoutePrefix> {
        if (this == null) return emptyList()
        val out = mutableListOf<io.nekohasekai.libbox.RoutePrefix>()
        while (hasNext()) out.add(next())
        return out
    }

    companion object {
        private const val TAG = "SingBoxVpnService"
        private const val CHANNEL_ID = "openfreevpn_status"
        private const val NOTIFICATION_ID = 1001

        const val ACTION_CONNECT = "com.openfreevpn.app.action.CONNECT"
        const val ACTION_CONNECT_FAILOVER = "com.openfreevpn.app.action.CONNECT_FAILOVER"
        const val ACTION_DISCONNECT = "com.openfreevpn.app.action.DISCONNECT"

        const val EXTRA_CANDIDATES_JSON = "extra_candidates_json"

        const val EXTRA_SERVER_ID = "extra_server_id"
        const val EXTRA_SERVER_NAME = "extra_server_name"
        const val EXTRA_PROTOCOL = "extra_protocol"
        const val EXTRA_HOST = "extra_host"
        const val EXTRA_PORT = "extra_port"
        const val EXTRA_COUNTRY_CODE = "extra_country_code"
        const val EXTRA_COUNTRY_NAME = "extra_country_name"
        const val EXTRA_OUTBOUND_JSON = "extra_outbound_json"
        const val EXTRA_RAW_CONFIG = "extra_raw_config"
        const val EXTRA_DNS = "extra_dns"
        const val EXTRA_EXCLUDED_PACKAGES = "extra_excluded_packages"
    }
}
