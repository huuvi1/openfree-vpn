package com.openfreevpn.app

import android.app.Application
import com.openfreevpn.app.data.local.PreferencesRepository
import com.openfreevpn.app.data.local.ServerDatabase
import com.openfreevpn.app.data.repository.VpnRepository
import com.openfreevpn.app.vpn.VpnController

class OpenFreeVpnApp : Application() {
    lateinit var repository: VpnRepository
        private set
    lateinit var vpnController: VpnController
        private set

    override fun onCreate() {
        super.onCreate()
        val database = ServerDatabase.getInstance(this)
        val prefs = PreferencesRepository(this)
        repository = VpnRepository(database.serverDao(), prefs)
        vpnController = VpnController(this)
    }
}
