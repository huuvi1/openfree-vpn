package com.openfreevpn.app.data.local

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.openfreevpn.app.BuildConfig
import com.openfreevpn.app.data.model.DeviceWireGuardIdentity
import com.openfreevpn.app.data.model.UserPreferences
import com.openfreevpn.app.vpn.WireGuardKeyGen
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.util.UUID

private val Context.dataStore by preferencesDataStore(name = "openfree_vpn_prefs")

class PreferencesRepository(private val context: Context) {

    private object Keys {
        val VPN_DISCLOSURE_ACCEPTED = booleanPreferencesKey("vpn_disclosure_accepted")
        val FEED_URL = stringPreferencesKey("feed_url")
        val SELECTED_DNS = stringPreferencesKey("selected_dns")
        val EXCLUDED_PACKAGES = stringSetPreferencesKey("excluded_packages")
        val SELECTED_SERVER_ID = stringPreferencesKey("selected_server_id")
        val DEVICE_ID = stringPreferencesKey("device_id")
        val WG_PRIVATE_KEY = stringPreferencesKey("wg_private_key")
        val WG_PUBLIC_KEY = stringPreferencesKey("wg_public_key")
        val ORACLE_ASSIGNED_IP = stringPreferencesKey("oracle_assigned_ip")
        val ORACLE_ENDPOINT = stringPreferencesKey("oracle_endpoint")
        val ORACLE_SERVER_PUBKEY = stringPreferencesKey("oracle_server_pubkey")
    }

    val preferences: Flow<UserPreferences> = context.dataStore.data.map { prefs ->
        UserPreferences(
            vpnDisclosureAccepted = prefs[Keys.VPN_DISCLOSURE_ACCEPTED] ?: false,
            feedUrl = prefs[Keys.FEED_URL].takeUnless { it.isNullOrBlank() } ?: BuildConfig.DEFAULT_FEED_URL,
            selectedDns = prefs[Keys.SELECTED_DNS].takeUnless { it.isNullOrBlank() } ?: "1.1.1.1",
            excludedPackages = prefs[Keys.EXCLUDED_PACKAGES] ?: emptySet(),
            selectedServerId = prefs[Keys.SELECTED_SERVER_ID],
            deviceId = prefs[Keys.DEVICE_ID].orEmpty(),
            wgPrivateKey = prefs[Keys.WG_PRIVATE_KEY].orEmpty(),
            wgPublicKey = prefs[Keys.WG_PUBLIC_KEY].orEmpty(),
            oracleAssignedIp = prefs[Keys.ORACLE_ASSIGNED_IP].orEmpty(),
            oracleEndpoint = prefs[Keys.ORACLE_ENDPOINT].orEmpty(),
            oracleServerPubKey = prefs[Keys.ORACLE_SERVER_PUBKEY].orEmpty(),
        )
    }

    suspend fun getOrCreateWireGuardIdentity(): DeviceWireGuardIdentity {
        val current = preferences.first()
        if (current.deviceId.isNotBlank() && current.wgPrivateKey.isNotBlank() && current.wgPublicKey.isNotBlank()) {
            return DeviceWireGuardIdentity(
                deviceId = current.deviceId,
                privateKey = current.wgPrivateKey,
                publicKey = current.wgPublicKey,
            )
        }
        val deviceId = current.deviceId.ifBlank { "and-${UUID.randomUUID().toString().replace("-", "")}" }
        val keyPair = WireGuardKeyGen.generateKeyPair()
        context.dataStore.edit { prefs ->
            prefs[Keys.DEVICE_ID] = deviceId
            prefs[Keys.WG_PRIVATE_KEY] = keyPair.privateKey
            prefs[Keys.WG_PUBLIC_KEY] = keyPair.publicKey
        }
        return DeviceWireGuardIdentity(
            deviceId = deviceId,
            privateKey = keyPair.privateKey,
            publicKey = keyPair.publicKey,
        )
    }

    suspend fun saveOracleAssignment(assignedIp: String, endpoint: String, serverPubKey: String) {
        context.dataStore.edit { prefs ->
            prefs[Keys.ORACLE_ASSIGNED_IP] = assignedIp
            prefs[Keys.ORACLE_ENDPOINT] = endpoint
            prefs[Keys.ORACLE_SERVER_PUBKEY] = serverPubKey
        }
    }

    suspend fun setDisclosureAccepted(accepted: Boolean) {
        context.dataStore.edit { it[Keys.VPN_DISCLOSURE_ACCEPTED] = accepted }
    }

    suspend fun setFeedUrl(url: String) {
        context.dataStore.edit { it[Keys.FEED_URL] = url.trim() }
    }

    suspend fun setSelectedDns(dns: String) {
        context.dataStore.edit { it[Keys.SELECTED_DNS] = dns.trim() }
    }

    suspend fun setExcludedPackages(packages: Set<String>) {
        context.dataStore.edit { it[Keys.EXCLUDED_PACKAGES] = packages }
    }

    suspend fun toggleExcludedPackage(packageName: String) {
        context.dataStore.edit { prefs ->
            val current = prefs[Keys.EXCLUDED_PACKAGES]?.toMutableSet() ?: mutableSetOf()
            if (!current.add(packageName)) {
                current.remove(packageName)
            }
            prefs[Keys.EXCLUDED_PACKAGES] = current
        }
    }

    suspend fun setSelectedServerId(serverId: String?) {
        context.dataStore.edit { prefs ->
            if (serverId == null) {
                prefs.remove(Keys.SELECTED_SERVER_ID)
            } else {
                prefs[Keys.SELECTED_SERVER_ID] = serverId
            }
        }
    }
}
