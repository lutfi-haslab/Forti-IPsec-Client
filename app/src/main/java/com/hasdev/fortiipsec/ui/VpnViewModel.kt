package com.hasdev.fortiipsec.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import com.hasdev.fortiipsec.data.ProfileRepository
import com.hasdev.fortiipsec.data.VpnProfile
import com.hasdev.fortiipsec.vpn.FortiIpsecVpnService
import com.hasdev.fortiipsec.vpn.VpnConnectionState
import com.hasdev.fortiipsec.vpn.VpnRuntimeStatus
import com.hasdev.fortiipsec.vpn.VpnStatusStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class VpnViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = ProfileRepository(application)

    private val _profile = MutableStateFlow(repository.loadProfile())
    val profile: StateFlow<VpnProfile> = _profile.asStateFlow()

    val runtimeStatus: StateFlow<VpnRuntimeStatus> = VpnStatusStore.status

    fun saveProfile(updated: VpnProfile) {
        repository.saveProfile(updated)
        _profile.value = updated
        VpnStatusStore.appendLog("Profile '${updated.connectionName}' saved.")
    }

    fun toggleConnection(onRequestVpnPermission: () -> Unit) {
        val current = runtimeStatus.value.state
        if (current == VpnConnectionState.CONNECTED ||
            current == VpnConnectionState.CONNECTING ||
            current == VpnConnectionState.AUTHENTICATING
        ) {
            FortiIpsecVpnService.stop(getApplication())
        } else {
            onRequestVpnPermission()
        }
    }

    fun onVpnPermissionGranted() {
        FortiIpsecVpnService.start(getApplication())
    }

    fun clearLogs() {
        VpnStatusStore.clearLogs()
    }
}
