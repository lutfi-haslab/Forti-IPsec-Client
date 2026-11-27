package com.hasdev.fortiipsec.vpn

import com.hasdev.fortiipsec.data.VpnProfile

/**
 * JNI bridge to the native strongSwan (libcharon + kernel-libipsec) engine.
 */
object NativeVpnEngine {

    private var libraryLoaded = false

    init {
        libraryLoaded = runCatching {
            System.loadLibrary("forti_ipsec_jni")
            true
        }.getOrElse { err ->
            VpnStatusStore.appendLog("Failed to load native JNI library: ${err.message}")
            false
        }
    }

    fun isNativeEngineReady(): Boolean = libraryLoaded && nativeIsStrongSwanLinked()

    fun startTunnel(
        profile: VpnProfile,
        protectSocket: (Int) -> Boolean,
        configureTun: (
            virtualIp: String,
            prefixLen: Int,
            dnsList: List<String>,
            routes: List<Pair<String, Int>>
        ) -> Int
    ) {
        if (!libraryLoaded) return
        nativeStartTunnel(
            gateway = profile.remoteGateway,
            psk = profile.preSharedKey,
            username = profile.username,
            password = profile.password,
            ikeVersion = profile.ikeVersion.name,
            ikeMode = profile.ikeMode.name,
            phase1Proposals = profile.toPhase1ProposalString(),
            phase2Proposals = profile.toPhase2ProposalString(),
            phase1Lifetime = profile.phase1KeyLifeSec,
            phase2Lifetime = profile.phase2KeyLifeSec,
            dpdEnabled = profile.deadPeerDetection,
            natTraversal = profile.natTraversal,
            callback = object : NativeCallback {
                override fun onProtectSocket(fd: Int): Boolean = protectSocket(fd)

                override fun onConfigureTun(
                    virtualIp: String,
                    prefixLen: Int,
                    dnsServers: Array<String>
                ): Int = configureTun(virtualIp, prefixLen, dnsServers.toList(), emptyList())

                override fun onLog(message: String) {
                    VpnStatusStore.appendLog(message)
                }

                override fun onStateChanged(stateCode: Int, detail: String?) {
                    val state = when (stateCode) {
                        1 -> VpnConnectionState.CONNECTING
                        2 -> VpnConnectionState.AUTHENTICATING
                        3 -> VpnConnectionState.CONNECTED
                        4 -> VpnConnectionState.ERROR
                        else -> VpnConnectionState.DISCONNECTED
                    }
                    VpnStatusStore.updateState(state = state, errorMessage = detail)
                }
            }
        )
    }

    fun stopTunnel() {
        if (libraryLoaded) {
            nativeStopTunnel()
        }
    }

    private interface NativeCallback {
        fun onProtectSocket(fd: Int): Boolean
        fun onConfigureTun(virtualIp: String, prefixLen: Int, dnsServers: Array<String>): Int
        fun onLog(message: String)
        fun onStateChanged(stateCode: Int, detail: String?)
    }

    private external fun nativeIsStrongSwanLinked(): Boolean

    private external fun nativeStartTunnel(
        gateway: String,
        psk: String,
        username: String,
        password: String,
        ikeVersion: String,
        ikeMode: String,
        phase1Proposals: String,
        phase2Proposals: String,
        phase1Lifetime: Int,
        phase2Lifetime: Int,
        dpdEnabled: Boolean,
        natTraversal: Boolean,
        callback: NativeCallback
    )

    private external fun nativeStopTunnel()
}
