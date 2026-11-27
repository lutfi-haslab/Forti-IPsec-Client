package com.hasdev.fortiipsec.data

import org.json.JSONObject

enum class IkeVersion(val label: String) {
    IKEV1("IKEv1"),
    IKEV2("IKEv2")
}

enum class IkeMode(val label: String) {
    MAIN("Main"),
    AGGRESSIVE("Aggressive")
}

enum class IpAssignmentMode(val label: String) {
    MODE_CONFIG("Mode Config"),
    MANUALLY_SET("Manually Set"),
    DHCP_OVER_IPSEC("DHCP over IPsec")
}

/**
 * IPsec VPN profile matching FortiClient's IPsec configuration fields:
 * IKEv1 Aggressive Mode + PSK + XAuth + Mode Config + Phase 1/2 proposals & DH Group.
 */
data class VpnProfile(
    val id: String = "default",
    val connectionName: String = "My IPsec VPN",
    val remoteGateway: String = "",
    val preSharedKey: String = "",
    val username: String = "",
    val password: String = "",
    val saveLogin: Boolean = true,
    val ikeVersion: IkeVersion = IkeVersion.IKEV1,
    val ikeMode: IkeMode = IkeMode.AGGRESSIVE,
    val ipAssignment: IpAssignmentMode = IpAssignmentMode.MODE_CONFIG,
    val phase1PrimaryProposal: String = "aes256-sha256",
    val phase1FallbackProposal: String = "des-sha1",
    val phase1DhGroup: Int = 5,
    val phase1KeyLifeSec: Int = 86400,
    val localId: String = "",
    val deadPeerDetection: Boolean = true,
    val natTraversal: Boolean = true,
    val enableLocalLan: Boolean = false,
    val phase2PrimaryProposal: String = "aes256-sha1",
    val phase2FallbackProposal: String = "des-sha1",
    val phase2KeyLifeSec: Int = 43200,
    val replayDetection: Boolean = true,
    val perfectForwardSecrecy: Boolean = true,
    val phase2DhGroup: Int = 5
) {
    fun toPhase1ProposalString(): String {
        val dh = "modp${dhGroupToBits(phase1DhGroup)}"
        return listOf(phase1PrimaryProposal, phase1FallbackProposal)
            .filter { it.isNotBlank() }
            .joinToString(",") { "$it-$dh" }
    }

    fun toPhase2ProposalString(): String {
        val suffix = if (perfectForwardSecrecy) "-modp${dhGroupToBits(phase2DhGroup)}" else ""
        return listOf(phase2PrimaryProposal, phase2FallbackProposal)
            .filter { it.isNotBlank() }
            .joinToString(",") { "$it$suffix" }
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("connectionName", connectionName)
        put("remoteGateway", remoteGateway)
        put("preSharedKey", preSharedKey)
        put("username", username)
        put("password", if (saveLogin) password else "")
        put("saveLogin", saveLogin)
        put("ikeVersion", ikeVersion.name)
        put("ikeMode", ikeMode.name)
        put("ipAssignment", ipAssignment.name)
        put("phase1PrimaryProposal", phase1PrimaryProposal)
        put("phase1FallbackProposal", phase1FallbackProposal)
        put("phase1DhGroup", phase1DhGroup)
        put("phase1KeyLifeSec", phase1KeyLifeSec)
        put("localId", localId)
        put("deadPeerDetection", deadPeerDetection)
        put("natTraversal", natTraversal)
        put("enableLocalLan", enableLocalLan)
        put("phase2PrimaryProposal", phase2PrimaryProposal)
        put("phase2FallbackProposal", phase2FallbackProposal)
        put("phase2KeyLifeSec", phase2KeyLifeSec)
        put("replayDetection", replayDetection)
        put("perfectForwardSecrecy", perfectForwardSecrecy)
        put("phase2DhGroup", phase2DhGroup)
    }

    companion object {
        fun dhGroupToBits(group: Int): Int = when (group) {
            1 -> 768
            2 -> 1024
            5 -> 1536
            14 -> 2048
            15 -> 3072
            16 -> 4096
            17 -> 6144
            18 -> 8192
            else -> 1536
        }

        fun fromJson(json: JSONObject): VpnProfile = VpnProfile(
            id = json.optString("id", "default"),
            connectionName = json.optString("connectionName", "My IPsec VPN"),
            remoteGateway = json.optString("remoteGateway", ""),
            preSharedKey = json.optString("preSharedKey", ""),
            username = json.optString("username", ""),
            password = json.optString("password", ""),
            saveLogin = json.optBoolean("saveLogin", true),
            ikeVersion = runCatching { IkeVersion.valueOf(json.optString("ikeVersion")) }
                .getOrDefault(IkeVersion.IKEV1),
            ikeMode = runCatching { IkeMode.valueOf(json.optString("ikeMode")) }
                .getOrDefault(IkeMode.AGGRESSIVE),
            ipAssignment = runCatching { IpAssignmentMode.valueOf(json.optString("ipAssignment")) }
                .getOrDefault(IpAssignmentMode.MODE_CONFIG),
            phase1PrimaryProposal = json.optString("phase1PrimaryProposal", "aes256-sha256"),
            phase1FallbackProposal = json.optString("phase1FallbackProposal", "des-sha1"),
            phase1DhGroup = json.optInt("phase1DhGroup", 5),
            phase1KeyLifeSec = json.optInt("phase1KeyLifeSec", 86400),
            localId = json.optString("localId", ""),
            deadPeerDetection = json.optBoolean("deadPeerDetection", true),
            natTraversal = json.optBoolean("natTraversal", true),
            enableLocalLan = json.optBoolean("enableLocalLan", false),
            phase2PrimaryProposal = json.optString("phase2PrimaryProposal", "aes256-sha1"),
            phase2FallbackProposal = json.optString("phase2FallbackProposal", "des-sha1"),
            phase2KeyLifeSec = json.optInt("phase2KeyLifeSec", 43200),
            replayDetection = json.optBoolean("replayDetection", true),
            perfectForwardSecrecy = json.optBoolean("perfectForwardSecrecy", true),
            phase2DhGroup = json.optInt("phase2DhGroup", 5)
        )
    }
}
