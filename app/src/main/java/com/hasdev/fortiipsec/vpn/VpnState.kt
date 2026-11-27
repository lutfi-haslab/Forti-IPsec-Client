package com.hasdev.fortiipsec.vpn

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class VpnConnectionState(val label: String) {
    DISCONNECTED("Disconnected"),
    CONNECTING("Connecting (IKEv1 Phase 1)..."),
    AUTHENTICATING("Authenticating (XAuth)..."),
    CONNECTED("Connected"),
    ERROR("Error")
}

data class VpnRuntimeStatus(
    val state: VpnConnectionState = VpnConnectionState.DISCONNECTED,
    val assignedIp: String? = null,
    val dnsServers: List<String> = emptyList(),
    val errorMessage: String? = null,
    val logs: List<String> = emptyList()
)

object VpnStatusStore {
    private const val MAX_LOGS = 800
    private const val MAX_LOG_FILE_BYTES = 128 * 1024L
    private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)
    private var logFile: File? = null

    private val _status = MutableStateFlow(VpnRuntimeStatus())
    val status: StateFlow<VpnRuntimeStatus> = _status.asStateFlow()

    fun initLogFile(context: Context) {
        if (logFile != null) return
        val file = File(context.filesDir, "vpn_last.log")
        logFile = file
        if (file.exists() && _status.value.logs.isEmpty()) {
            val saved = runCatching { file.readLines().takeLast(MAX_LOGS) }.getOrDefault(emptyList())
            if (saved.isNotEmpty()) {
                _status.update { it.copy(logs = saved) }
            }
        }
    }

    fun updateState(
        state: VpnConnectionState,
        assignedIp: String? = _status.value.assignedIp,
        dnsServers: List<String> = _status.value.dnsServers,
        errorMessage: String? = null
    ) {
        _status.update { current ->
            current.copy(
                state = state,
                assignedIp = if (state == VpnConnectionState.DISCONNECTED) null else assignedIp,
                dnsServers = if (state == VpnConnectionState.DISCONNECTED) emptyList() else dnsServers,
                errorMessage = errorMessage
            )
        }
    }

    fun appendLog(message: String) {
        val timestamp = timeFormat.format(Date())
        val line = "[$timestamp] $message"
        logFile?.let { file ->
            runCatching {
                if (file.exists() && file.length() > MAX_LOG_FILE_BYTES) {
                    val tail = file.readLines().takeLast(MAX_LOGS / 2).joinToString("\n")
                    file.writeText(if (tail.isNotEmpty()) "$tail\n" else "")
                }
                file.appendText("$line\n")
            }
        }
        _status.update { current ->
            val updated = (current.logs + line).takeLast(MAX_LOGS)
            current.copy(logs = updated)
        }
    }

    fun clearLogs() {
        logFile?.let { file -> runCatching { file.writeText("") } }
        _status.update { it.copy(logs = emptyList()) }
    }
}
