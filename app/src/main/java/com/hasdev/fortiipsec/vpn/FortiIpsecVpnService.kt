package com.hasdev.fortiipsec.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.hasdev.fortiipsec.MainActivity
import com.hasdev.fortiipsec.data.ProfileRepository
import com.hasdev.fortiipsec.data.VpnProfile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class FortiIpsecVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                disconnect()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                VpnStatusStore.initLogFile(applicationContext)
                ensureNotificationChannel()
                startForeground(NOTIFICATION_ID, buildNotification("Connecting..."))
                val profile = ProfileRepository(this).loadProfile()
                connect(profile)
            }
        }
        return START_STICKY
    }

    private fun connect(profile: VpnProfile) {
        if (profile.remoteGateway.isBlank() || profile.preSharedKey.isBlank()) {
            VpnStatusStore.appendLog("ERROR: Gateway atau Pre-Shared Key belum diisi.")
            VpnStatusStore.updateState(
                VpnConnectionState.ERROR,
                errorMessage = "Gateway dan Pre-Shared Key wajib diisi"
            )
            stopSelf()
            return
        }

        VpnStatusStore.updateState(VpnConnectionState.CONNECTING)
        VpnStatusStore.appendLog(
            "Starting ${profile.ikeVersion.label} (${profile.ikeMode.label}) -> ${profile.remoteGateway}"
        )
        VpnStatusStore.appendLog("Phase 1 proposal: ${profile.toPhase1ProposalString()}")
        VpnStatusStore.appendLog("Phase 2 proposal: ${profile.toPhase2ProposalString()}")

        serviceScope.launch {
            val engineReady = NativeVpnEngine.isNativeEngineReady()
            if (!engineReady) {
                VpnStatusStore.appendLog(
                    "Native strongSwan libcharon belum terpasang di jniLibs/. " +
                        "Jalankan scripts/build-strongswan-android.sh terlebih dahulu."
                )
                VpnStatusStore.updateState(
                    VpnConnectionState.ERROR,
                    errorMessage = "Engine native strongSwan belum dibuild (lihat log)"
                )
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@launch
            }

            NativeVpnEngine.startTunnel(
                profile = profile,
                protectSocket = { fd -> protect(fd) },
                configureTun = { virtualIp, prefixLen, dnsList, routes ->
                    establishTun(profile, virtualIp, prefixLen, dnsList, routes)
                }
            )
        }
    }

    private fun establishTun(
        profile: VpnProfile,
        virtualIp: String,
        prefixLen: Int,
        dnsList: List<String>,
        routes: List<Pair<String, Int>>
    ): Int {
        return try {
            tunInterface?.close()
            val builder = Builder()
                .setSession(profile.connectionName)
                .setMtu(1400)
                .addAddress(virtualIp, prefixLen)

            runCatching { builder.addDisallowedApplication(packageName) }

            if (routes.isEmpty()) {
                builder.addRoute("0.0.0.0", 0)
            } else {
                routes.forEach { (addr, mask) -> builder.addRoute(addr, mask) }
            }

            val effectiveDns = dnsList.ifEmpty { listOf("8.8.8.8", "1.1.1.1") }
            effectiveDns.forEach { dns -> builder.addDnsServer(dns) }

            VpnStatusStore.appendLog("Establishing TUN ip=$virtualIp/$prefixLen dns=$effectiveDns")
            val pfd = try {
                // Attempt IPv6 capture first to avoid IPv6 leaks; fall back to IPv4-only if unsupported
                runCatching {
                    builder.addAddress("fd00::2", 128).addRoute("::", 0)
                }
                builder.establish()
            } catch (e: Exception) {
                VpnStatusStore.appendLog("TUN IPv6 fallback: ${e.message}")
                val ipv4Builder = Builder()
                    .setSession(profile.connectionName)
                    .setMtu(1400)
                    .addAddress(virtualIp, prefixLen)
                    .addRoute("0.0.0.0", 0)
                runCatching { ipv4Builder.addDisallowedApplication(packageName) }
                effectiveDns.forEach { dns -> ipv4Builder.addDnsServer(dns) }
                ipv4Builder.establish()
            } ?: return -1

            tunInterface = pfd
            VpnStatusStore.updateState(
                state = VpnConnectionState.CONNECTED,
                assignedIp = virtualIp,
                dnsServers = effectiveDns
            )
            updateNotification("Connected ($virtualIp)")
            pfd.fd
        } catch (t: Throwable) {
            VpnStatusStore.appendLog("establishTun failed: ${t.javaClass.simpleName}: ${t.message}")
            -1
        }
    }

    private fun disconnect() {
        VpnStatusStore.appendLog("Disconnecting VPN...")
        NativeVpnEngine.stopTunnel()
        tunInterface?.close()
        tunInterface = null
        VpnStatusStore.updateState(VpnConnectionState.DISCONNECTED)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        NativeVpnEngine.stopTunnel()
        tunInterface?.close()
        tunInterface = null
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "FortiIPsec VPN",
                NotificationManager.IMPORTANCE_LOW
            )
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(statusText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("FortiIPsec VPN")
            .setContentText(statusText)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(statusText: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, buildNotification(statusText))
    }

    companion object {
        private const val CHANNEL_ID = "forti_ipsec_vpn_channel"
        private const val NOTIFICATION_ID = 101
        const val ACTION_CONNECT = "com.hasdev.fortiipsec.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.hasdev.fortiipsec.ACTION_DISCONNECT"

        fun start(context: Context) {
            val intent = Intent(context, FortiIpsecVpnService::class.java).apply {
                action = ACTION_CONNECT
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, FortiIpsecVpnService::class.java).apply {
                action = ACTION_DISCONNECT
            }
            context.startService(intent)
        }
    }
}
