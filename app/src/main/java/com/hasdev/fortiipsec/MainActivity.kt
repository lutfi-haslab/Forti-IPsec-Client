package com.hasdev.fortiipsec

import android.app.Activity
import android.net.VpnService
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.hasdev.fortiipsec.ui.HomeScreen
import com.hasdev.fortiipsec.ui.ProfileEditorScreen
import com.hasdev.fortiipsec.ui.VpnViewModel

class MainActivity : ComponentActivity() {

    private val viewModel: VpnViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        com.hasdev.fortiipsec.vpn.VpnStatusStore.initLogFile(applicationContext)

        setContent {
            MaterialTheme {
                Surface {
                    val profile by viewModel.profile.collectAsState()
                    val status by viewModel.runtimeStatus.collectAsState()
                    var editing by remember { mutableStateOf(false) }

                    val vpnPermissionLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.StartActivityForResult()
                    ) { result ->
                        if (result.resultCode == Activity.RESULT_OK) {
                            viewModel.onVpnPermissionGranted()
                        }
                    }

                    DisposableEffect(editing) {
                        if (editing) {
                            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        } else {
                            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        }
                        onDispose { }
                    }

                    if (editing) {
                        ProfileEditorScreen(
                            initialProfile = profile,
                            onSave = viewModel::saveProfile,
                            onBack = { editing = false }
                        )
                    } else {
                        HomeScreen(
                            profile = profile,
                            status = status,
                            onToggleConnect = {
                                viewModel.toggleConnection {
                                    val prepareIntent = VpnService.prepare(this@MainActivity)
                                    if (prepareIntent != null) {
                                        vpnPermissionLauncher.launch(prepareIntent)
                                    } else {
                                        viewModel.onVpnPermissionGranted()
                                    }
                                }
                            },
                            onEditProfile = { editing = true },
                            onClearLogs = viewModel::clearLogs
                        )
                    }
                }
            }
        }
    }
}
