package com.hasdev.fortiipsec.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.hasdev.fortiipsec.data.IkeMode
import com.hasdev.fortiipsec.data.IkeVersion
import com.hasdev.fortiipsec.data.VpnProfile

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileEditorScreen(
    initialProfile: VpnProfile,
    onSave: (VpnProfile) -> Unit,
    onBack: () -> Unit
) {
    var name by remember { mutableStateOf(initialProfile.connectionName) }
    var gateway by remember { mutableStateOf(initialProfile.remoteGateway) }
    var psk by remember { mutableStateOf(initialProfile.preSharedKey) }
    var username by remember { mutableStateOf(initialProfile.username) }
    var password by remember { mutableStateOf(initialProfile.password) }
    var saveLogin by remember { mutableStateOf(initialProfile.saveLogin) }

    var ikeVersion by remember { mutableStateOf(initialProfile.ikeVersion) }
    var ikeMode by remember { mutableStateOf(initialProfile.ikeMode) }
    var p1Primary by remember { mutableStateOf(initialProfile.phase1PrimaryProposal) }
    var p1Fallback by remember { mutableStateOf(initialProfile.phase1FallbackProposal) }
    var p1Dh by remember { mutableStateOf(initialProfile.phase1DhGroup.toString()) }
    var p1Life by remember { mutableStateOf(initialProfile.phase1KeyLifeSec.toString()) }
    var dpd by remember { mutableStateOf(initialProfile.deadPeerDetection) }
    var natT by remember { mutableStateOf(initialProfile.natTraversal) }

    var p2Primary by remember { mutableStateOf(initialProfile.phase2PrimaryProposal) }
    var p2Fallback by remember { mutableStateOf(initialProfile.phase2FallbackProposal) }
    var p2Life by remember { mutableStateOf(initialProfile.phase2KeyLifeSec.toString()) }
    var pfs by remember { mutableStateOf(initialProfile.perfectForwardSecrecy) }
    var p2Dh by remember { mutableStateOf(initialProfile.phase2DhGroup.toString()) }
    var replayDetection by remember { mutableStateOf(initialProfile.replayDetection) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Edit VPN Connection") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            SectionTitle("General (IPsec VPN)")

            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Connection Name") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = gateway,
                onValueChange = { gateway = it },
                label = { Text("Remote Gateway (IP / Host)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = psk,
                onValueChange = { psk = it },
                label = { Text("Pre-Shared Key") },
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text("Username (XAuth)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Password (XAuth)") },
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            SwitchRow("Save Login", saveLogin) { saveLogin = it }

            HorizontalDivider()
            SectionTitle("Advanced — IKE Settings")

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                IkeVersion.entries.forEach { ver ->
                    FilterChip(
                        selected = ikeVersion == ver,
                        onClick = { ikeVersion = ver },
                        label = { Text(ver.label) }
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                IkeMode.entries.forEach { mode ->
                    FilterChip(
                        selected = ikeMode == mode,
                        onClick = { ikeMode = mode },
                        label = { Text("${mode.label} Mode") }
                    )
                }
            }

            HorizontalDivider()
            SectionTitle("Phase 1")

            OutlinedTextField(
                value = p1Primary,
                onValueChange = { p1Primary = it },
                label = { Text("Primary Proposal (e.g. aes256-sha256)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = p1Fallback,
                onValueChange = { p1Fallback = it },
                label = { Text("Fallback Proposal (e.g. des-sha1)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = p1Dh,
                    onValueChange = { p1Dh = it },
                    label = { Text("DH Group") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f),
                    singleLine = true
                )
                OutlinedTextField(
                    value = p1Life,
                    onValueChange = { p1Life = it },
                    label = { Text("Key Life (sec)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f),
                    singleLine = true
                )
            }
            SwitchRow("Dead Peer Detection (DPD)", dpd) { dpd = it }
            SwitchRow("NAT Traversal (NAT-T)", natT) { natT = it }

            HorizontalDivider()
            SectionTitle("Phase 2")

            OutlinedTextField(
                value = p2Primary,
                onValueChange = { p2Primary = it },
                label = { Text("Primary Proposal (e.g. aes256-sha1)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            OutlinedTextField(
                value = p2Fallback,
                onValueChange = { p2Fallback = it },
                label = { Text("Fallback Proposal (e.g. des-sha1)") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = p2Dh,
                    onValueChange = { p2Dh = it },
                    label = { Text("DH Group (PFS)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f),
                    singleLine = true
                )
                OutlinedTextField(
                    value = p2Life,
                    onValueChange = { p2Life = it },
                    label = { Text("Key Life (sec)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.weight(1f),
                    singleLine = true
                )
            }
            SwitchRow("Enable Perfect Forward Secrecy (PFS)", pfs) { pfs = it }
            SwitchRow("Enable Replay Detection", replayDetection) { replayDetection = it }

            Spacer(Modifier.height(8.dp))

            Button(
                onClick = {
                    onSave(
                        initialProfile.copy(
                            connectionName = name.trim().ifEmpty { "My IPsec VPN" },
                            remoteGateway = gateway.trim(),
                            preSharedKey = psk,
                            username = username.trim(),
                            password = password,
                            saveLogin = saveLogin,
                            ikeVersion = ikeVersion,
                            ikeMode = ikeMode,
                            phase1PrimaryProposal = p1Primary.trim(),
                            phase1FallbackProposal = p1Fallback.trim(),
                            phase1DhGroup = p1Dh.toIntOrNull() ?: 5,
                            phase1KeyLifeSec = p1Life.toIntOrNull() ?: 86400,
                            deadPeerDetection = dpd,
                            natTraversal = natT,
                            phase2PrimaryProposal = p2Primary.trim(),
                            phase2FallbackProposal = p2Fallback.trim(),
                            phase2DhGroup = p2Dh.toIntOrNull() ?: 5,
                            phase2KeyLifeSec = p2Life.toIntOrNull() ?: 43200,
                            perfectForwardSecrecy = pfs,
                            replayDetection = replayDetection
                        )
                    )
                    onBack()
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Save Profile")
            }

            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun SectionTitle(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.titleSmall,
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.primary
    )
}

@Composable
private fun SwitchRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(text = label, style = MaterialTheme.typography.bodyMedium)
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
