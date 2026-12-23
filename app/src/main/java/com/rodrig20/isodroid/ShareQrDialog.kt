package com.rodrig20.isodroid

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.rodrig20.isodroid.manager.RootManager
import com.rodrig20.isodroid.network.PxeServer
import com.rodrig20.isodroid.network.SmbConfig
import com.rodrig20.isodroid.network.SmbManager
import com.rodrig20.isodroid.network.SmbSettingsRepository
import com.rodrig20.isodroid.network.SmbShare

/**
 * QR codes for the two sharing addresses, opened from the top bar
 * (left of Settings) so neither the USB list nor the PXE page has
 * to carry the buttons. SMB and iSCSI sit behind one dialog with a
 * toggle; the SMB code carries the share name, the iSCSI code the
 * address, port and target as text.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ShareQrDialog(rootManager: RootManager, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val server = remember { PxeServer(context, rootManager) }
    val smbRepo = remember { SmbSettingsRepository(context) }
    val smbManager = remember { SmbManager(context, rootManager) }
    val smbConfig by smbRepo.configFlow.collectAsState(initial = SmbConfig())
    var kind by remember { mutableStateOf("smb") } // "smb" or "iscsi"
    var smbQrIp by remember { mutableStateOf("") }
    var smbSharePick by remember { mutableStateOf<String?>(null) }

    // The SMB QR code uses the address the SMB server itself reports
    // (same source as the main list), fetched when the dialog opens.
    LaunchedEffect(Unit) {
        smbQrIp = try {
            smbManager.localAddresses().firstOrNull()
                ?.substringBefore(' ').orEmpty()
        } catch (e: Exception) {
            ""
        }
    }

    val isSmb = kind == "smb"
    // Share names as the SMB server exports them (sanitized); the
    // first share is the default, chips switch when there are several.
    val shares = smbConfig.shares
        .map { SmbShare.sanitizeName(it.name) }
        .filter { it.isNotEmpty() }
        .distinct()
    val share = smbSharePick?.takeIf { it in shares } ?: shares.firstOrNull()
    val ip = if (isSmb) smbQrIp.ifBlank { server.localAddress() }
    else server.localAddress()
    val content = when {
        ip.isBlank() -> null
        isSmb -> "smb://" + ip +
            (share?.let { "/" + it.replace(" ", "%20") } ?: "")
        else -> "iSCSI\n" + ip + ":" + PxeServer.ISCSI_PORT +
            "\n" + PxeServer.ISCSI_TARGET
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(tr("Sharing QR code")) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = isSmb,
                        onClick = { kind = "smb" },
                        label = { Text("SMB", style = MaterialTheme.typography.labelMedium) }
                    )
                    FilterChip(
                        selected = !isSmb,
                        onClick = { kind = "iscsi" },
                        label = { Text("iSCSI", style = MaterialTheme.typography.labelMedium) }
                    )
                }
                Spacer(Modifier.height(8.dp))
                if (content == null) {
                    Text(tr("No IP address yet"), style = MaterialTheme.typography.bodySmall)
                } else {
                    QrCodeView(content, Modifier.size(220.dp))
                    Spacer(Modifier.height(8.dp))
                    Text(content, style = MaterialTheme.typography.bodySmall)
                }
                if (isSmb && shares.size > 1) {
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        shares.forEach { name ->
                            FilterChip(
                                selected = name == share,
                                onClick = { smbSharePick = name },
                                label = {
                                    Text(name, style = MaterialTheme.typography.labelSmall)
                                }
                            )
                        }
                    }
                }
                if (isSmb && shares.isEmpty()) {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        tr("No SMB share yet; the code opens the server root"),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(tr("Done")) }
        }
    )
}
