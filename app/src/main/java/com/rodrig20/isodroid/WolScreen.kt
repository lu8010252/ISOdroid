package com.rodrig20.isodroid

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.rodrig20.isodroid.manager.RootManager
import com.rodrig20.isodroid.network.PxeServer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Wake-on-LAN page, its own tab next to USB and PXE: the PXE page
 * outgrew a one-line MAC box. Saved computers carry a name, the
 * MAC and optional advanced broadcast/port; clients the server has
 * seen can be added in one tap; after waking, the page probes
 * whether the computer came online (ARP/client list + ping).
 */
@Composable
fun WolScreen(rootManager: RootManager) {
    val context = LocalContext.current
    val server = remember { PxeServer(context, rootManager) }
    val scope = rememberCoroutineScope()

    var computers by remember { mutableStateOf<List<PxeServer.WolComputer>>(emptyList()) }
    var seenMacs by remember { mutableStateOf<List<String>>(emptyList()) }
    // mac -> true online, false not seen yet; absent = not probed.
    var online by remember { mutableStateOf<Map<String, Boolean>>(emptyMap()) }
    var status by remember { mutableStateOf("") }
    var busyMac by remember { mutableStateOf<String?>(null) }
    // Editor state: the computer being added/edited, null = closed.
    // A blank originalMac means "new".
    var editor by remember { mutableStateOf<PxeServer.WolComputer?>(null) }
    var editorOriginalMac by remember { mutableStateOf("") }

    suspend fun refresh() {
        try {
            val (saved, seen) = withContext(Dispatchers.IO) {
                server.wolComputers() to server.seenMacs()
            }
            computers = saved
            seenMacs = seen
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // Keep the last list on screen on a transient failure.
        }
    }

    suspend fun probe(mac: String) {
        val up = try {
            server.wolOnline(mac)
        } catch (e: Exception) {
            false
        }
        online = online + (mac to up)
    }

    fun wake(computer: PxeServer.WolComputer) {
        busyMac = computer.mac
        status = ""
        scope.launch {
            val result = try {
                server.wakeOnLan(
                    computer.mac,
                    broadcast = computer.broadcast,
                    port = computer.port,
                    remoteAddress = computer.remoteAddress,
                    remotePort = computer.remotePort
                )
            } catch (e: Exception) {
                PxeServer.WolWakeResult(false, false)
            }
            val ok = result.lanSent || result.remoteSent
            busyMac = null
            val label = computer.name.ifBlank { computer.mac }
            status = if (ok) tr("Wake packet sent") + " · " + label +
                (if (computer.remoteAddress.isNotBlank() && !result.remoteSent) {
                    " · " + tr("remote wake failed") +
                        (if (result.remoteError.isNotBlank()) ": " + result.remoteError else "")
                } else if (result.remoteSent) " · " + tr("remote sent") else "")
            else tr("Wake failed") + " · " + label
            if (ok) {
                // A waking PC needs a while to get an address; probe
                // a few times before reporting it as not seen.
                online = online + (computer.mac to false)
                repeat(6) {
                    delay(5000)
                    probe(computer.mac)
                    if (online[computer.mac] == true) {
                        status = tr("Computer is online") + " · " + label
                        return@launch
                    }
                }
                status = tr("Wake packet sent") + " · " + label + " · " +
                    tr("not seen online yet")
            }
            refresh()
        }
    }

    LaunchedEffect(Unit) {
        refresh()
        computers.forEach { probe(it.mac) }
    }
    // Keep the online dots honest while the page is open.
    LaunchedEffect(Unit) {
        while (isActive) {
            delay(15000)
            refresh()
            computers.forEach { probe(it.mac) }
        }
    }

    editor?.let { draft ->
        var name by remember(draft) { mutableStateOf(draft.name) }
        var mac by remember(draft) { mutableStateOf(draft.mac) }
        var broadcast by remember(draft) { mutableStateOf(draft.broadcast) }
        var port by remember(draft) { mutableStateOf(draft.port.toString()) }
        var remoteAddress by remember(draft) { mutableStateOf(draft.remoteAddress) }
        var remotePort by remember(draft) { mutableStateOf(draft.remotePort.toString()) }
        var error by remember(draft) { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { editor = null },
            title = {
                Text(tr(if (editorOriginalMac.isBlank()) "Add computer" else "Edit computer"))
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = { Text(tr("Computer name"), style = MaterialTheme.typography.labelSmall) },
                        placeholder = { Text(tr("e.g. Living room PC"), style = MaterialTheme.typography.labelSmall) },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = mac,
                        onValueChange = { mac = it },
                        label = { Text(tr("MAC address"), style = MaterialTheme.typography.labelSmall) },
                        placeholder = { Text("AA:BB:CC:DD:EE:FF", style = MaterialTheme.typography.labelSmall) },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        tr("Advanced (optional)"),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = broadcast,
                            onValueChange = { broadcast = it },
                            label = { Text(tr("Broadcast address"), style = MaterialTheme.typography.labelSmall) },
                            placeholder = { Text(tr("Auto"), style = MaterialTheme.typography.labelSmall) },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1.6f)
                        )
                        OutlinedTextField(
                            value = port,
                            onValueChange = { port = it.filter { c -> c.isDigit() }.take(5) },
                            label = { Text(tr("UDP port"), style = MaterialTheme.typography.labelSmall) },
                            placeholder = { Text("9", style = MaterialTheme.typography.labelSmall) },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Text(
                        tr("Remote wake (optional)"),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = remoteAddress,
                            onValueChange = { remoteAddress = it },
                            label = { Text(tr("Domain / IPv4 / IPv6"), style = MaterialTheme.typography.labelSmall) },
                            placeholder = { Text("frp.example.com", style = MaterialTheme.typography.labelSmall) },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1.6f)
                        )
                        OutlinedTextField(
                            value = remotePort,
                            onValueChange = { remotePort = it.filter { c -> c.isDigit() }.take(5) },
                            label = { Text(tr("Remote port"), style = MaterialTheme.typography.labelSmall) },
                            placeholder = { Text("9", style = MaterialTheme.typography.labelSmall) },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodySmall,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Text(
                        tr("FRP: forward UDP to the LAN broadcast 255.255.255.255:9 (or the subnet broadcast). IPv6: the router must allow UDP through and the adapter must support wake."),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (error.isNotEmpty()) {
                        Text(
                            error,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val entry = PxeServer.WolComputer(
                        name = name.trim(),
                        mac = mac,
                        broadcast = broadcast.trim(),
                        port = port.toIntOrNull()?.coerceIn(1, 65535) ?: 9,
                        remoteAddress = remoteAddress.trim(),
                        remotePort = remotePort.toIntOrNull()?.coerceIn(1, 65535) ?: 9
                    )
                    scope.launch {
                        val ok = withContext(Dispatchers.IO) {
                            val saved = server.saveWolComputer(entry)
                            // Editing onto a new MAC replaces the old entry.
                            if (saved && editorOriginalMac.isNotBlank() &&
                                !editorOriginalMac.equals(entry.mac, ignoreCase = true)
                            ) {
                                server.removeWolComputer(editorOriginalMac)
                            }
                            saved
                        }
                        if (ok) {
                            editor = null
                            status = tr("Computer saved")
                            refresh()
                        } else {
                            error = tr("Invalid MAC, broadcast or remote address")
                        }
                    }
                }) { Text(tr("Save")) }
            },
            dismissButton = {
                TextButton(onClick = { editor = null }) { Text(tr("Cancel")) }
            }
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                tr("Wake-on-LAN"),
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.weight(1f)
            )
            TextButton(onClick = {
                editorOriginalMac = ""
                editor = PxeServer.WolComputer(name = "", mac = "")
            }) {
                Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(2.dp))
                Text(tr("Add computer"), style = MaterialTheme.typography.labelSmall)
            }
        }
        Text(
            tr("Tap a computer to wake it. The PC must have Wake-on-LAN enabled in BIOS and its network adapter."),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (status.isNotEmpty()) {
            Text(
                status,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary
            )
        }

        if (computers.isEmpty()) {
            Text(
                tr("No saved computers yet"),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        computers.forEach { computer ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(enabled = busyMac == null) { wake(computer) }
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                // Online dot: green when the probe saw it, grey otherwise.
                Text(
                    "●",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (online[computer.mac] == true) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    }
                )
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        computer.name.ifBlank { computer.mac },
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 1
                    )
                    Text(
                        computer.mac +
                            (if (online[computer.mac] == true) " · " + tr("online") else "") +
                            (if (computer.broadcast.isNotBlank()) {
                                " · " + computer.broadcast + ":" + computer.port
                            } else if (computer.port != 9) {
                                " · " + tr("port") + " " + computer.port
                            } else "") +
                            (if (computer.remoteAddress.isNotBlank()) {
                                " · " + tr("remote") + " " + computer.remoteAddress +
                                    ":" + computer.remotePort
                            } else ""),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1
                    )
                }
                Button(
                    onClick = { wake(computer) },
                    enabled = busyMac == null
                ) {
                    Text(
                        tr(if (busyMac == computer.mac) "Waking..." else "Wake"),
                        style = MaterialTheme.typography.labelMedium
                    )
                }
                IconButton(
                    onClick = {
                        editorOriginalMac = computer.mac
                        editor = computer
                    },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        Icons.Default.Edit,
                        contentDescription = tr("Edit"),
                        modifier = Modifier.size(16.dp)
                    )
                }
                IconButton(
                    onClick = {
                        scope.launch {
                            withContext(Dispatchers.IO) {
                                server.removeWolComputer(computer.mac)
                            }
                            refresh()
                        }
                    },
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        Icons.Default.Close,
                        contentDescription = tr("Remove"),
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
        }

        val seenOnly = seenMacs
            .filter { seen -> computers.none { it.mac.equals(seen, ignoreCase = true) } }
            .distinctBy { it.uppercase() }
        if (seenOnly.isNotEmpty()) {
            Spacer(Modifier.height(4.dp))
            Text(
                tr("Seen clients") + " · " + tr("tap + to save"),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Column {
                seenOnly.forEach { mac ->
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            mac,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f),
                            maxLines = 1
                        )
                        OutlinedButton(
                            onClick = {
                                editorOriginalMac = ""
                                editor = PxeServer.WolComputer(name = "", mac = mac)
                            }
                        ) {
                            Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(2.dp))
                            Text(tr("Add"), style = MaterialTheme.typography.labelSmall)
                        }
                        Spacer(Modifier.width(8.dp))
                        OutlinedButton(
                            onClick = { wake(PxeServer.WolComputer(name = "", mac = mac)) },
                            enabled = busyMac == null
                        ) { Text(tr("Wake"), style = MaterialTheme.typography.labelSmall) }
                    }
                }
            }
        }
        Spacer(Modifier.height(2.dp))
    }
}
