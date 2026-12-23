package com.rodrig20.isodroid

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.rodrig20.isodroid.manager.RootManager
import com.rodrig20.isodroid.network.PxeConfig
import com.rodrig20.isodroid.network.PxeKeepAliveService
import com.rodrig20.isodroid.network.PxeServer
import com.rodrig20.isodroid.network.SmbConfig
import com.rodrig20.isodroid.network.SmbManager
import com.rodrig20.isodroid.network.SmbSettingsRepository
import com.rodrig20.isodroid.network.SmbShare
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * PXE server page: configuration, boot files, iSCSI sharing, connected
 * clients and Wake-on-LAN. The column scrolls - with the client and wake
 * sections it no longer fits one screen.
 * Backed by the Rust netboot helper shipped in jniLibs.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PxeScreen(rootManager: RootManager) {
    val context = LocalContext.current
    val server = remember { PxeServer(context, rootManager) }
    val saved = remember { server.loadConfig() }
    val ifaces = remember { server.interfaces() }

    var selectedIface by remember { mutableStateOf(saved.iface.ifBlank { ifaces.firstOrNull()?.name ?: "" }) }
    var mode by remember { mutableStateOf(saved.mode) }
    var httpPort by remember { mutableStateOf(saved.httpPort.toString()) }
    var bootFile by remember { mutableStateOf(saved.bootFile) }
    var script by remember { mutableStateOf(saved.script) }
    var running by remember { mutableStateOf(false) }
    var iscsiRunning by remember { mutableStateOf(false) }
    var iscsiBusy by remember { mutableStateOf(false) }
    // Per-file iSCSI switches, SMB-style, for standalone sharing:
    // only switched-on ISO/img files are shared without PXE,
    // default off, persisted by the data layer. While PXE runs
    // every ISO is auto-shared and its switch locks on; writable
    // .img disks keep following their switch in both modes.
    var iscsiShared by remember { mutableStateOf(server.iscsiSharedNames()) }
    var status by remember { mutableStateOf("") }
    var ifaceMenu by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var files by remember { mutableStateOf(server.bootFiles()) }
    var scriptDialog by remember { mutableStateOf(false) }
    var scriptDraft by remember { mutableStateOf("") }
    var logDialog by remember { mutableStateOf(false) }
    var logText by remember { mutableStateOf("") }
    var diagMode by remember { mutableStateOf(false) }
    // Clients / Wake-on-LAN / QR sharing. Client rows are mapped into a
    // local type so this file does not depend on where the data layer
    // declares its ClientInfo class.
    var clients by remember { mutableStateOf<List<ClientRow>>(emptyList()) }
    var seenMacs by remember { mutableStateOf<List<String>>(emptyList()) }
    var savedMacs by remember { mutableStateOf<List<String>>(emptyList()) }
    var wolMac by remember { mutableStateOf("") }
    var wolStatus by remember { mutableStateOf("") }
    var wolBusy by remember { mutableStateOf(false) }
    var qrKind by remember { mutableStateOf<String?>(null) } // "smb" or "iscsi"
    var smbQrIp by remember { mutableStateOf("") }
    var smbSharePick by remember { mutableStateOf<String?>(null) }
    val smbRepo = remember { SmbSettingsRepository(context) }
    val smbManager = remember { SmbManager(context, rootManager) }
    val smbConfig by smbRepo.configFlow.collectAsState(initial = SmbConfig())
    val scope = rememberCoroutineScope()

    val notifPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* The foreground service still starts; only the shade entry may be hidden. */ }

    fun currentConfig(): PxeConfig = saved.copy(
        iface = selectedIface,
        mode = mode,
        httpPort = httpPort.toIntOrNull()?.coerceIn(1, 65535) ?: 8080,
        bootFile = bootFile,
        script = script
    )

    // All data-layer calls run on IO inside a coroutine, so they work
    // whether the PxeServer client/WoL methods end up suspend or plain.
    suspend fun refreshClients() {
        try {
            val (rows, seen, savedList) = withContext(Dispatchers.IO) {
                Triple(
                    server.clients().map {
                        ClientRow(
                            it.mac.ifBlank { null },
                            it.ip.ifBlank { null },
                            listOf(it.downloadFile, it.iscsiLuns, it.bootFile)
                                .firstOrNull { f -> f.isNotBlank() } ?: "",
                            if (it.downloadMBps > 0) "%.1f MB/s".format(it.downloadMBps)
                            else null
                        )
                    },
                    server.seenMacs(),
                    server.savedWolMacs()
                )
            }
            clients = rows
            seenMacs = seen
            savedMacs = savedList
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // Transient data-layer failure: keep the last list on screen
            // instead of killing the status polling loop.
        }
    }

    fun wake(macRaw: String) {
        val mac = normalizeMac(macRaw)
        if (mac == null) {
            wolStatus = tr("Invalid MAC address")
            return
        }
        wolMac = mac
        wolBusy = true
        scope.launch {
            val ok = try {
                withContext(Dispatchers.IO) { server.wakeOnLan(mac) }
            } catch (e: Exception) {
                false
            }
            wolBusy = false
            wolStatus = if (ok) tr("Wake packet sent") + " · " + mac
            else tr("Wake failed")
            refreshClients()
        }
    }

    fun saveWolMac() {
        val mac = normalizeMac(wolMac)
        if (mac == null) {
            wolStatus = tr("Invalid MAC address")
            return
        }
        wolMac = mac
        scope.launch {
            val ok = try {
                withContext(Dispatchers.IO) { server.saveWolMac(mac) }
            } catch (e: Exception) {
                false
            }
            wolStatus = tr(if (ok) "MAC saved" else "Could not save MAC")
            refreshClients()
        }
    }

    fun removeWolMac(mac: String) {
        scope.launch {
            try {
                withContext(Dispatchers.IO) { server.removeWolMac(mac) }
            } catch (e: Exception) {
                // The refresh below shows whatever is actually stored.
            }
            refreshClients()
        }
    }

    fun toggleIscsiShare(name: String, on: Boolean) {
        iscsiShared = if (on) iscsiShared + name else iscsiShared - name
        iscsiBusy = true
        scope.launch {
            val refreshed = withContext(Dispatchers.IO) {
                server.setIscsiShared(name, on)
                // Live-apply to a running PXE/standalone target; the
                // daemon re-reads iscsi.map at the next login.
                if (running || iscsiRunning) server.refreshIscsi(currentConfig())
                else false
            }
            iscsiShared = server.iscsiSharedNames()
            if (refreshed) {
                status = tr("iSCSI sharing updated") + " · " +
                    tr("Connected drives may change; reconnect if needed")
            }
            iscsiBusy = false
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            scope.launch(Dispatchers.IO) {
                val name = server.addBootFile(uri)
                files = server.bootFiles()
                iscsiShared = server.iscsiSharedNames()
                status = if (name != null) "${tr("Imported")}: $name" else tr("Import failed")
                if (name != null && running) {
                    // The script of the running server is rebuilt, so the new
                    // file is in the menu at the next boot of the computer.
                    server.refreshMenu(currentConfig())
                }
            }
        }
    }

    LaunchedEffect(Unit) {
        // The menu of the older versions was much longer and had the
        // installers of Debian and Alpine in it. It is replaced by the short
        // menu of this version, so an update gives the same menu as a fresh
        // install.
        val replaced = script.contains(PxeConfig.OLD_SCRIPT_MARKER) ||
            script.contains(PxeConfig.MENU_LANG_ZH)
        if (replaced) {
            script = PxeConfig.DEFAULT_SCRIPT
        }
        running = server.isRunning()
        iscsiRunning = server.iscsiIsRunning()
        status = if (replaced) tr("Menu updated") else server.logTail()
        refreshClients()
    }

    // The SMB QR code uses the address the SMB server itself reports
    // (same source as the main list), fetched when the dialog opens.
    LaunchedEffect(qrKind) {
        if (qrKind == "smb") {
            smbQrIp = try {
                smbManager.localAddresses().firstOrNull()
                    ?.substringBefore(' ').orEmpty()
            } catch (e: Exception) {
                ""
            }
        }
    }

    // Keep the display on while the server runs. With the screen dark the
    // Wi-Fi firmware filters broadcast frames, and the DHCP DISCOVER of a
    // booting PC is exactly such a broadcast - the daemon would then sit
    // in "Ready ..." forever without ever seeing a client.
    DisposableEffect(running) {
        val activity = context as? Activity
        if (running) {
            activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
        onDispose {
            activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }
    LaunchedEffect(Unit) {
        while (isActive) {
            delay(4000)
            val r = server.isRunning()
            val tail = server.logTail()
            running = r
            iscsiRunning = server.iscsiIsRunning()
            status = tail
            refreshClients()
            // Do not leave the wake/wifi locks held if the daemon died.
            if (!r) PxeKeepAliveService.stop(context)
        }
    }

    if (qrKind != null) {
        val isSmb = qrKind == "smb"
        // Share names as the SMB server exports them (sanitized); the
        // first share is the default, chips switch when there are several.
        val shares = smbConfig.shares
            .map { SmbShare.sanitizeName(it.name) }
            .filter { it.isNotEmpty() }
            .distinct()
        val share = smbSharePick?.takeIf { it in shares } ?: shares.firstOrNull()
        val ip = if (isSmb) smbQrIp.ifBlank { server.localAddress(currentConfig()) }
        else server.localAddress(currentConfig())
        val content = when {
            ip.isBlank() -> null
            isSmb -> "smb://" + ip +
                (share?.let { "/" + it.replace(" ", "%20") } ?: "")
            else -> "iSCSI\n" + ip + ":" + PxeServer.ISCSI_PORT +
                "\n" + PxeServer.ISCSI_TARGET
        }
        AlertDialog(
            onDismissRequest = { qrKind = null },
            title = { Text(tr(if (isSmb) "SMB QR code" else "iSCSI QR code")) },
            text = {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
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
                TextButton(onClick = { qrKind = null }) { Text(tr("Done")) }
            }
        )
    }

    if (logDialog) {
        AlertDialog(
            onDismissRequest = { logDialog = false },
            title = { Text(tr(if (diagMode) "Diagnostics" else "Server log")) },
            text = {
                Text(
                    text = logText,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(400.dp)
                        .verticalScroll(rememberScrollState())
                )
            },
            confirmButton = {
                TextButton(onClick = { logDialog = false }) { Text(tr("Done")) }
            },
            dismissButton = {
                TextButton(onClick = {
                    scope.launch(Dispatchers.IO) {
                        logText = if (diagMode) server.diagnostics() else server.logFull()
                    }
                }) { Text(tr("Refresh")) }
            }
        )
    }

    if (scriptDialog) {
        // Full screen: the script is long and the inline box was too small
        // to work with.
        Dialog(
            onDismissRequest = { scriptDialog = false },
            properties = DialogProperties(usePlatformDefaultWidth = false)
        ) {
            Surface(
                modifier = Modifier.fillMaxSize(),
                color = MaterialTheme.colorScheme.background
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .statusBarsPadding()
                        .navigationBarsPadding()
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            tr("iPXE boot script"),
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = { script = scriptDraft; scriptDialog = false }) {
                            Text(tr("Done"))
                        }
                    }
                    OutlinedTextField(
                        value = scriptDraft,
                        onValueChange = { scriptDraft = it },
                        modifier = Modifier.fillMaxSize(),
                        textStyle = MaterialTheme.typography.bodySmall
                    )
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        StatusLine(
            active = running,
            label = tr(if (running) "PXE running" else "PXE stopped"),
            detail = status.take(160).ifBlank { null }
        ) {
            TextButton(onClick = {
                scope.launch {
                    logText = withContext(Dispatchers.IO) { server.diagnostics() }
                    diagMode = true
                    logDialog = true
                }
            }) { Text(tr("Diagnostics"), style = MaterialTheme.typography.labelSmall) }
            TextButton(onClick = {
                scope.launch {
                    logText = withContext(Dispatchers.IO) { server.logFull() }
                    diagMode = false
                    logDialog = true
                }
            }) { Text(tr("View log"), style = MaterialTheme.typography.labelSmall) }
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(tr("Network interface"), style = MaterialTheme.typography.labelMedium, modifier = Modifier.weight(1f))
            Box {
                OutlinedButton(onClick = { ifaceMenu = true }, enabled = !busy) {
                    Text(
                        text = if (selectedIface.isBlank()) tr("All interfaces")
                        else ifaces.firstOrNull { it.name == selectedIface }?.let { "${it.name} · ${it.label}" }
                            ?: tr("No network interface found"),
                        style = MaterialTheme.typography.labelMedium,
                        maxLines = 1
                    )
                }
                DropdownMenu(expanded = ifaceMenu, onDismissRequest = { ifaceMenu = false }) {
                    DropdownMenuItem(
                        text = { Text("${tr("All interfaces")} · wlan / rndis / rmnet", style = MaterialTheme.typography.bodySmall) },
                        onClick = { selectedIface = ""; ifaceMenu = false }
                    )
                    ifaces.forEach { i ->
                        DropdownMenuItem(
                            text = { Text("${i.name} · ${i.label}", style = MaterialTheme.typography.bodySmall) },
                            onClick = { selectedIface = i.name; ifaceMenu = false }
                        )
                    }
                }
            }
        }

        Text(tr("DHCP mode"), style = MaterialTheme.typography.labelMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = mode == PxeConfig.MODE_PROXY,
                onClick = { mode = PxeConfig.MODE_PROXY },
                label = { Text(tr("ProxyDHCP"), style = MaterialTheme.typography.labelMedium) },
                modifier = Modifier.weight(1f)
            )
            FilterChip(
                selected = mode == PxeConfig.MODE_FULL,
                onClick = { mode = PxeConfig.MODE_FULL },
                label = { Text(tr("Full DHCP"), style = MaterialTheme.typography.labelMedium) },
                modifier = Modifier.weight(1f)
            )
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = httpPort,
                onValueChange = { httpPort = it.filter { c -> c.isDigit() }.take(5) },
                label = { Text(tr("HTTP port"), style = MaterialTheme.typography.labelSmall) },
                modifier = Modifier.weight(1f),
                singleLine = true,
                textStyle = MaterialTheme.typography.bodySmall,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number)
            )
            OutlinedTextField(
                value = bootFile,
                onValueChange = { bootFile = it },
                label = { Text(tr("TFTP boot file"), style = MaterialTheme.typography.labelSmall) },
                placeholder = { Text("auto / ipxe-x86_64.efi", style = MaterialTheme.typography.labelSmall) },
                modifier = Modifier.weight(1.4f),
                singleLine = true,
                textStyle = MaterialTheme.typography.bodySmall
            )
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(tr("iPXE boot script"), style = MaterialTheme.typography.labelMedium, modifier = Modifier.weight(1f))
            TextButton(onClick = { script = PxeConfig.DEFAULT_SCRIPT }) {
                Text(tr("Restore default script"), style = MaterialTheme.typography.labelSmall)
            }
            TextButton(onClick = { scriptDraft = script; scriptDialog = true }) {
                Text(tr("Edit script"), style = MaterialTheme.typography.labelSmall)
            }
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(tr("Boot files"), style = MaterialTheme.typography.labelMedium, modifier = Modifier.weight(1f))
            TextButton(onClick = { picker.launch(arrayOf("*/*")) }) {
                Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(2.dp))
                Text(tr("Add boot file"), style = MaterialTheme.typography.labelSmall)
            }
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .height(120.dp)
                .verticalScroll(rememberScrollState())
        ) {
            files.forEach { f ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { bootFile = f.name }
                        .padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            f.name,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (f.name == bootFile) MaterialTheme.colorScheme.primary
                            else MaterialTheme.colorScheme.onSurface,
                            maxLines = 1
                        )
                        val kind = if (f.builtIn) null else server.iscsiKind(f.name)
                        Text(
                            "${tr(if (f.builtIn) "Built-in" else "Custom")} · ${f.sizeLabel}" +
                                when (kind) {
                                    "cd" -> " · iSCSI " + tr("CD drive · read-only") +
                                        if (running) " · " + tr("auto-shared with PXE")
                                        else ""
                                    "disk" -> " · iSCSI " + tr("Disk · writable!")
                                    else -> ""
                                },
                            style = MaterialTheme.typography.labelSmall,
                            color = if (kind == "disk" && f.name in iscsiShared) {
                                MaterialTheme.colorScheme.error
                            } else {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            },
                            maxLines = 1
                        )
                    }
                    // Per-file iSCSI switch, like the SMB rows on the
                    // main list: it decides standalone sharing. While
                    // PXE runs every ISO is auto-shared, so an ISO
                    // switch locks on (its stored state is untouched
                    // and applies again once PXE stops); a writable
                    // .img switch stays adjustable in both modes.
                    if (!f.builtIn && server.iscsiKind(f.name) != null) {
                        val autoWithPxe = running &&
                            server.iscsiKind(f.name) == "cd"
                        Switch(
                            checked = autoWithPxe || f.name in iscsiShared,
                            enabled = !iscsiBusy && !autoWithPxe,
                            onCheckedChange = { on -> toggleIscsiShare(f.name, on) }
                        )
                    }
                    if (!f.builtIn) {
                        IconButton(
                            onClick = {
                                server.removeBootFile(f.name)
                                files = server.bootFiles()
                                iscsiShared = server.iscsiSharedNames()
                                if (bootFile == f.name) bootFile = ""
                                if (running) {
                                    scope.launch(Dispatchers.IO) {
                                        server.refreshMenu(currentConfig())
                                    }
                                }
                            },
                            modifier = Modifier.size(28.dp)
                        ) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = tr("Remove"),
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                }
            }
        }

        // Standalone iSCSI sharing, like SMB: the switched-on files
        // as CD drives / writable disks without starting PXE. The
        // master switch runs the standalone service, the per-file
        // switches in the boot file list decide what it shares.
        // While PXE runs it serves the same target itself and
        // auto-shares every ISO, so the master switch locks on and
        // the subtitle counts the PXE auto list instead.
        // Selected files that still exist (a stale name in the
        // preferences must not inflate the count or enable start).
        val iscsiSelectedCount = files.count { it.name in iscsiShared }
        val iscsiPxeCount = files.count {
            server.iscsiKind(it.name) == "cd" ||
                (server.iscsiKind(it.name) == "disk" && it.name in iscsiShared)
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                Text(tr("iSCSI sharing"), style = MaterialTheme.typography.labelMedium)
                Text(
                    text = when {
                        running -> tr("Running with PXE") + " · " +
                            server.localAddress(currentConfig()) + " · " +
                            iscsiPxeCount + " " + tr("auto-shared")
                        iscsiSelectedCount == 0 ->
                            tr("No file selected for iSCSI") + " · " +
                                tr("Turn on iSCSI for a boot file above")
                        iscsiRunning -> server.localAddress(currentConfig()) +
                            " · " + PxeServer.ISCSI_TARGET + " · " +
                            iscsiSelectedCount + " " + tr("shared")
                        else -> iscsiSelectedCount + " " + tr("selected for iSCSI") +
                            " · " + tr("Share ISOs as CD drives, no PXE needed")
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Switch(
                checked = running || iscsiRunning,
                enabled = !busy && !iscsiBusy && !running,
                onCheckedChange = { on ->
                    if (on && iscsiSelectedCount == 0) {
                        status = tr("No file selected for iSCSI") + " · " +
                            tr("Turn on iSCSI for a boot file above")
                    } else {
                        iscsiBusy = true
                        scope.launch {
                            val out = if (on) server.startIscsi(currentConfig())
                            else server.stopIscsi()
                            iscsiRunning = server.iscsiIsRunning()
                            status = out.take(80).ifBlank { server.iscsiLogTail() }
                            iscsiBusy = false
                        }
                    }
                }
            )
        }

        // QR codes for the two sharing addresses. SMB lives on the main
        // list, but its address is shown here too so both codes sit in
        // one place next to the iSCSI switch.
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = { qrKind = "smb" },
                modifier = Modifier.weight(1f)
            ) { Text(tr("SMB QR code"), style = MaterialTheme.typography.labelMedium) }
            OutlinedButton(
                onClick = { qrKind = "iscsi" },
                modifier = Modifier.weight(1f)
            ) { Text(tr("iSCSI QR code"), style = MaterialTheme.typography.labelMedium) }
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                tr("Clients"),
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.weight(1f)
            )
            if (clients.isNotEmpty()) {
                Text(
                    clients.size.toString(),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
        if (clients.isEmpty()) {
            Text(
                tr("No clients yet"),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                clients.take(8).forEach { client ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                client.mac?.takeIf { it.isNotBlank() }
                                    ?: client.ip?.takeIf { it.isNotBlank() }
                                    ?: "—",
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1
                            )
                            val detail = listOfNotNull(
                                client.ip?.takeIf { it.isNotBlank() && it != client.mac },
                                client.activity.takeIf { it.isNotBlank() }
                            ).joinToString(" · ")
                            if (detail.isNotEmpty()) {
                                Text(
                                    detail,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1
                                )
                            }
                        }
                        client.speedLabel?.takeIf { it.isNotBlank() }?.let { speed ->
                            Text(
                                speed,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                                maxLines = 1
                            )
                        }
                    }
                }
                if (clients.size > 8) {
                    Text(
                        "+" + (clients.size - 8),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        Text(tr("Wake-on-LAN"), style = MaterialTheme.typography.labelMedium)
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = wolMac,
                onValueChange = { wolMac = it },
                label = { Text(tr("MAC address"), style = MaterialTheme.typography.labelSmall) },
                placeholder = {
                    Text("AA:BB:CC:DD:EE:FF", style = MaterialTheme.typography.labelSmall)
                },
                modifier = Modifier.weight(1f),
                singleLine = true,
                textStyle = MaterialTheme.typography.bodySmall
            )
            Button(
                onClick = { wake(wolMac) },
                enabled = !wolBusy && wolMac.isNotBlank()
            ) { Text(tr("Wake"), style = MaterialTheme.typography.labelMedium) }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(
                onClick = { saveWolMac() },
                enabled = !wolBusy && wolMac.isNotBlank()
            ) { Text(tr("Save MAC"), style = MaterialTheme.typography.labelSmall) }
            if (wolStatus.isNotEmpty()) {
                Text(
                    wolStatus,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                    maxLines = 1
                )
            } else {
                Spacer(Modifier.weight(1f))
            }
        }
        if (savedMacs.isNotEmpty()) {
            Text(
                tr("Saved MACs") + " · " + tr("Tap a saved MAC to wake it"),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Column {
                savedMacs.forEach { mac ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = !wolBusy) { wake(mac) }
                            .padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            mac,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f),
                            maxLines = 1
                        )
                        IconButton(
                            onClick = { removeWolMac(mac) },
                            modifier = Modifier.size(28.dp)
                        ) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = tr("Remove"),
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                }
            }
        }
        val seenOnly = seenMacs
            .filter { seen -> savedMacs.none { it.equals(seen, ignoreCase = true) } }
            .distinctBy { it.uppercase() }
        if (seenOnly.isNotEmpty()) {
            Text(
                tr("Seen clients"),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                seenOnly.forEach { mac ->
                    OutlinedButton(
                        onClick = { wake(mac) },
                        enabled = !wolBusy
                    ) {
                        Text(mac, style = MaterialTheme.typography.labelSmall, maxLines = 1)
                    }
                }
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(
                onClick = {
                    server.saveConfig(currentConfig())
                    status = tr("Config saved")
                },
                modifier = Modifier.weight(1f),
                enabled = !busy
            ) { Text(tr("Save config"), style = MaterialTheme.typography.labelMedium) }
            Button(
                onClick = {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS)
                        != PackageManager.PERMISSION_GRANTED
                    ) {
                        notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                    }
                    busy = true
                    scope.launch {
                        val cfg = currentConfig()
                        val out = if (running) server.stop() else {
                            server.saveConfig(cfg)
                            server.start(cfg)
                        }
                        val r = server.isRunning()
                        running = r
                        status = out.take(80).ifBlank { server.logTail() }
                        busy = false
                    }
                },
                modifier = Modifier.weight(1f),
                enabled = !busy
            ) { Text(tr(if (running) "Stop PXE" else "Start PXE"), style = MaterialTheme.typography.labelMedium) }
        }
        Spacer(Modifier.height(2.dp))
    }
}

/** UI copy of the data layer's client record (see refreshClients). */
private data class ClientRow(
    val mac: String?,
    val ip: String?,
    val activity: String,
    val speedLabel: String?
)

/**
 * Accepts AA:BB:CC:DD:EE:FF, AA-BB-..., AA.BB... or bare AABBCCDDEEFF and
 * returns the canonical upper-case colon form, or null when invalid.
 */
private fun normalizeMac(raw: String): String? {
    val hex = raw.trim()
        .replace(":", "")
        .replace("-", "")
        .replace(".", "")
        .replace(" ", "")
    if (hex.length != 12 || hex.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) {
        return null
    }
    return hex.uppercase().chunked(2).joinToString(":")
}
