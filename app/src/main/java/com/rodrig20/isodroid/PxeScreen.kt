package com.rodrig20.isodroid

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * PXE server page: configuration, boot files, iSCSI sharing and
 * connected clients. Wake-on-LAN has its own tab and the sharing QR
 * codes live behind the top-bar button, so this page stays short.
 * Backed by the Rust netboot helper shipped in jniLibs.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PxeScreen(
    rootManager: RootManager,
    // Long-press shortcut action to run once (start PXE / toggle iSCSI),
    // dispatched by HomeScreen; cleared via onAutoActionDone.
    autoAction: String? = null,
    onAutoActionDone: () -> Unit = {}
) {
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
    // Per-file iSCSI switches, SMB-style: only switched-on
    // ISO/img files are shared, default off, persisted by the
    // data layer. The same selection governs PXE and standalone
    // sharing; starting PXE shares nothing by itself.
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
    // Client rows are mapped into a local type so this file does not
    // depend on where the data layer declares its ClientInfo class.
    var clients by remember { mutableStateOf<List<ClientRow>>(emptyList()) }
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
    // whether the PxeServer client methods end up suspend or plain.
    suspend fun refreshClients() {
        try {
            val rows = withContext(Dispatchers.IO) {
                server.clients().map {
                        ClientRow(
                            it.mac.ifBlank { null },
                            it.ip.ifBlank { null },
                            listOf(it.downloadFile, it.iscsiLuns, it.bootFile)
                                .firstOrNull { f -> f.isNotBlank() } ?: "",
                            if (it.downloadMBps > 0) "%.1f MB/s".format(it.downloadMBps)
                            else null
                        )
                    }
            }
            clients = rows
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // Transient data-layer failure: keep the last list on screen
            // instead of killing the status polling loop.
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

    // The foreground-service notification needs this on Android 13+;
    // without it the service still starts, only the shade entry is hidden.
    fun requestNotifPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    // Start/stop PXE exactly like the button below; also used by the
    // long-press shortcut so both paths share config saving and status.
    suspend fun togglePxeServer() {
        if (busy) return
        busy = true
        try {
            val cfg = currentConfig()
            val out = if (running) server.stop() else {
                server.saveConfig(cfg)
                server.start(cfg)
            }
            running = server.isRunning()
            status = out.take(80).ifBlank { server.logTail() }
        } finally {
            busy = false
        }
    }

    // Standalone iSCSI master switch, shared by the switch below and
    // the long-press shortcut. While PXE runs the target is served by
    // PXE itself, so callers must not stop it from here.
    suspend fun toggleIscsiMaster(on: Boolean) {
        if (iscsiBusy) return
        val selectedCount = files.count { it.name in iscsiShared }
        if (on && selectedCount == 0) {
            status = tr("No file selected for iSCSI") + " · " +
                tr("Turn on iSCSI for a boot file above")
            return
        }
        iscsiBusy = true
        try {
            val out = if (on) server.startIscsi(currentConfig())
            else server.stopIscsi()
            iscsiRunning = server.iscsiIsRunning()
            status = out.take(80).ifBlank { server.iscsiLogTail() }
        } finally {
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

    // Long-press shortcut: run the same start/stop logic as the
    // on-screen controls, once, then clear the pending action.
    LaunchedEffect(autoAction) {
        val action = autoAction ?: return@LaunchedEffect
        // Fresh state: this may run before the initial load above.
        running = server.isRunning()
        iscsiRunning = server.iscsiIsRunning()
        when (action) {
            MainActivity.SHORTCUT_START_PXE -> {
                if (running) {
                    status = tr("PXE running")
                } else {
                    requestNotifPermission()
                    togglePxeServer()
                }
            }
            MainActivity.SHORTCUT_TOGGLE_ISCSI -> {
                if (running) {
                    // PXE serves the iSCSI target itself; stopping it
                    // here would kill PXE too, so only report state.
                    status = tr("Running with PXE")
                } else {
                    toggleIscsiMaster(!iscsiRunning)
                }
            }
        }
        onAutoActionDone()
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
                                    "cd" -> " · iSCSI " + tr("CD drive · read-only")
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
                    // main list: it alone decides sharing, in PXE and
                    // standalone mode alike, and stays adjustable
                    // while PXE runs (toggleIscsiShare hot-refreshes
                    // the running target's map).
                    if (!f.builtIn && server.iscsiKind(f.name) != null) {
                        Switch(
                            checked = f.name in iscsiShared,
                            enabled = !iscsiBusy,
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

        // iSCSI sharing, like SMB: the switched-on files as CD
        // drives / writable disks. The master switch runs the
        // standalone service, the per-file switches in the boot
        // file list decide what is shared. While PXE runs it
        // serves the same target itself with the same selection,
        // so the master switch locks on.
        // Selected files that still exist (a stale name in the
        // preferences must not inflate the count or enable start).
        val iscsiSelectedCount = files.count { it.name in iscsiShared }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                Text(tr("iSCSI sharing"), style = MaterialTheme.typography.labelMedium)
                Text(
                    text = when {
                        running -> tr("Running with PXE") + " · " +
                            server.localAddress(currentConfig()) + " · " +
                            iscsiSelectedCount.toString() + " " + tr("shared")
                        iscsiSelectedCount == 0 ->
                            tr("No file selected for iSCSI") + " · " +
                                tr("Turn on iSCSI for a boot file above")
                        iscsiRunning -> server.localAddress(currentConfig()) +
                            " · " + PxeServer.ISCSI_TARGET + " · " +
                            iscsiSelectedCount.toString() + " " + tr("shared")
                        else -> iscsiSelectedCount.toString() + " " + tr("selected for iSCSI") +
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
                    scope.launch { toggleIscsiMaster(on) }
                }
            )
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
                            // Title is the MAC when known, else the IP;
                            // the detail line must not repeat whichever
                            // one the title already shows.
                            val title = client.mac?.takeIf { it.isNotBlank() }
                                ?: client.ip?.takeIf { it.isNotBlank() }
                                ?: "—"
                            Text(
                                title,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1
                            )
                            val detail = listOfNotNull(
                                client.ip?.takeIf { it.isNotBlank() && it != title },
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
                    requestNotifPermission()
                    scope.launch { togglePxeServer() }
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

