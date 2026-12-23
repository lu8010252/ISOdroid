package com.rodrig20.isodroid.network

import android.content.Context
import android.net.Uri
import android.system.Os
import com.rodrig20.isodroid.manager.RootManager
import com.rodrig20.isodroid.util.IsoLog
import com.rodrig20.isodroid.utils.getDisplayName
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.RandomAccessFile
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface

/** Escape a value so it stays one literal shell argument. */
private fun shellQuote(value: String): String =
    "'" + value.replace("'", "'\"'\"'") + "'"

/**
 * Runs the netboot server as root.
 *
 * The Rust helper answers PXE DHCP requests (proxy mode: the router keeps
 * handing out addresses; full mode: the phone allocates them), serves the
 * built-in iPXE loaders over TFTP and the boot script / image over HTTP.
 */
class PxeServer(context: Context, private val rootManager: RootManager) {
    private val appContext = context.applicationContext

    /** One image the server can hand out. */
    data class Entry(val name: String, val path: String)

    /** An IPv4 interface the server can bind to. */
    data class Iface(val name: String, val ip: String, val prefix: Int, val mac: String) {
        val label: String get() = "$ip/$prefix"
    }

    /** A file that can be handed out over TFTP and HTTP as a boot file. */
    data class BootFile(val name: String, val size: Long, val builtIn: Boolean) {
        val sizeLabel: String
            get() = when {
                builtIn -> "built-in"
                size >= 1024 * 1024 -> "%.1f MiB".format(size / 1024.0 / 1024.0)
                size >= 1024 -> "%.0f KiB".format(size / 1024.0)
                else -> "$size B"
            }

    }

    /**
     * One computer the server has seen, merged from the daemon log,
     * the ARP table and the live TCP connections (see [clients]).
     * Fields the log cannot attribute stay empty: in proxy DHCP mode
     * the router assigns the address, so [ip] only appears once the
     * client talks TFTP/iSCSI or the ARP table knows it, and the HTTP
     * log lines carry no client address at all, so [downloadFile] and
     * [downloadMBps] are attached to the most recently active client.
     */
    data class ClientInfo(
        val mac: String,
        val ip: String,
        /** PXE architecture code as text ("0" BIOS, "7" x64 UEFI), "" if unknown. */
        val arch: String,
        /** Boot file the DHCP answer offered / the client fetched by TFTP. */
        val bootFile: String,
        /** Last file served over HTTP, e.g. "/pe0/boot.wim". */
        val downloadFile: String,
        /**
         * Speed of that HTTP transfer in MiB/s as the daemon logs it.
         * Only sampled every 1000 requests, so a one-shot wimboot
         * download reports 0.0; treat 0.0 as "unknown", not "stalled".
         */
        val downloadMBps: Double,
        val iscsiInitiator: String,
        /** LUN list of the target as logged at login, e.g. "0=HotPE.iso". */
        val iscsiLuns: String,
        val iscsiConnected: Boolean,
        val httpConnected: Boolean,
        /** Last raw daemon log line that mentioned this client. */
        val lastEvent: String
    )

    /**
     * A saved Wake-on-LAN computer. [broadcast] empty means the
     * subnet broadcast of the configured interface plus
     * 255.255.255.255; [port] is the UDP port of the magic packet
     * (9 by default, some routers only forward 7).
     */
    data class WolComputer(
        val name: String,
        val mac: String,
        val broadcast: String = "",
        val port: Int = 9
    )

    companion object {
        /** Built-in loaders shipped in assets/pxe (no runtime download needed). */
        val LOADERS = listOf("ipxe-x86_64.efi", "ipxe-arm64.efi", "undionly.kpxe", "wimboot")
        private const val BASE = "/data/local/tmp/isodroid-pxe"
        private const val ISCSI_BASE = "/data/local/tmp/isodroid-iscsi"
        /**
         * Names the server generates or ships itself, never accept them as
         * imports: an imported file would shadow the built-in loader or
         * the wimboot map in the served folder.
         */
        private val RESERVED = setOf(
            "boot.ipxe", "autoexec.ipxe", "wimboot", "wimboot.map", "iscsi.map",
            "isodroid-iscsi.cmd", "unattend.xml"
        )

        /** The iSCSI target port; the initiator's quick connect uses it. */
        const val ISCSI_PORT = 3260

        /** The one iSCSI target, one CD-ROM LUN per ISO. */
        const val ISCSI_TARGET = "iqn.2026-12.isodroid:iso"
        /** A BCD store is tens of KiB; anything bigger is not one. */
        private const val MAX_BCD_BYTES = 1024L * 1024

        /**
         * BIOS drive the PE script hooks the iSCSI CD on. Not 0x80
         * (the local disk the menu's exit entry boots) and not 0xe0
         * (the CD drive the wimboot fallback sanboots the ISO on,
         * which would then collide with the hook). The number only
         * matters for INT 13h before Windows starts; the PE finds
         * the drive through the iBFT and its SCSI device type.
         */
        private const val ISCSI_HOOK_DRIVE = "0x81"

        /** SharedPreferences file for the per-file iSCSI switches. */
        private const val ISCSI_PREFS = "isodroid_iscsi"
        private const val KEY_ISCSI_SHARED = "shared_names"

        /** SharedPreferences file for Wake-on-LAN / seen client MACs. */
        private const val WOL_PREFS = "isodroid_wol"
        private const val KEY_WOL_MACS = "wol_macs"
        private const val KEY_WOL_COMPUTERS = "wol_computers"
        private const val KEY_SEEN_MACS = "seen_macs"
        private const val MAX_SAVED_MACS = 32
    }

    /** Private folder holding user-imported boot files, persisted across restarts. */
    private fun customDir(): File = File(appContext.filesDir, "pxe_boot").apply { mkdirs() }

    /** Built-in loaders first, then every file the user imported. */
    fun bootFiles(): List<BootFile> = try {
        val built = LOADERS.map { BootFile(it, 0L, true) }
        val custom = customDir().listFiles().orEmpty()
            .filter { it.isFile && !RESERVED.contains(it.name) }
            .map { BootFile(it.name, it.length(), false) }
            .sortedBy { it.name.lowercase() }
        built + custom
    } catch (e: Exception) {
        IsoLog.w("pxe: cannot list boot files -> ${e.message}")
        LOADERS.map { BootFile(it, 0L, true) }
    }

    /**
     * Imports a file picked by the user into the private boot folder.
     * Returns the name it was stored under, or null on failure.
     */
    fun addBootFile(uri: Uri): String? {
        return try {
            val raw = getDisplayName(appContext, uri) ?: uri.lastPathSegment ?: "boot.bin"
            val name = File(raw).name
                .replace(Regex("[^A-Za-z0-9._+-]"), "_")
                .take(80)
                .ifBlank { "boot.bin" }
            if (RESERVED.contains(name)) {
                null
            } else {
                val target = File(customDir(), name)
                val input = appContext.contentResolver.openInputStream(uri)
                if (input == null) {
                    null
                } else {
                    input.use { src -> target.outputStream().use { dst -> src.copyTo(dst) } }
                    IsoLog.i("pxe: imported boot file $name (${target.length()} bytes)")
                    name
                }
            }
        } catch (e: Exception) {
            IsoLog.w("pxe: import failed -> ${e.message}")
            null
        }
    }

    fun removeBootFile(name: String): Boolean {
        if (RESERVED.contains(name)) return false
        val f = File(customDir(), File(name).name)
        val removed = f.isFile && f.delete()
        // A re-imported file of the same name starts unshared again,
        // like a new SMB item: sharing is always an explicit switch.
        if (removed) setIscsiShared(name, false)
        return removed
    }

    fun loadConfig(): PxeConfig = PxeConfig.load(appContext)
    fun saveConfig(cfg: PxeConfig) = PxeConfig.save(appContext, cfg)

    /** All usable IPv4 interfaces, including USB tether ones (rmnet/rndis/ncm). */
    fun interfaces(): List<Iface> = try {
        NetworkInterface.getNetworkInterfaces().toList()
            .filter { it.isUp && !it.isLoopback }
            .mapNotNull { nif ->
                val addr = nif.inetAddresses.toList()
                    .filterIsInstance<Inet4Address>()
                    .firstOrNull { !it.isLoopbackAddress && !it.isLinkLocalAddress }
                    ?: return@mapNotNull null
                val prefix = nif.interfaceAddresses
                    .firstOrNull { it.address == addr }?.networkPrefixLength?.toInt() ?: 24
                val mac = runCatching {
                    nif.hardwareAddress?.joinToString(":") { "%02x".format(it.toInt() and 0xff) }.orEmpty()
                }.getOrDefault("")
                Iface(nif.name, addr.hostAddress ?: return@mapNotNull null, prefix, mac)
            }
            .sortedBy { i ->
                when {
                    i.name.startsWith("wlan") -> 0
                    i.name.startsWith("rndis") || i.name.startsWith("ncm") -> 1
                    i.name.startsWith("rmnet") -> 2
                    else -> 3
                }
            }
    } catch (e: Exception) {
        IsoLog.w("pxe: interface probe failed -> ${e.message}")
        emptyList()
    }

    private fun address(iface: String): Iface? {
        val all = interfaces()
        return if (iface.isBlank()) all.firstOrNull() else all.firstOrNull { it.name == iface }
    }

    /** Starts the server with the given settings. Returns "Success" or "Error: ...". */
    suspend fun start(cfg: PxeConfig): String = withContext(Dispatchers.IO) {
        // PXE serves iSCSI itself; a standalone instance would fight
        // it for port 3260, so it is stopped first and the PXE one
        // takes over the same target. The LUN list changes with the
        // mode: standalone shares only the switched-on files, PXE
        // auto-shares every ISO (see pxeIscsiShareNames), so a
        // computer connected to the standalone target must reconnect.
        if (iscsiIsRunning()) {
            IsoLog.i(
                "pxe start: stopping standalone iSCSI, PXE takes over; " +
                    "iscsi.map switches from the per-file selection " +
                    iscsiShareNames(cfg) + " to the PXE auto list " +
                    pxeIscsiShareNames(cfg)
            )
            stopIscsi()
        }
        val w = address(cfg.iface)
            ?: return@withContext "Error: No network interface found"
        val www = prepareWww(cfg)
            ?: return@withContext "Error: Could not prepare the boot files"
        val job = File.createTempFile("pxe_job_", ".sh", appContext.cacheDir)
        try {
            job.setReadable(false, false)
            job.setWritable(false, false)
            job.setReadable(true, true)
            job.setWritable(true, true)
            job.writeText(buildJob(cfg, www, w))
            val result = rootManager.runNetbootScript("netboot_pxe_start.sh", listOf(job.absolutePath))
            IsoLog.i("pxe start: -> $result")
            // Keep the screen on and the Wi-Fi radio out of its broadcast-
            // filtering sleep state for as long as the daemon runs.
            if (result.startsWith("Success")) PxeKeepAliveService.start(appContext)
            result
        } finally {
            job.delete()
        }
    }

    /**
     * Rebuilds the boot script and the file list of a running server, so a
     * file that was added or removed shows up in the menu at the next boot of
     * the computer. The server keeps running.
     */
    suspend fun refreshMenu(cfg: PxeConfig): Boolean {
        val www = prepareWww(cfg) ?: return false
        val job = File.createTempFile("pxe_refresh_", ".sh", appContext.cacheDir)
        return try {
            job.setReadable(false, false)
            job.setWritable(false, false)
            job.setReadable(true, true)
            job.setWritable(true, true)
            job.writeText(
                "WWW_SRC=${shellQuote(www.absolutePath)}\n" +
                "WWW_DIR=${shellQuote("$BASE/www")}\n"
            )
            val result = rootManager.runNetbootScript("netboot_pxe_refresh.sh", listOf(job.absolutePath))
            IsoLog.i("pxe refresh: -> $result")
            result.startsWith("Success")
        } catch (e: Exception) {
            IsoLog.w("pxe refresh failed -> ${e.message}")
            false
        } finally {
            job.delete()
        }
    }

    /** Legacy entry point: serve a single image with the saved settings. */
    suspend fun start(entry: Entry): String =
        start(loadConfig().copy(imagePath = entry.path, imageName = entry.name))

    suspend fun stop(): String {
        PxeKeepAliveService.stop(appContext)
        val result = rootManager.runNetbootScript("netboot_pxe_stop.sh")
        IsoLog.i("pxe stop: -> $result")
        return result
    }

    suspend fun isRunning(): Boolean {
        val out = rootManager.runAsRootForChecking(
            listOf("test -f $BASE/netboot.pid && [ -d /proc/\$(cat $BASE/netboot.pid) ] && echo Running || echo Stopped")
        )
        return out.trim() == "Running"
    }

    /** Last lines of the daemon log, for the status row in the UI. */
    suspend fun logTail(): String = rootManager.runAsRootForChecking(
        listOf("tail -n 3 $BASE/netboot.log 2>/dev/null | tr '\\n' '|' | cut -c1-180")
    ).trim()

    /** Full daemon log, for the log dialog (DHCP / TFTP / HTTP activity). */
    suspend fun logFull(): String = withContext(Dispatchers.IO) {
        // runAsRootForChecking keeps only the last line of the output, so
        // the shell joins the log with '|' and the UI turns it back into
        // lines. Without this the dialog shows a single line only.
        rootManager.runAsRootForChecking(
            listOf("tail -n 60 $BASE/netboot.log 2>/dev/null | tr '\\n' '|'")
        ).replace("|", "\n").trim().ifBlank { "(no log yet)" }
    }

    /**
     * One-shot network diagnostics: interfaces, routes, UDP listeners and the
     * daemon log. runAsRootForChecking returns only the last line, so the
     * shell joins everything with '|' and the UI turns them back into lines.
     */
    suspend fun diagnostics(): String = withContext(Dispatchers.IO) {
        val cmd =
            "O=\"=== interfaces === \"\$(ip -4 addr 2>/dev/null | tr '\\n' '|'); " +
                "O=\"\$O === routes === \"\$(ip route 2>/dev/null | tr '\\n' '|'); " +
                "O=\"\$O === server.conf === \"\$(cat $BASE/server.conf 2>/dev/null | tr '\\n' '|'); " +
                "O=\"\$O === udp listeners === \"\$(head -25 /proc/net/udp 2>/dev/null | tr '\\n' '|'); " +
                "O=\"\$O === log === \"\$(tail -n 50 $BASE/netboot.log 2>/dev/null | tr '\\n' '|'); " +
                "echo \"\$O\" | cut -c1-6000"
        rootManager.runAsRootForChecking(listOf(cmd))
            .replace("|", "\n")
            .trim()
            .ifBlank { "(no diagnostics)" }
    }

    fun bootUrl(cfg: PxeConfig = loadConfig()): String {
        val ip = address(cfg.iface)?.ip ?: return ""
        return "http://$ip:${cfg.httpPort}/boot.ipxe"
    }

    fun localAddress(cfg: PxeConfig = loadConfig()): String = address(cfg.iface)?.ip.orEmpty()

    // ---- Client list (daemon log + ARP + live TCP) ----

    /**
     * The computers the server has seen, most recently active first.
     *
     * There is no daemon status API, so this merges what exists: the
     * DHCP/TFTP/HTTP/iSCSI lines of the daemon log (PXE log, plus the
     * standalone iSCSI log; the two never run at once), the ARP table
     * to join a MAC to an address, and /proc/net/tcp for who is
     * connected to the HTTP/iSCSI port right now. Known limits of
     * the log format: no timestamps (order is the recency), proxy
     * DHCP answers carry yiaddr 0.0.0.0, and HTTP lines name no
     * client, so a download is attached to the most recently active
     * client and its speed is only sampled every 1000 requests.
     * Every MAC seen is also remembered for [seenMacs]/Wake-on-LAN,
     * because the start script truncates the log on every start.
     */
    suspend fun clients(): List<ClientInfo> = withContext(Dispatchers.IO) {
        val cfg = loadConfig()
        val cmd = "{ cat $BASE/netboot.log $ISCSI_BASE/iscsi.log 2>/dev/null" +
            " | tail -n 2000" +
            " | grep -E '^(dhcp: (<-|->)|tftp: RRQ|http: .* -> 200" +
            "|iscsi: .* (connected to|disconnected|dropped))'" +
            " | tail -n 300;" +
            " echo @@ARP@@; cat /proc/net/arp 2>/dev/null;" +
            " echo @@TCP@@; cat /proc/net/tcp 2>/dev/null; }" +
            " | tr '\\n' '|'"
        val raw = rootManager.runAsRootForChecking(listOf(cmd))
        val found = parseClients(raw, cfg.httpPort)
        rememberSeenMacs(found.map { it.mac })
        found
    }

    /** Mutable merge state behind [ClientInfo]; [seq] orders recency. */
    private class ClientBuilder {
        var mac = ""
        var ip = ""
        var arch = ""
        var bootFile = ""
        var downloadFile = ""
        var downloadMBps = 0.0
        var iscsiInitiator = ""
        var iscsiLuns = ""
        var iscsiConnected = false
        var httpConnected = false
        var lastEvent = ""
        var seq = 0
        fun toInfo() = ClientInfo(
            mac, ip, arch, bootFile, downloadFile, downloadMBps,
            iscsiInitiator, iscsiLuns, iscsiConnected, httpConnected, lastEvent
        )
    }

    private fun parseClients(raw: String, httpPort: Int): List<ClientInfo> {
        val dhcpIn = Regex(
            """^dhcp: <- (\S+) mac=([0-9a-fA-F:]{17}) arch=(?:Some\((\d+)\)|None)"""
        )
        val dhcpOut = Regex(
            """^dhcp: -> (\S+) mac=([0-9a-fA-F:]{17}) boot=(\S*) yiaddr=(\S+)"""
        )
        val tftp = Regex("""^tftp: RRQ (\S+) from (\d+\.\d+\.\d+\.\d+):\d+""")
        val http = Regex(
            """^http: \S+ (\S+) -> 200 \(\d+ bytes, request \d+, ([0-9.]+) MB/s"""
        )
        val iscsiUp = Regex("""^iscsi: (.+) connected to \S+, \d+ lun\(s\): (.*)""")
        val iscsiDown = Regex(
            """^iscsi: (\d+\.\d+\.\d+\.\d+):\d+ (?:disconnected|dropped)"""
        )
        val builders = mutableListOf<ClientBuilder>()
        var seq = 0
        fun byMac(mac: String): ClientBuilder =
            builders.firstOrNull { it.mac == mac }
                ?: ClientBuilder().also { it.mac = mac; builders.add(it) }
        fun byIp(ip: String): ClientBuilder =
            builders.firstOrNull { it.ip == ip }
                ?: ClientBuilder().also { it.ip = ip; builders.add(it) }
        fun latest(): ClientBuilder? = builders.maxByOrNull { it.seq }
        fun touch(b: ClientBuilder, line: String) {
            b.seq = ++seq
            b.lastEvent = line
        }

        var section = "log"
        val arp = LinkedHashMap<String, String>()
        val tcpPeers = mutableListOf<Pair<Int, String>>()
        for (line in raw.split("|")) {
            val text = line.trim()
            when (text) {
                "@@ARP@@" -> { section = "arp"; continue }
                "@@TCP@@" -> { section = "tcp"; continue }
            }
            if (text.isEmpty()) continue
            when (section) {
                "arp" -> {
                    // IP HWtype Flags MAC Mask Device
                    val parts = text.split(Regex("\\s+"))
                    if (parts.size >= 4 && parts[2] != "0x0" &&
                        parts[3] != "00:00:00:00:00:00"
                    ) {
                        arp[parts[0]] = parts[3].lowercase()
                    }
                }
                "tcp" -> {
                    // sl local rem st ...; addresses are hex IP:port,
                    // the IP little-endian. Only ESTABLISHED (01)
                    // connections to our HTTP/iSCSI port count.
                    val parts = text.split(Regex("\\s+"))
                    if (parts.size >= 4 && parts[3] == "01") {
                        val localPort = parts[1].substringAfter(':', "")
                            .toIntOrNull(16)
                        val remoteHex = parts[2].substringBefore(':')
                        if ((localPort == httpPort || localPort == ISCSI_PORT) &&
                            remoteHex.length == 8
                        ) {
                            val ip = remoteHex.chunked(2).reversed()
                                .joinToString(".") { it.toInt(16).toString() }
                            if (ip != "0.0.0.0") tcpPeers.add(localPort to ip)
                        }
                    }
                }
                else -> {
                    val dhcpInMatch = dhcpIn.find(text)
                    val dhcpOutMatch = dhcpOut.find(text)
                    val tftpMatch = tftp.find(text)
                    val httpMatch = http.find(text)
                    val iscsiUpMatch = iscsiUp.find(text)
                    val iscsiDownMatch = iscsiDown.find(text)
                    when {
                        dhcpInMatch != null -> {
                            val b = byMac(dhcpInMatch.groupValues[2].lowercase())
                            dhcpInMatch.groupValues[3].takeIf { it.isNotEmpty() }
                                ?.let { b.arch = it }
                            touch(b, text)
                        }
                        dhcpOutMatch != null -> {
                            val b = byMac(dhcpOutMatch.groupValues[2].lowercase())
                            dhcpOutMatch.groupValues[3].takeIf { it.isNotEmpty() }
                                ?.let { b.bootFile = it }
                            // Proxy answers carry 0.0.0.0: the router
                            // owns the lease, the address is unknown here.
                            dhcpOutMatch.groupValues[4]
                                .takeIf { it.isNotEmpty() && it != "0.0.0.0" }
                                ?.let { b.ip = it }
                            touch(b, text)
                        }
                        tftpMatch != null -> {
                            val b = byIp(tftpMatch.groupValues[2])
                            b.bootFile = tftpMatch.groupValues[1]
                            touch(b, text)
                        }
                        httpMatch != null -> {
                            // No client address in the HTTP log: attach
                            // to the most recently active client, or a
                            // placeholder when nobody is known yet.
                            val b = latest() ?: ClientBuilder()
                                .also { builders.add(it) }
                            b.downloadFile = httpMatch.groupValues[1]
                            b.downloadMBps =
                                httpMatch.groupValues[2].toDoubleOrNull() ?: 0.0
                            touch(b, text)
                        }
                        iscsiUpMatch != null -> {
                            val initiator = iscsiUpMatch.groupValues[1]
                            val b = builders.firstOrNull {
                                it.iscsiInitiator == initiator
                            } ?: latest() ?: ClientBuilder()
                                .also { builders.add(it) }
                            b.iscsiInitiator = initiator
                            b.iscsiLuns = iscsiUpMatch.groupValues[2]
                            b.iscsiConnected = true
                            touch(b, text)
                        }
                        iscsiDownMatch != null -> {
                            val b = byIp(iscsiDownMatch.groupValues[1])
                            b.iscsiConnected = false
                            touch(b, text)
                        }
                    }
                }
            }
        }
        // Who is connected right now beats what the log last said.
        for ((port, ip) in tcpPeers) {
            val b = byIp(ip)
            if (port == ISCSI_PORT) b.iscsiConnected = true else b.httpConnected = true
            b.seq = ++seq
        }
        // Join MAC-only (DHCP) and IP-only (TFTP/TCP) sightings of the
        // same computer through the ARP table.
        val merged = mutableListOf<ClientBuilder>()
        for (b in builders) {
            if (b.mac.isEmpty() && b.ip.isNotEmpty()) {
                arp[b.ip]?.let { b.mac = it }
            }
            if (b.ip.isEmpty() && b.mac.isNotEmpty()) {
                arp.entries.firstOrNull { it.value == b.mac }
                    ?.let { b.ip = it.key }
            }
            val same = merged.firstOrNull {
                (b.mac.isNotEmpty() && it.mac == b.mac) ||
                    (b.ip.isNotEmpty() && it.ip == b.ip)
            }
            if (same == null) {
                merged.add(b)
            } else {
                if (same.mac.isEmpty()) same.mac = b.mac
                if (same.ip.isEmpty()) same.ip = b.ip
                if (same.arch.isEmpty()) same.arch = b.arch
                if (same.bootFile.isEmpty()) same.bootFile = b.bootFile
                if (same.downloadFile.isEmpty()) {
                    same.downloadFile = b.downloadFile
                    same.downloadMBps = b.downloadMBps
                }
                if (same.iscsiInitiator.isEmpty()) {
                    same.iscsiInitiator = b.iscsiInitiator
                    same.iscsiLuns = b.iscsiLuns
                }
                same.iscsiConnected = same.iscsiConnected || b.iscsiConnected
                same.httpConnected = same.httpConnected || b.httpConnected
                if (b.seq > same.seq) {
                    same.seq = b.seq
                    if (b.lastEvent.isNotEmpty()) same.lastEvent = b.lastEvent
                }
            }
        }
        return merged.sortedByDescending { it.seq }.map { it.toInfo() }
    }

    // ---- Wake-on-LAN and remembered MACs ----

    private fun wolPrefs() =
        appContext.getSharedPreferences(WOL_PREFS, Context.MODE_PRIVATE)

    private fun savedMacs(key: String): List<String> =
        wolPrefs().getString(key, "").orEmpty()
            .split(",").map { it.trim() }.filter { it.isNotEmpty() }

    private fun storeMacs(key: String, macs: List<String>) {
        wolPrefs().edit()
            .putString(key, macs.takeLast(MAX_SAVED_MACS).joinToString(","))
            .apply()
    }

    /**
     * Normalises a MAC typed by the user ("AA-BB-CC-DD-EE-FF",
     * "aabbccddeeff", ...) to "aa:bb:cc:dd:ee:ff", or null when it
     * is not six hex bytes.
     */
    fun normalizeMacAddress(mac: String): String? {
        val hex = mac.trim().replace(":", "").replace("-", "").replace(".", "")
        if (hex.length != 12 || hex.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) {
            return null
        }
        return hex.lowercase().chunked(2).joinToString(":")
    }

    /** MACs the user saved for Wake-on-LAN, oldest first. */
    fun savedWolMacs(): List<String> = savedMacs(KEY_WOL_MACS)

    /** Remembers a Wake-on-LAN MAC. False when [mac] is not a MAC. */
    fun saveWolMac(mac: String): Boolean {
        val normalized = normalizeMacAddress(mac) ?: return false
        storeMacs(KEY_WOL_MACS, savedWolMacs() - normalized + normalized)
        return true
    }

    /** Forgets a saved Wake-on-LAN MAC; true when it was saved. */
    fun removeWolMac(mac: String): Boolean {
        val normalized = normalizeMacAddress(mac) ?: return false
        val before = savedWolMacs()
        storeMacs(KEY_WOL_MACS, before - normalized)
        return normalized in before
    }

    /**
     * Saved Wake-on-LAN computers, oldest first. MACs saved by the
     * older MAC-only UI are migrated in as unnamed computers, so an
     * update keeps every saved entry.
     */
    fun wolComputers(): List<WolComputer> {
        val stored = wolPrefs().getString(KEY_WOL_COMPUTERS, "").orEmpty()
            .split("\n").mapNotNull { line ->
                val parts = line.split("\t")
                val mac = parts.getOrNull(1)?.let { normalizeMacAddress(it) }
                    ?: return@mapNotNull null
                WolComputer(
                    name = parts.getOrNull(0).orEmpty(),
                    mac = mac,
                    broadcast = parts.getOrNull(2).orEmpty(),
                    port = parts.getOrNull(3)?.toIntOrNull()?.coerceIn(1, 65535) ?: 9
                )
            }
        val known = stored.map { it.mac }.toSet()
        val migrated = savedWolMacs()
            .mapNotNull { normalizeMacAddress(it) }
            .filter { it !in known }
            .map { WolComputer(name = "", mac = it) }
        return (stored + migrated).takeLast(MAX_SAVED_MACS)
    }

    private fun storeWolComputers(computers: List<WolComputer>) {
        // Tab/newline are the field/record separators; strip them
        // from the free-text fields instead of escaping.
        fun clean(value: String) = value.replace("\t", " ").replace("\n", " ").trim()
        wolPrefs().edit().putString(
            KEY_WOL_COMPUTERS,
            computers.takeLast(MAX_SAVED_MACS).joinToString("\n") {
                listOf(clean(it.name), it.mac, clean(it.broadcast), it.port.toString())
                    .joinToString("\t")
            }
        ).apply()
        // Keep the legacy MAC list in sync for any older reader.
        storeMacs(KEY_WOL_MACS, computers.map { it.mac })
    }

    /**
     * Adds or updates a saved computer, keyed by MAC. False when
     * the MAC is malformed or a non-empty broadcast is not an IPv4
     * address.
     */
    fun saveWolComputer(computer: WolComputer): Boolean {
        val mac = normalizeMacAddress(computer.mac) ?: return false
        val broadcast = computer.broadcast.trim()
        if (broadcast.isNotEmpty() &&
            broadcast.split(".").let { parts ->
                parts.size != 4 || parts.any { it.toIntOrNull() !in 0..255 }
            }
        ) return false
        val entry = computer.copy(
            mac = mac,
            broadcast = broadcast,
            port = computer.port.coerceIn(1, 65535)
        )
        storeWolComputers(wolComputers().filter { it.mac != mac } + entry)
        return true
    }

    /** Forgets a saved computer; true when it was saved. */
    fun removeWolComputer(mac: String): Boolean {
        val normalized = normalizeMacAddress(mac) ?: return false
        val before = wolComputers()
        storeWolComputers(before.filter { it.mac != normalized })
        return before.any { it.mac == normalized }
    }

    /**
     * Whether [mac] looks online now: the client list (daemon log
     * + ARP + live TCP) knows it with an address, and that address
     * answers a reachability probe. A PC that just woke may take a
     * while to appear; false means "not seen yet", not "off".
     */
    suspend fun wolOnline(mac: String): Boolean {
        val normalized = normalizeMacAddress(mac) ?: return false
        val ip = clients().firstOrNull {
            normalizeMacAddress(it.mac) == normalized && it.ip.isNotBlank()
        }?.ip ?: return false
        return withContext(Dispatchers.IO) {
            try {
                InetAddress.getByName(ip).isReachable(1200)
            } catch (e: Exception) {
                false
            }
        }
    }

    private fun rememberSeenMacs(macs: List<String>) {
        val valid = macs.mapNotNull { normalizeMacAddress(it) }
        if (valid.isEmpty()) return
        var kept = savedMacs(KEY_SEEN_MACS)
        for (mac in valid) kept = kept - mac + mac
        storeMacs(KEY_SEEN_MACS, kept)
    }

    /**
     * Every client MAC seen in DHCP, oldest first, across server
     * restarts: refreshes from the current log first (which also
     * persists them), then returns the remembered list. The DHCP
     * log itself is truncated on every start, so without this the
     * Wake-on-LAN list would forget the PC it just booted.
     */
    suspend fun seenMacs(): List<String> {
        clients()
        return savedMacs(KEY_SEEN_MACS)
    }

    /**
     * Sends a Wake-on-LAN magic packet (UDP port 9) to [mac]: to the
     * subnet broadcast of the configured interface and to
     * 255.255.255.255, three rounds, from a socket bound to the
     * interface address so the packet leaves over Wi-Fi instead of
     * the cellular route. A successfully woken MAC is remembered in
     * [savedWolMacs]. Returns false for a malformed MAC or when no
     * packet could be sent.
     */
    suspend fun wakeOnLan(
        mac: String,
        cfg: PxeConfig = loadConfig(),
        broadcast: String = "",
        port: Int = 9
    ): Boolean =
        withContext(Dispatchers.IO) {
            val normalized = normalizeMacAddress(mac)
                ?: return@withContext false
            val macBytes = normalized.split(":")
                .map { it.toInt(16).toByte() }.toByteArray()
            val packet = ByteArray(6 + 16 * 6) { 0xff.toByte() }
            for (i in 0 until 16) {
                macBytes.copyInto(packet, 6 + i * 6)
            }
            val iface = address(cfg.iface)
            val destinations = LinkedHashSet<String>()
            if (broadcast.isNotBlank()) {
                // Advanced option: one explicit broadcast/unicast
                // destination, e.g. a directed broadcast the router
                // forwards into another subnet.
                destinations.add(broadcast.trim())
            } else {
                iface?.let { destinations.add(subnetBroadcast(it.ip, it.prefix)) }
                destinations.add("255.255.255.255")
            }
            val udpPort = port.coerceIn(1, 65535)
            var sent = false
            val socket = try {
                DatagramSocket(null).apply {
                    reuseAddress = true
                    broadcast = true
                    if (iface != null) bind(InetSocketAddress(iface.ip, 0))
                }
            } catch (e: Exception) {
                IsoLog.w("wol: cannot bind to ${iface?.ip} -> ${e.message}")
                try {
                    DatagramSocket().apply { broadcast = true }
                } catch (fallback: Exception) {
                    IsoLog.w("wol: no socket -> ${fallback.message}")
                    return@withContext false
                }
            }
            socket.use { sock ->
                for (round in 0 until 3) {
                    for (destination in destinations) {
                        try {
                            sock.send(
                                DatagramPacket(
                                    packet, packet.size,
                                    InetAddress.getByName(destination), udpPort
                                )
                            )
                            sent = true
                        } catch (e: Exception) {
                            IsoLog.w("wol: send to $destination failed -> ${e.message}")
                        }
                    }
                    if (round < 2) Thread.sleep(50)
                }
            }
            if (sent) {
                saveWolMac(normalized)
                IsoLog.i("wol: magic packet for $normalized via $destinations")
            }
            sent
        }

    /** Directed broadcast of an IPv4 address/prefix, e.g. 192.168.1.255. */
    private fun subnetBroadcast(ip: String, prefix: Int): String {
        val parts = ip.split(".").mapNotNull { it.toIntOrNull() }
        if (parts.size != 4 || prefix !in 0..32) return "255.255.255.255"
        var value = 0
        for (part in parts) value = (value shl 8) or (part and 0xff)
        val hostMask = when (prefix) {
            0 -> -1
            32 -> 0
            else -> (1 shl (32 - prefix)) - 1
        }
        val broadcast = value or hostMask
        return (3 downTo 0).joinToString(".") { shift ->
            ((broadcast ushr (shift * 8)) and 0xff).toString()
        }
    }


    // ---- iSCSI sharing: PXE auto, standalone per-file ----

    /**
     * Names of the boot files the user switched on for iSCSI sharing,
     * persisted across restarts. The switches govern standalone
     * sharing (no PXE), SMB-style: nothing is shared until its
     * switch is turned on, default off, so what the LAN can mount
     * is exactly what the switches show. While PXE runs the
     * switches do not gate ISOs at all: every ISO is auto-shared so
     * whichever PE is booted has its external tools (see
     * pxeIscsiShareNames). Only writable .img disks keep needing
     * their switch in both modes.
     */
    fun iscsiSharedNames(): Set<String> =
        appContext.getSharedPreferences(ISCSI_PREFS, Context.MODE_PRIVATE)
            .getStringSet(KEY_ISCSI_SHARED, emptySet()).orEmpty().toSet()

    /** True when [name] is switched on for iSCSI sharing. */
    fun isIscsiShared(name: String): Boolean = name in iscsiSharedNames()

    /** Turns iSCSI sharing of one boot file on or off, persisted. */
    fun setIscsiShared(name: String, shared: Boolean) {
        if (iscsiKind(name) == null) return
        val names = iscsiSharedNames().toMutableSet()
        val changed = if (shared) names.add(name) else names.remove(name)
        if (!changed) return
        appContext.getSharedPreferences(ISCSI_PREFS, Context.MODE_PRIVATE)
            .edit().putStringSet(KEY_ISCSI_SHARED, names).apply()
        IsoLog.i(
            "iscsi: ${if (shared) "sharing" else "unsharing"} $name " +
                "(${names.size} file(s) selected; LUN numbers follow the selection)"
        )
    }

    /** ISOs switched on for iSCSI sharing, in LUN order. */
    fun iscsiIsoNames(cfg: PxeConfig = loadConfig()): List<String> =
        iscsiShareNames(cfg).filter { iscsiKind(it) == "cd" }

    /**
     * Standalone mode: every switched-on file shared as an iSCSI
     * LUN, in LUN order: the ISOs first (read-only CD LUNs, menu
     * order), then the .img files (writable disk LUNs, menu
     * order). Keeping the ISOs in front preserves their LUN
     * numbers when an .img is switched on. Switching a file off
     * renumbers the LUNs after it; a computer that is already
     * connected may need to reconnect to see the change.
     */
    fun iscsiShareNames(cfg: PxeConfig = loadConfig()): List<String> {
        val selected = iscsiSharedNames()
        val entries = httpEntries(cfg).filter { it.name in selected }
        return entries.filter { iscsiKind(it.name) == "cd" }.map { it.name } +
            entries.filter { iscsiKind(it.name) == "disk" }.map { it.name }
    }

    /**
     * PXE mode: the files shared as iSCSI LUNs while PXE runs, in
     * LUN order. Every ISO is auto-shared regardless of its
     * per-file switch, so whichever PE the user boots, its ISO is
     * already a CD LUN and the menu script can sanhook it for the
     * external tools without the user pre-selecting anything.
     * Writable .img disks are the exception: they are only shared
     * when switched on, in PXE mode too, because auto-exposing a
     * writable disk to the whole LAN (any machine could claim and
     * format it) needs the user's explicit per-file consent, and
     * no PE needs an .img auto-mounted to find its tools.
     */
    fun pxeIscsiShareNames(cfg: PxeConfig = loadConfig()): List<String> {
        val selected = iscsiSharedNames()
        val entries = httpEntries(cfg)
        return entries.filter { iscsiKind(it.name) == "cd" }.map { it.name } +
            entries.filter {
                iscsiKind(it.name) == "disk" && it.name in selected
            }.map { it.name }
    }

    /** iscsi.map type of a boot file: "cd" for an ISO, "disk" for a writable .img. */
    fun iscsiKind(name: String): String? = when {
        name.endsWith(".iso", ignoreCase = true) -> "cd"
        name.endsWith(".img", ignoreCase = true) -> "disk"
        else -> null
    }

    /**
     * Pushes the current sharing list into a running target: PXE
     * running means the menu and map are rebuilt from the PXE auto
     * list (refreshMenu; a switch change then only matters for
     * writable .img disks), standalone iSCSI running means its www
     * folder gets the new per-file selection as map and links. The
     * daemon re-reads iscsi.map at every login, so no restart is
     * needed; a computer already connected keeps its session and
     * may need to reconnect for LUN changes to show. Returns false
     * when neither is running (nothing to refresh).
     */
    suspend fun refreshIscsi(cfg: PxeConfig): Boolean {
        if (isRunning()) return refreshMenu(cfg)
        if (!iscsiIsRunning()) return false
        val names = iscsiShareNames(cfg)
        val www = prepareIscsiWww(cfg, names) ?: return false
        val job = File.createTempFile("iscsi_refresh_", ".sh", appContext.cacheDir)
        return try {
            job.setReadable(false, false)
            job.setWritable(false, false)
            job.setReadable(true, true)
            job.setWritable(true, true)
            job.writeText(
                "WWW_SRC=${shellQuote(www.absolutePath)}\n" +
                    "WWW_DIR=${shellQuote("$ISCSI_BASE/www")}\n"
            )
            val result = rootManager.runNetbootScript(
                "netboot_pxe_refresh.sh", listOf(job.absolutePath)
            )
            IsoLog.i(
                "iscsi refresh: -> $result (${names.size} lun(s): " +
                    names.joinToString(", ") + ")"
            )
            result.startsWith("Success")
        } finally {
            job.delete()
        }
    }

    /**
     * Starts the iSCSI target alone, SMB-style: no DHCP/TFTP/HTTP, the
     * switched-on boot files as CD drives / writable disks on port 3260.
     * Refused while PXE runs, because PXE already serves the same
     * target on the same port.
     */
    suspend fun startIscsi(cfg: PxeConfig): String = withContext(Dispatchers.IO) {
        if (isRunning()) {
            return@withContext "Error: iSCSI already runs with PXE"
        }
        val w = address(cfg.iface)
            ?: return@withContext "Error: No network interface found"
        val names = iscsiShareNames(cfg)
        if (names.isEmpty()) {
            return@withContext "Error: No file selected for iSCSI sharing"
        }
        val www = prepareIscsiWww(cfg, names)
            ?: return@withContext "Error: Could not prepare the ISO files"
        val job = File.createTempFile("iscsi_job_", ".sh", appContext.cacheDir)
        try {
            job.setReadable(false, false)
            job.setWritable(false, false)
            job.setReadable(true, true)
            job.setWritable(true, true)
            job.writeText(
                "NATIVE_DIR=${shellQuote(appContext.applicationInfo.nativeLibraryDir)}\n" +
                    "WWW_SRC=${shellQuote(www.absolutePath)}\n" +
                    "IP=${shellQuote(w.ip)}\n"
            )
            val result = rootManager.runNetbootScript(
                "netboot_iscsi_start.sh", listOf(job.absolutePath)
            )
            IsoLog.i("iscsi start: -> $result (${names.size} lun(s) on ${w.ip})")
            if (result.startsWith("Success")) PxeKeepAliveService.start(appContext)
            result
        } finally {
            job.delete()
        }
    }

    suspend fun stopIscsi(): String {
        val result = rootManager.runNetbootScript("netboot_iscsi_stop.sh")
        IsoLog.i("iscsi stop: -> $result")
        // The keep-alive locks are shared with PXE; only drop them
        // when PXE is not running either.
        if (!isRunning()) PxeKeepAliveService.stop(appContext)
        return result
    }

    suspend fun iscsiIsRunning(): Boolean {
        val out = rootManager.runAsRootForChecking(
            listOf("test -f $ISCSI_BASE/iscsi.pid && [ -d /proc/\$(cat $ISCSI_BASE/iscsi.pid) ] && echo Running || echo Stopped")
        )
        return out.trim() == "Running"
    }

    /** Standalone iSCSI log tail, for the status row. */
    suspend fun iscsiLogTail(): String = rootManager.runAsRootForChecking(
        listOf("tail -n 3 $ISCSI_BASE/iscsi.log 2>/dev/null | tr '\\n' '|' | cut -c1-180")
    ).trim()

    /** Folder with ISO links and iscsi.map for the standalone target. */
    private fun prepareIscsiWww(cfg: PxeConfig, names: List<String>): File? {
        val www = File(appContext.cacheDir, "iscsi_www").apply { mkdirs() }
        www.listFiles()?.forEach { it.delete() }
        val entries = httpEntries(cfg)
        names.forEachIndexed { lun, name ->
            val entry = entries.firstOrNull { it.name == name } ?: return@forEachIndexed
            val file = entryFile(cfg, entry) ?: return@forEachIndexed
            try {
                Os.symlink(file.absolutePath, File(www, name).absolutePath)
            } catch (e: Exception) {
                IsoLog.w("iscsi: cannot link $name -> ${e.message}")
            }
            @Suppress("UNUSED_EXPRESSION") lun
        }
        // Same format as prepareWww: lun<TAB>cd|disk<TAB>filename.
        // An older daemon reads the type field as the filename and
        // finds nothing, so the updated daemon is required.
        File(www, "iscsi.map").writeText(
            names.mapIndexed { lun, name ->
                "$lun\t${iscsiKind(name) ?: "cd"}\t$name\n"
            }.joinToString("")
        )
        return www
    }

    /** Fills the served folder with built-in loaders and the user's script. */
    private fun prepareWww(cfg: PxeConfig): File? {
        val www = File(appContext.cacheDir, "pxe_www").apply { mkdirs() }
        www.listFiles()?.forEach { it.delete() }
        for (name in LOADERS) {
            try {
                appContext.assets.open("pxe/$name").use { input ->
                    File(www, name).outputStream().use { output -> input.copyTo(output) }
                }
            } catch (e: Exception) {
                IsoLog.w("pxe: built-in loader missing: $name -> ${e.message}")
            }
        }
        // User-imported files come last so they can replace a built-in loader.
        // They are linked and not copied: an image of several gigabytes would
        // be copied a second time by the start script and the phone would
        // run out of space.
        customDir().listFiles().orEmpty()
            .filter { it.isFile && !RESERVED.contains(it.name) }
            .forEach { f ->
                val target = File(www, f.name)
                try {
                    target.delete()
                    Os.symlink(f.absolutePath, target.absolutePath)
                } catch (e: Exception) {
                    try {
                        f.copyTo(target, overwrite = true)
                    } catch (copyError: Exception) {
                        IsoLog.w("pxe: cannot stage ${f.name} -> ${copyError.message}")
                    }
                }
            }
        // PE images among the entries are booted with wimboot: the map
        // tells the HTTP server where boot.wim, BCD and boot.sdi live
        // inside each ISO, so they are served as files of their own and
        // downloaded in one go instead of being read sector by sector
        // through the SAN emulation. The map is written even when it is
        // empty: refreshing a running server copies files over but never
        // deletes, so a stale map would keep serving files of an ISO
        // that is no longer in the menu.
        val entries = httpEntries(cfg)
        val peFiles = scanPeFiles(cfg, entries)
        val linuxFiles = scanLinuxFiles(cfg, entries, peFiles.keys)
        // A BCD pointing outside wimboot's virtual directories (HotPE:
        // \HotPE\kernel.wim) is rewritten to a standard path and
        // served as a plain file; the map then has no BCD line for it.
        val patchedBcd = patchBcds(cfg, entries, peFiles, www)
        val mapTmp = File(www, "wimboot.map.tmp")
        mapTmp.writeText(buildString {
            for ((index, pe) in peFiles) {
                val iso = entries[index].name
                append("pe$index/boot.wim\t$iso\t${pe.bootWim.offset}\t${pe.bootWim.length}\n")
                if (index !in patchedBcd) {
                    pe.bcd?.let { append("pe$index/BCD\t$iso\t${it.offset}\t${it.length}\n") }
                }
                pe.bootSdi?.let { append("pe$index/boot.sdi\t$iso\t${it.offset}\t${it.length}\n") }
            }
            // Linux images share the pe<index>/ virtual namespace and
            // the same map format, so the HTTP server needs no change:
            // it matches the whole path against a map line, slashes
            // included, which the archiso payload path relies on.
            for ((index, linux) in linuxFiles) {
                val iso = entries[index].name
                append("pe$index/vmlinuz\t$iso\t${linux.kernel.offset}\t${linux.kernel.length}\n")
                append("pe$index/initrd\t$iso\t${linux.initrd.offset}\t${linux.initrd.length}\n")
                when (linux.kind) {
                    Iso9660.LinuxKind.LIVE -> linux.payload?.let {
                        append("pe$index/filesystem.squashfs\t$iso\t${it.offset}\t${it.length}\n")
                    }
                    Iso9660.LinuxKind.ARCH -> {
                        linux.payload?.let {
                            append("pe$index/arch/x86_64/airootfs.sfs\t$iso\t${it.offset}\t${it.length}\n")
                        }
                        linux.checksum?.let {
                            append("pe$index/arch/x86_64/airootfs.sha512\t$iso\t${it.offset}\t${it.length}\n")
                        }
                    }
                    Iso9660.LinuxKind.CASPER -> Unit
                }
            }
        })
        // Rename over the old map so a request during a refresh never
        // reads a half-written one.
        if (!mapTmp.renameTo(File(www, "wimboot.map"))) {
            mapTmp.copyTo(File(www, "wimboot.map"), overwrite = true)
            mapTmp.delete()
        }
        // While PXE runs, every ISO is also an iSCSI CD-ROM,
        // auto-shared regardless of its per-file switch (the
        // switches only govern standalone sharing): a PE booted
        // with wimboot only has its WIM, so the external tool
        // packages inside the ISO (HotPE's HotProgMods and friends)
        // are missing from the desktop. The PE script hooks the ISO
        // before wimboot starts and Windows takes the connection
        // over through the iBFT, so the CD (and any switched-on
        // .img disk, the initiator enumerates every LUN of the
        // target) is already mounted on the desktop. Writable .img
        // disks stay switch-gated even here (see
        // pxeIscsiShareNames). The map tells the daemon which file
        // is which LUN, one line per LUN as
        // "lun<TAB>cd|disk<TAB>filename"; like wimboot.map it is
        // written even when empty so a refresh cannot leave a stale
        // ISO mounted. LUNs are dense from zero, ISOs first and
        // .img disks after them, each group in menu order, matching
        // pxeIscsiShareNames so the script's sanhook LUN always
        // agrees with the map. An older daemon ignores the third
        // field and serves the type field as the filename, so this
        // map format needs the updated daemon for cd and disk LUNs
        // alike.
        val iscsiSelected = iscsiSharedNames()
        val iscsiLuns = LinkedHashMap<Int, Int>()
        for (kind in listOf("cd", "disk")) {
            entries.forEachIndexed { index, entry ->
                val shared = iscsiKind(entry.name) == kind &&
                    (kind == "cd" || entry.name in iscsiSelected)
                if (shared) {
                    iscsiLuns[index] = iscsiLuns.size
                }
            }
        }
        val iscsiTmp = File(www, "iscsi.map.tmp")
        iscsiTmp.writeText(buildString {
            for ((index, lun) in iscsiLuns) {
                append("$lun\t${iscsiKind(entries[index].name)}\t${entries[index].name}\n")
            }
        })
        if (!iscsiTmp.renameTo(File(www, "iscsi.map"))) {
            iscsiTmp.copyTo(File(www, "iscsi.map"), overwrite = true)
            iscsiTmp.delete()
        }
        if (iscsiLuns.isNotEmpty()) {
            IsoLog.i(
                "pxe: iSCSI target $ISCSI_TARGET on port $ISCSI_PORT, " +
                    iscsiLuns.entries.joinToString(", ") { (index, lun) ->
                        "LUN $lun=${entries[index].name} (${iscsiKind(entries[index].name)})"
                    }
            )
        }
        // The script may point at the phone's own HTTP server; resolve the
        // placeholder with the address the daemon is actually bound to.
        val ip = address(cfg.iface)?.ip ?: "127.0.0.1"
        // Auto-mount fallback that does not rely on iBFT takeover:
        // manual quick connect works on HotPE but the iBFT session
        // stays "reconnecting" (the PE's iSCSI boot path is not the
        // same as its initiator GUI), so wimboot also injects a
        // startup script into X:\\Windows\\System32 and an
        // unattend.xml whose RunSynchronous command launches it.
        // The script waits for the network, starts the initiator
        // service and quick-logins to the target - the same login
        // the user would do by hand. If the PE shell never runs
        // wpeinit/unattend, nothing changes and manual connect
        // remains. The injected unattend.xml replaces any in the
        // WIM's System32; PE images that depend on their own
        // unattend for shell startup would lose it, which is why
        // the command only starts our script asynchronously.
        // After the login the script also loads the external tool
        // packages, so the desktop arrives with tools ready instead
        // of a CD the user still has to open by hand. HotPE loads
        // every .HPM in the install disk's HotProgMods folder at PE
        // startup, but our CD only appears after the login, long
        // past that scan, so the script replays it with the official
        // loaders: HPMLoadCLI takes a whole module directory
        // (default method, /h hidden, /wait, /sort), the newer
        // hpm_cli installs one .HPM per call, and as a last resort
        // starting a .HPM uses the same file association as double
        // clicking it in the module manager. The loader's location
        // inside the WIM is not documented, so likely paths are
        // probed and then X: is searched. No HotProgMods anywhere
        // (other PEs) exits quietly. Everything is logged to
        // X:\\isodroid-iscsi.log for diagnosis.
        File(www, "isodroid-iscsi.cmd").writeText(
            listOf(
                "@echo off",
                "setlocal EnableDelayedExpansion",
                "rem ISOdroid: auto-connect the iSCSI CD and load its tools.",
                "set LOG=X:\\isodroid-iscsi.log",
                "echo [%date% %time%] start >> %LOG%",
                "for /l %%i in (1,1,24) do (",
                "  ping -n 1 -w 1000 $ip >nul && goto net_ok",
                "  ping -n 3 127.0.0.1 >nul",
                ")",
                ":net_ok",
                "net start msiscsi >nul 2>&1",
                "iscsicli AddTargetPortal $ip $ISCSI_PORT >nul 2>&1",
                "for /l %%i in (1,1,12) do (",
                "  iscsicli QLoginTarget $ISCSI_TARGET >> %LOG% 2>&1 && goto logged_in",
                "  ping -n 6 127.0.0.1 >nul",
                ")",
                "echo login failed, checking for an already mounted CD >> %LOG%",
                ":logged_in",
                "rem Wait for the CD drive letter, then load HotPE modules.",
                "for /l %%i in (1,1,30) do (",
                "  call :scan_mods && goto load_mods",
                "  ping -n 3 127.0.0.1 >nul",
                ")",
                "echo no HotProgMods found on any drive >> %LOG%",
                "exit /b 0",
                ":load_mods",
                "echo modules at %MODDIR% >> %LOG%",
                "set LOADER=",
                "for %%p in (\"X:\\Windows\\System32\\HPMLoadCLI.exe\" " +
                    "\"X:\\Program Files\\HPMLoadCLI.exe\" \"X:\\HotPE\\HPMLoadCLI.exe\" " +
                    "\"X:\\HPMLoadCLI.exe\") do if exist %%p set LOADER=%%~p",
                "if not defined LOADER for /f \"delims=\" %%p in " +
                    "('dir /s /b X:\\HPMLoadCLI.exe 2^>nul') do " +
                    "if not defined LOADER set \"LOADER=%%p\"",
                "if defined LOADER (",
                "  echo HPMLoadCLI: %LOADER% >> %LOG%",
                "  \"%LOADER%\" default \"%MODDIR%\" /h /wait /sort >> %LOG% 2>&1",
                "  echo HPMLoadCLI exit !errorlevel! >> %LOG%",
                "  goto done",
                ")",
                "for %%p in (\"X:\\Windows\\System32\\hpm_cli.exe\" " +
                    "\"X:\\Program Files\\hpm_cli.exe\" \"X:\\HotPE\\hpm_cli.exe\" " +
                    "\"X:\\hpm_cli.exe\") do if exist %%p set LOADER=%%~p",
                "if not defined LOADER for /f \"delims=\" %%p in " +
                    "('dir /s /b X:\\hpm_cli.exe 2^>nul') do " +
                    "if not defined LOADER set \"LOADER=%%p\"",
                "if defined LOADER (",
                "  echo hpm_cli: %LOADER% >> %LOG%",
                "  for %%f in (\"%MODDIR%\\*.HPM\") do " +
                    "\"%LOADER%\" -i \"%%f\" --installpath " +
                    "\"X:\\Program Files\\HotProgMods\" >> %LOG% 2>&1",
                "  goto done",
                ")",
                "echo no loader found, starting .HPM files directly >> %LOG%",
                "for %%f in (\"%MODDIR%\\*.HPM\") do (",
                "  start \"\" \"%%f\"",
                "  ping -n 3 127.0.0.1 >nul",
                ")",
                ":done",
                "echo [%date% %time%] done >> %LOG%",
                "copy /y %LOG% \"X:\\Users\\Default\\Desktop\\isodroid-iscsi.log\" >nul 2>&1",
                "exit /b 0",
                ":scan_mods",
                "for %%d in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do " +
                    "if exist %%d:\\HotProgMods\\*.HPM " +
                    "(set MODDIR=%%d:\\HotProgMods& exit /b 0)",
                "for %%d in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do " +
                    "if exist %%d:\\HotPEModule\\*.HPM " +
                    "(set MODDIR=%%d:\\HotPEModule& exit /b 0)",
                "exit /b 1",
                ""
            ).joinToString("\r\n")
        )
        File(www, "unattend.xml").writeText(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n" +
            "<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" " +
            "xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">\r\n" +
            "<settings pass=\"windowsPE\">\r\n" +
            "<component name=\"Microsoft-Windows-Setup\" " +
            "processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" " +
            "language=\"neutral\" versionScope=\"nonSxS\">\r\n" +
            "<RunSynchronous>\r\n" +
            "<RunSynchronousCommand wcm:action=\"add\">\r\n" +
            "<Order>1</Order>\r\n" +
            "<Path>cmd /c start /min X:\\Windows\\System32\\isodroid-iscsi.cmd</Path>\r\n" +
            "<Description>ISOdroid iSCSI auto-connect</Description>\r\n" +
            "</RunSynchronousCommand>\r\n" +
            "</RunSynchronous>\r\n" +
            "</component>\r\n" +
            "</settings>\r\n" +
            "</unattend>\r\n"
        )
        val baseUrl = "http://$ip:${cfg.httpPort}"
        val script = buildScript(
            cfg, baseUrl, entries, peFiles, linuxFiles, patchedBcd, ip, iscsiLuns
        )
        File(www, "autoexec.ipxe").writeText(script)
        File(www, "boot.ipxe").writeText(script)
        return www
    }

    /**
     * Rewrites each PE entry's BCD when its ramdisk path lies outside
     * wimboot's virtual directories, writing the patched copy into
     * [www] as pe<index>-bcd. Returns the indexes that were patched;
     * every other entry keeps serving its original BCD from the ISO.
     */
    private fun patchBcds(
        cfg: PxeConfig,
        entries: List<BootFile>,
        peFiles: Map<Int, Iso9660.PeFiles>,
        www: File
    ): Set<Int> {
        val patched = mutableSetOf<Int>()
        for ((index, pe) in peFiles) {
            val bcd = pe.bcd ?: continue
            if (bcd.length !in 1..MAX_BCD_BYTES) continue
            if (entries.any { it.name == "pe$index-bcd" }) continue
            val file = entryFile(cfg, entries[index]) ?: continue
            try {
                val bytes = ByteArray(bcd.length.toInt())
                RandomAccessFile(file, "r").use { raf ->
                    raf.seek(bcd.offset)
                    raf.readFully(bytes)
                }
                val result = BcdPatch.patch(
                    bytes, setOf("boot.wim", pe.wimName)
                ) ?: continue
                File(www, "pe$index-bcd").writeBytes(result.bytes)
                patched.add(index)
                IsoLog.i(
                    "pxe: ${entries[index].name} BCD patched for wimboot: " +
                        result.changes.joinToString(", ")
                )
            } catch (e: Exception) {
                IsoLog.w("pxe: BCD patch failed for ${entries[index].name} -> ${e.message}")
            }
        }
        return patched
    }

    /**
     * The PE files of every .iso entry, keyed by the entry's index in
     * [entries] (the same index the menu and the wimboot.map use).
     * Entries that are not PE images are simply absent.
     */
    private fun scanPeFiles(
        cfg: PxeConfig,
        entries: List<BootFile>
    ): Map<Int, Iso9660.PeFiles> {
        val found = LinkedHashMap<Int, Iso9660.PeFiles>()
        entries.forEachIndexed { index, entry ->
            if (!entry.name.endsWith(".iso", ignoreCase = true)) return@forEachIndexed
            val file = entryFile(cfg, entry) ?: return@forEachIndexed
            val pe = Iso9660.findPe(file) ?: return@forEachIndexed
            IsoLog.i("pxe: ${entry.name} is a PE image, booting it with wimboot")
            found[index] = pe
        }
        return found
    }

    /**
     * The boot files of every .iso entry that is a recognised Linux
     * image and not already a PE image, keyed like [scanPeFiles].
     */
    private fun scanLinuxFiles(
        cfg: PxeConfig,
        entries: List<BootFile>,
        peIndexes: Set<Int>
    ): Map<Int, Iso9660.LinuxFiles> {
        val found = LinkedHashMap<Int, Iso9660.LinuxFiles>()
        entries.forEachIndexed { index, entry ->
            if (index in peIndexes) return@forEachIndexed
            if (!entry.name.endsWith(".iso", ignoreCase = true)) return@forEachIndexed
            val file = entryFile(cfg, entry) ?: return@forEachIndexed
            val linux = Iso9660.findLinux(file) ?: return@forEachIndexed
            IsoLog.i("pxe: ${entry.name} is a Linux image (${linux.kind}), booting its kernel directly")
            found[index] = linux
        }
        return found
    }

    /**
     * The real file behind a menu entry: the single image of the settings
     * (linked into the served folder by the start script, replacing a
     * same-named import) or the imported file in the private folder.
     */
    private fun entryFile(cfg: PxeConfig, entry: BootFile): File? {
        if (cfg.imagePath.isNotBlank() &&
            entry.name == safeName(cfg.imageName.ifBlank { File(cfg.imagePath).name })
        ) {
            return File(cfg.imagePath).takeIf { it.isFile }
        }
        return File(customDir(), entry.name).takeIf { it.isFile }
    }

    /**
     * The files the phone serves over HTTP. They go into the iPXE menu
     * automatically: a file that is added or replaced on the phone shows up
     * as a new entry, nobody has to write a menu by hand.
     */
    private fun httpEntries(cfg: PxeConfig): List<BootFile> {
        val entries = bootFiles().filter { !it.builtIn }.toMutableList()
        if (cfg.imagePath.isNotBlank()) {
            val name = safeName(cfg.imageName.ifBlank { File(cfg.imagePath).name })
            if (entries.none { it.name == name }) {
                val size = runCatching { File(cfg.imagePath).length() }.getOrDefault(0L)
                entries.add(0, BootFile(name, size, false))
            }
        }
        return entries
    }

    /**
     * Builds the iPXE script: the script of the user with the entries for
     * the files on the phone filled in.
     *
     * The files are booted with sanboot, so the BIOS reads the disk over the
     * network. Their size does not matter and they do not have to fit into
     * the memory of the option ROM.
     */
    private fun buildScript(
        cfg: PxeConfig,
        baseUrl: String,
        entries: List<BootFile>,
        peFiles: Map<Int, Iso9660.PeFiles>,
        linuxFiles: Map<Int, Iso9660.LinuxFiles>,
        patchedBcd: Set<Int> = emptySet(),
        phoneIp: String = "",
        iscsiLuns: Map<Int, Int> = emptyMap()
    ): String {
        var raw = cfg.script.ifBlank { PxeConfig.DEFAULT_SCRIPT }
            .replace(PxeConfig.SERVER_PLACEHOLDER, baseUrl)
        val chinese = raw.contains(PxeConfig.MENU_LANG_ZH)
        // The first file of the phone is the entry that is selected when the
        // menu opens. Without any file the menu starts on the local disk.
        raw = raw.replace(
            PxeConfig.DEFAULT_ITEM_PLACEHOLDER,
            if (entries.isEmpty()) "exit" else "file0"
        )
        if (entries.isEmpty()) {
            return raw
                .replace(PxeConfig.AUTO_FILES_MARKER, "")
                .replace(PxeConfig.AUTO_HANDLERS_MARKER, "")
        }
        // The heading of the section with the files of the phone and the
        // messages of the boot, in the language of the menu.
        val heading = if (chinese) "item --gap -- 手机上的文件" else "item --gap -- Files on the phone"
        val booting = if (chinese) "正在从手机启动 " else "Booting "
        val failed = if (chinese) "启动 " else "Booting "
        val failedTail = if (chinese) " 失败。" else " failed."
        val items = StringBuilder()
        val handlers = StringBuilder()
        entries.forEachIndexed { index, entry ->
            val value = "file$index"
            val marker = when {
                peFiles.containsKey(index) -> " [wimboot]"
                linuxFiles.containsKey(index) -> " [linux]"
                else -> ""
            }
            // bootmgr.exe/bootmgfw.efi are helpers for wimboot, not
            // boot entries.
            if (!entry.name.equals("bootmgr.exe", ignoreCase = true) &&
                !entry.name.equals("bootmgfw.efi", ignoreCase = true)) {
                items.append("item ").append(value).append("        ").append(entry.name)
                .append(marker)
                    .append(" (").append(entry.sizeLabel).append(")").append("\n")
            }
            handlers.append(":").append(value).append("\n")
            handlers.append("echo ").append(booting).append(entry.name)
                .append(if (chinese) "..." else " from the phone...").append("\n")
            // A PE image boots with wimboot: boot.wim is downloaded in one
            // go over HTTP instead of being read sector by sector through
            // the SAN emulation, which crawls over Wi-Fi. The virtual
            // files pe<index>/... are ranges inside the ISO, served from
            // wimboot.map. Any step failing falls through to sanboot.
            val pe = peFiles[index]
            if (pe != null) {
                val fallback = value + "_sanboot"
                // The tool packages of the PE live in the ISO, not in
                // the WIM wimboot downloads. The script hooks the ISO
                // as an iSCSI CD just before booting wimboot (below),
                // so Windows takes it over through the iBFT and the
                // drive is on the desktop already; the echo also
                // carries the manual quick-connect details in case
                // the hook or the takeover fails (a PE without the
                // iSCSI initiator service, UEFI firmware without an
                // ACPI table protocol to describe the drive with).
                // No sleep: the WIM download gives time to read it.
                val lun = iscsiLuns[index]
                if (lun != null && phoneIp.isNotBlank()) {
                    if (chinese) {
                        handlers.append("echo 本镜像将自动挂载为光驱（iSCSI LUN ").append(lun)
                            .append("），进 PE 桌面即可用外置工具；")
                            .append("若没挂上，在 PE 里打开 iSCSI 发起程序快速连接 ")
                            .append(phoneIp)
                            .append("，连接目标 ").append(ISCSI_TARGET)
                            .append("。\n")
                    } else {
                        handlers.append("echo This image is auto-mounted as a CD drive (iSCSI LUN ")
                            .append(lun)
                            .append(") for the external tools; if it is missing in the PE, ")
                            .append("open the iSCSI initiator and quick connect to ")
                            .append(phoneIp)
                            .append(", target ").append(ISCSI_TARGET)
                            .append(".\n")
                    }
                }
                // wimboot extracts a CPIO archive iPXE builds from the
                // initrd arguments: UEFI takes the virtual name from
                // --name, BIOS from the trailing argument. Both are
                // given (the documented redundant form); --name alone
                // leaves BIOS with no CPIO and wimboot dies with
                // "Bad CPIO magic".
                handlers.append("kernel \${base-url}/wimboot || goto ").append(fallback).append("\n")
                if (pe.bcd != null) {
                    // A patched BCD is a plain file in the served
                    // folder; the original is a range inside the ISO.
                    val bcdUrl = if (index in patchedBcd) {
                        "\${base-url}/pe$index-bcd"
                    } else {
                        "\${base-url}/pe$index/BCD"
                    }
                    handlers.append("initrd --name BCD ").append(bcdUrl)
                        .append(" BCD || goto ").append(fallback).append("\n")
                }
                if (pe.bootSdi != null) {
                    handlers.append("initrd --name boot.sdi \${base-url}/pe").append(index)
                        .append("/boot.sdi boot.sdi || goto ").append(fallback).append("\n")
                }
                handlers.append("initrd --name boot.wim \${base-url}/pe").append(index)
                    .append("/boot.wim boot.wim || goto ").append(fallback).append("\n")
                if (lun != null && phoneIp.isNotBlank()) {
                    // Injected into X:\Windows\System32 by wimboot:
                    // unattend.xml launches the auto-connect script
                    // when wpeinit processes it. Optional (|| true
                    // via empty fallback): a failed fetch must not
                    // stop the PE booting.
                    handlers.append("initrd --name isodroid-iscsi.cmd \${base-url}/isodroid-iscsi.cmd")
                        .append(" isodroid-iscsi.cmd ||\n")
                    handlers.append("initrd --name unattend.xml \${base-url}/unattend.xml")
                        .append(" unattend.xml ||\n")
                }
                // A custom PE names its WIM differently (HotPE:
                // kernel.wim) and its BCD points at that name, so the
                // same file is injected under both names.
                if (pe.wimName != "boot.wim") {
                    handlers.append("initrd --name ").append(pe.wimName)
                        .append(" \${base-url}/pe").append(index)
                        .append("/boot.wim ").append(pe.wimName)
                        .append(" || goto ").append(fallback).append("\n")
                }
                // Custom PE images strip the boot manager from the WIM
                // (\Windows\Boot\PXE\bootmgr.exe for BIOS,
                // \Windows\Boot\EFI\bootmgfw.efi for UEFI), and the
                // ISO root bootmgr is a real-mode stub wimboot cannot
                // load. A bootmgr.exe/bootmgfw.efi the user added as a
                // boot file (extracted from a Windows image) is
                // injected for every PE entry, chosen by platform:
                // wimboot on UEFI cannot use bootmgr.exe and vice
                // versa. The BCD .exe paths are rewritten to .efi by
                // wimboot itself on UEFI.
                val hasBiosBootmgr = entries.any {
                    it.name.equals("bootmgr.exe", ignoreCase = true)
                }
                val hasEfiBootmgr = entries.any {
                    it.name.equals("bootmgfw.efi", ignoreCase = true)
                }
                handlers.append("iseq \${platform} efi && goto ")
                    .append(value).append("_efi ||\n")
                if (hasBiosBootmgr) {
                    handlers.append("initrd --name bootmgr.exe \${base-url}/bootmgr.exe bootmgr.exe")
                        .append(" || goto ").append(fallback).append("\n")
                } else {
                    handlers.append("echo ").append(
                        if (chinese) {
                            "提示：未添加 bootmgr.exe，若 WIM 内也没有，PE 将无法启动。" +
                                "请从 Windows 镜像提取 \\Windows\\Boot\\PXE\\bootmgr.exe 添加为启动文件。"
                        } else {
                            "Note: no bootmgr.exe boot file; if the WIM has none either, " +
                                "the PE cannot start. Add \\Windows\\Boot\\PXE\\bootmgr.exe " +
                                "extracted from a Windows image."
                        }
                    ).append("\n")
                }
                handlers.append("goto ").append(value).append("_wimboot\n")
                handlers.append(":").append(value).append("_efi\n")
                if (hasEfiBootmgr) {
                    handlers.append("initrd --name bootmgfw.efi \${base-url}/bootmgfw.efi bootmgfw.efi")
                        .append(" || goto ").append(fallback).append("\n")
                } else {
                    handlers.append("echo ").append(
                        if (chinese) {
                            "提示：UEFI 启动 PE 需要 bootmgfw.efi，当前未添加，" +
                                "若 WIM 内也没有将无法启动。请从 Windows 镜像提取 " +
                                "\\Windows\\Boot\\EFI\\bootmgfw.efi 添加为启动文件，或改用 BIOS/CSM 启动。"
                        } else {
                            "Note: UEFI PE boot needs bootmgfw.efi, which is not added; " +
                                "if the WIM has none either it cannot start. Add " +
                                "\\Windows\\Boot\\EFI\\bootmgfw.efi extracted from a " +
                                "Windows image, or boot via BIOS/CSM."
                        }
                    ).append("\n")
                    handlers.append("sleep 3\n")
                }
                handlers.append(":").append(value).append("_wimboot\n")
                if (lun != null && phoneIp.isNotBlank()) {
                    // Hook the ISO as an iSCSI CD after the downloads,
                    // right before wimboot starts: the connection then
                    // idles as little as possible, and a failed
                    // download falls back to sanboot without a hook.
                    // sanhook describes the drive (iBFT) unless told
                    // not to, which is exactly what lets Windows take
                    // the connection over; never add --no-describe.
                    // The URI is RFC 4173:
                    // iscsi:<server>:<protocol>:<port>:<LUN>:<target>
                    // with the protocol field empty and the LUN in
                    // hexadecimal, hence toString(16). A failed hook
                    // (UEFI firmware that cannot describe SAN devices,
                    // target unreachable) only echoes: wimboot still
                    // boots and the user can quick-connect manually.
                    // The sanunhook first clears a hook left by an
                    // earlier menu choice in the same iPXE session, so
                    // the iBFT cannot keep pointing at the wrong ISO.
                    val uri = "iscsi:$phoneIp::$ISCSI_PORT:" +
                        "${lun.toString(16)}:$ISCSI_TARGET"
                    // keep-san makes iPXE retain/describe the SAN
                    // connection for the OS taking over via iBFT.
                    // Clearing the gateway in the iBFT avoids the
                    // classic Windows iSCSI-boot stall/retry where
                    // the PE tries to reach a same-subnet target via
                    // the router before its network is fully up; all
                    // HTTP downloads are already done at this point.
                    // The initiator IQN matches the Windows PE
                    // default recorded in the iBFT, so the takeover
                    // login is the same initiator identity iPXE used.
                    handlers.append("set keep-san 1\n")
                    handlers.append("set initiator-iqn iqn.1991-05.com.microsoft:minwinpc\n")
                    handlers.append("set netX/gateway 0.0.0.0 ||\n")
                    handlers.append("sanunhook --drive ").append(ISCSI_HOOK_DRIVE)
                        .append(" ||\n")
                    handlers.append("sanhook --drive ").append(ISCSI_HOOK_DRIVE)
                        .append(" ").append(uri)
                        .append(" && echo ")
                        .append(
                            if (chinese) {
                                "iSCSI 已挂载（LUN $lun），进 PE 桌面光驱里有外置工具。"
                            } else {
                                "iSCSI hooked (LUN $lun); the CD drive with the tools " +
                                    "should be on the PE desktop."
                            }
                        )
                        .append(" || echo ")
                        .append(
                            if (chinese) {
                                "iSCSI 自动挂载失败，继续启动 PE；进桌面后手动快速连接 " +
                                    "$phoneIp（目标 $ISCSI_TARGET，LUN $lun）。"
                            } else {
                                "iSCSI auto-mount failed, booting the PE anyway; " +
                                    "quick connect to $phoneIp in the PE " +
                                    "(target $ISCSI_TARGET, LUN $lun)."
                            }
                        )
                        .append("\n")
                }
                handlers.append("boot || goto ").append(fallback).append("\n")
                handlers.append(":").append(fallback).append("\n")
                handlers.append("echo ").append(booting).append(entry.name)
                    .append(if (chinese) "（光盘模式）..." else " as a CD...").append("\n")
            }
            // A Linux image boots its kernel and initrd directly: the
            // sanboot CD vanishes once the kernel takes over, so the
            // installer would not find its own medium. Each family
            // gets the parameter that makes its initrd fetch the rest
            // over HTTP from the phone. Any step failing falls
            // through to sanboot.
            val linux = linuxFiles[index]
            if (linux != null) {
                val fallback = value + "_sanboot"
                val params = when (linux.kind) {
                    // casper downloads the whole ISO into RAM.
                    Iso9660.LinuxKind.CASPER ->
                        "boot=casper netboot=url url=\${base-url}/" + urlEncodeName(entry.name) + " ip=dhcp"
                    Iso9660.LinuxKind.LIVE ->
                        "boot=live fetch=\${base-url}/pe$index/filesystem.squashfs ip=dhcp"
                    Iso9660.LinuxKind.ARCH ->
                        "archisobasedir=arch archiso_http_srv=\${base-url}/pe$index/ ip=dhcp"
                }
                handlers.append("kernel \${base-url}/pe").append(index)
                    .append("/vmlinuz ").append(params)
                    .append(" || goto ").append(fallback).append("\n")
                handlers.append("initrd \${base-url}/pe").append(index)
                    .append("/initrd || goto ").append(fallback).append("\n")
                handlers.append("boot || goto ").append(fallback).append("\n")
                handlers.append(":").append(fallback).append("\n")
                handlers.append("echo ").append(booting).append(entry.name)
                    .append(if (chinese) "（光盘模式）..." else " as a CD...").append("\n")
            }
            // An ISO must be attached as a CD-ROM (drive 0xe0): plain
            // sanboot defaults to drive 0x80, presenting the ISO as a hard
            // disk, and the BIOS then cannot use its El Torito boot entry.
            // A raw image is booted as a hard disk.
            val sanboot = if (entry.name.endsWith(".iso", ignoreCase = true)) {
                "sanboot --no-describe --drive 0xe0"
            } else {
                "sanboot --drive 0x80"
            }
            // sanboot is a BIOS INT 13h mechanism; on UEFI it cannot
            // present an ISO as a CD, so warn instead of failing mute.
            handlers.append("iseq \${platform} efi && echo ").append(
                if (chinese) "提示：UEFI 下光盘模式（sanboot）基本不可用，请用 wimboot/linux 条目或 BIOS/CSM 启动。"
                else "Note: CD mode (sanboot) does not work on UEFI; use a wimboot/linux entry or BIOS/CSM."
            ).append(" ||\n")
            handlers.append(sanboot).append(" \${base-url}/").append(entry.name)
                .append(" || chain \${base-url}/").append(entry.name)
                .append(" || goto ").append(value).append("_failed").append("\n")
            handlers.append(":").append(value).append("_failed").append("\n")
            handlers.append("echo ").append(failed).append(entry.name).append(failedTail).append("\n")
            handlers.append("sleep 5").append("\n")
            handlers.append("shell").append("\n")
        }
        if (raw.contains(PxeConfig.AUTO_FILES_MARKER)) {
            return raw
                .replace(PxeConfig.AUTO_FILES_MARKER, (heading + "\n" + items.toString()).trimEnd())
                .replace(PxeConfig.AUTO_HANDLERS_MARKER, handlers.toString().trimEnd())
        }
        // A script that was written before the markers existed: the entries
        // go into the first menu, the boot commands to the end.
        val lines = raw.lines()
        val choose = lines.indexOfFirst { it.trimStart().startsWith("choose ") }
        val newLines = if (choose >= 0) {
            lines.subList(0, choose) + items.toString().trimEnd().lines() + lines.subList(choose, lines.size)
        } else {
            listOf(heading) + items.toString().trimEnd().lines() +
                listOf("choose --default file0 selected || goto isodroid_continue", ":isodroid_continue") +
                lines
        }
        return newLines.joinToString("\n") + "\n" + handlers
    }

    private fun buildJob(cfg: PxeConfig, www: File, w: Iface): String = buildString {
        appendLine("NATIVE_DIR=${shellQuote(appContext.applicationInfo.nativeLibraryDir)}")
        appendLine("WWW_SRC=${shellQuote(www.absolutePath)}")
        appendLine("IMAGE_PATH=${shellQuote(cfg.imagePath)}")
        appendLine("IMAGE_NAME=${shellQuote(if (cfg.imagePath.isBlank()) "" else safeName(cfg.imageName.ifBlank { File(cfg.imagePath).name }))}")
        // Empty IFACE means "listen on every interface" (no SO_BINDTODEVICE).
        // The advertised IP still comes from the preferred (Wi-Fi) interface.
        // MAC_IFACE and ROUTE_IFACE always name that interface: the MAC is
        // read from sysfs (Android hides it from apps) and the relayed DHCP
        // requests have to leave through the Wi-Fi link, not through the
        // cellular one.
        appendLine("IFACE=${shellQuote(if (cfg.iface.isBlank()) "" else w.name)}")
        appendLine("MAC_IFACE=${shellQuote(w.name)}")
        appendLine("ROUTE_IFACE=${shellQuote(w.name)}")
        appendLine("MAC=${shellQuote(w.mac)}")
        appendLine("IP=${shellQuote(w.ip)}")
        appendLine("HTTP_PORT=${cfg.httpPort}")
        appendLine("ISCSI_PORT=$ISCSI_PORT")
        appendLine("DHCP_MODE=${shellQuote(cfg.mode)}")
        appendLine("BOOT_FILE=${shellQuote(cfg.bootFile)}")
    }

    /** Percent-encodes a file name for a kernel parameter URL. */
    private fun urlEncodeName(name: String): String = buildString {
        for (byte in name.toByteArray(Charsets.UTF_8)) {
            val c = byte.toInt().toChar()
            if (c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c in "._-") {
                append(c)
            } else {
                append('%').append(String.format("%02X", byte.toInt() and 0xff))
            }
        }
    }

    private fun safeName(name: String): String {
        val cleaned = File(name).name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80)
        return cleaned.ifBlank { "image.iso" }
    }
}
