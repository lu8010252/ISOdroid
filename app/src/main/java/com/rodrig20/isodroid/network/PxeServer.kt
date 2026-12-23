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
import java.net.Inet4Address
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
            "boot.ipxe", "autoexec.ipxe", "wimboot", "wimboot.map", "iscsi.map"
        )

        /** The iSCSI target port; the initiator's quick connect uses it. */
        const val ISCSI_PORT = 3260

        /** The one iSCSI target, one CD-ROM LUN per ISO. */
        const val ISCSI_TARGET = "iqn.2026-12.isodroid:iso"
        /** A BCD store is tens of KiB; anything bigger is not one. */
        private const val MAX_BCD_BYTES = 1024L * 1024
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
        return f.isFile && f.delete()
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
        // takes over with the same target and LUNs.
        if (iscsiIsRunning()) {
            IsoLog.i("pxe start: stopping standalone iSCSI, PXE takes over")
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


    // ---- Standalone iSCSI sharing (no PXE) ----

    /** ISOs that would be shared, in LUN order. */
    fun iscsiIsoNames(cfg: PxeConfig = loadConfig()): List<String> =
        httpEntries(cfg).filter { it.name.endsWith(".iso", ignoreCase = true) }
            .map { it.name }

    /**
     * Starts the iSCSI target alone, SMB-style: no DHCP/TFTP/HTTP, the
     * ISOs of the boot file list as read-only CD drives on port 3260.
     * Refused while PXE runs, because PXE already serves the same
     * target on the same port.
     */
    suspend fun startIscsi(cfg: PxeConfig): String = withContext(Dispatchers.IO) {
        if (isRunning()) {
            return@withContext "Error: iSCSI already runs with PXE"
        }
        val w = address(cfg.iface)
            ?: return@withContext "Error: No network interface found"
        val names = iscsiIsoNames(cfg)
        if (names.isEmpty()) {
            return@withContext "Error: Add an ISO boot file first"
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
            IsoLog.i("iscsi start: -> $result (${names.size} iso lun(s) on ${w.ip})")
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
        File(www, "iscsi.map").writeText(
            names.mapIndexed { lun, name -> "$lun\t$name\n" }.joinToString("")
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
        // Every ISO is also an iSCSI CD-ROM: a PE booted with wimboot
        // only has its WIM, so the external tool packages inside the
        // ISO (HotPE's HotProgMods and friends) are missing from the
        // desktop. Mounting the ISO over iSCSI from inside the PE
        // brings them back. The map tells the daemon which file is
        // which LUN, dense from zero in menu order; like wimboot.map
        // it is written even when empty so a refresh cannot leave a
        // stale ISO mounted.
        val iscsiLuns = LinkedHashMap<Int, Int>()
        entries.forEachIndexed { index, entry ->
            if (entry.name.endsWith(".iso", ignoreCase = true)) {
                iscsiLuns[index] = iscsiLuns.size
            }
        }
        val iscsiTmp = File(www, "iscsi.map.tmp")
        iscsiTmp.writeText(buildString {
            for ((index, lun) in iscsiLuns) {
                append("$lun\t${entries[index].name}\n")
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
                        "LUN $lun=${entries[index].name}"
                    }
            )
        }
        // The script may point at the phone's own HTTP server; resolve the
        // placeholder with the address the daemon is actually bound to.
        val ip = address(cfg.iface)?.ip ?: "127.0.0.1"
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
                // the WIM wimboot downloads. Tell the user how to
                // mount the ISO as a CD drive from inside the PE, and
                // give them a moment to read it before the boot takes
                // the screen over.
                val lun = iscsiLuns[index]
                if (lun != null && phoneIp.isNotBlank()) {
                    if (chinese) {
                        handlers.append("echo 进 PE 后打开 iSCSI 发起程序，快速连接 ")
                            .append(phoneIp)
                            .append("，连接目标 ").append(ISCSI_TARGET)
                            .append("，本镜像是 LUN ").append(lun)
                            .append("，光驱里有外置工具。\n")
                    } else {
                        handlers.append("echo In the PE, open the iSCSI initiator, quick connect to ")
                            .append(phoneIp)
                            .append(", connect target ").append(ISCSI_TARGET)
                            .append(" - this image is LUN ").append(lun)
                            .append(", the CD drive holds the external tools.\n")
                    }
                    handlers.append("sleep 3\n")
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
