package com.rodrig20.isodroid.network

import java.io.File
import java.io.RandomAccessFile

/**
 * Minimal ISO 9660 directory reader, just enough to find the boot
 * files inside an .iso (a Windows PE image for wimboot, a Linux kernel
 * and initrd for direct boot) so they can be served on their own
 * instead of booting the whole ISO as a CD.
 *
 * The Joliet supplementary descriptor is preferred when present: the
 * primary tree truncates names to 8.3 (FILESYSTEM.SQUASHFS does not
 * survive it), while Joliet carries the real names. PE images carry
 * the same names in both trees. No Rock Ridge. Anything unexpected
 * makes the scan return an empty map and the caller falls back to
 * booting the ISO as it is.
 */
object Iso9660 {
    /** Where one file lives inside the ISO: byte offset and length. */
    data class Extent(val offset: Long, val length: Long)

    /** The files wimboot needs from a PE image. BCD/boot.sdi may be absent. */
    data class PeFiles(
        val bootWim: Extent,
        val bcd: Extent?,
        val bootSdi: Extent?,
        /** Original WIM file name, lowercased: boot.wim, or a custom
         *  name like HotPE's kernel.wim that the BCD points at. */
        val wimName: String = "boot.wim"
    )

    /** Which live-boot family a Linux ISO belongs to. */
    enum class LinuxKind { CASPER, LIVE, ARCH }

    /**
     * The files a Linux ISO is booted from directly. [payload] is the
     * root filesystem image the initrd downloads over HTTP
     * (filesystem.squashfs / airootfs.sfs); casper has none, it
     * downloads the whole ISO. [checksum] is Arch's airootfs.sha512.
     */
    data class LinuxFiles(
        val kind: LinuxKind,
        val kernel: Extent,
        val initrd: Extent,
        val payload: Extent?,
        val checksum: Extent?
    )

    private const val SECTOR = 2048L
    private const val PVD_OFFSET = 32768L
    private const val ROOT_RECORD_OFFSET = 156
    private const val MAX_DEPTH = 8
    private const val MAX_DIR_BYTES = 4L * 1024 * 1024
    private const val MIN_BOOT_WIM = 10L * 1024 * 1024
    // Kernel + initrd are downloaded into RAM by iPXE before boot.
    private const val MAX_KERNEL_INITRD = 512L * 1024 * 1024

    /**
     * Every file of the ISO as "DIR/NAME" (uppercase, no ";1" version
     * suffix) to its extent. Empty when the file is not a readable
     * ISO 9660 image.
     */
    fun scan(file: File): Map<String, Extent> = scanAll(file).first

    /**
     * The PE files of the ISO, or null when it does not look like a PE
     * image: no sources/boot.wim (or boot.wim in the root) bigger than
     * 10 MiB, or one of the needed files is split over several extents
     * (a boot.wim over 4 GiB), which a single HTTP range cannot serve.
     */
    fun findPe(file: File): PeFiles? {
        val (files, multiExtent) = scanAll(file)
        if (files.isEmpty()) return null
        // The standard name first; custom PE images rename the WIM
        // (HotPE ships kernel.wim), so any other large .wim counts too,
        // except install.wim, which is not a boot image.
        val wimPath = listOf("SOURCES/BOOT.WIM", "BOOT.WIM")
            .firstOrNull { (files[it]?.length ?: 0L) > MIN_BOOT_WIM }
            ?: files.entries
                .filter { (path, extent) ->
                    path.endsWith(".WIM") &&
                        !path.endsWith("INSTALL.WIM") &&
                        extent.length > MIN_BOOT_WIM
                }
                .maxByOrNull { it.value.length }?.key
            ?: return null
        val bcdPath = listOf("BOOT/BCD", "EFI/MICROSOFT/BOOT/BCD")
            .firstOrNull { files.containsKey(it) }
        val sdiPath = "BOOT/BOOT.SDI".takeIf { files.containsKey(it) }
        val needed = listOfNotNull(wimPath, bcdPath, sdiPath)
        if (needed.any { it in multiExtent }) return null
        return PeFiles(
            bootWim = files.getValue(wimPath),
            bcd = bcdPath?.let { files[it] },
            bootSdi = sdiPath?.let { files[it] },
            wimName = wimPath.substringAfterLast('/').lowercase()
        )
    }

    /**
     * The boot files of a mainstream Linux live/install ISO, or null
     * when it is not one of the recognised families:
     * casper (Ubuntu & co), live-boot (Debian live) and archiso.
     * A needed file split over several extents (over 4 GiB) cannot be
     * served as one HTTP range, so those images fall back to sanboot.
     */
    fun findLinux(file: File): LinuxFiles? {
        val (files, multiExtent) = scanAll(file)
        if (files.isEmpty()) return null
        fun pick(vararg paths: String): Pair<String, Extent>? =
            paths.firstOrNull { files.containsKey(it) }?.let { it to files.getValue(it) }
        fun pickPrefix(dir: String, prefix: String): Pair<String, Extent>? =
            files.entries.firstOrNull {
                it.key.startsWith("$dir/$prefix") && !it.key.removePrefix("$dir/").contains('/')
            }?.let { it.key to it.value }
        fun build(
            kind: LinuxKind,
            kernel: Pair<String, Extent>?,
            initrd: Pair<String, Extent>?,
            payload: Pair<String, Extent>?,
            payloadRequired: Boolean,
            checksum: Pair<String, Extent>? = null
        ): LinuxFiles? {
            if (kernel == null || initrd == null) return null
            if (payloadRequired && payload == null) return null
            val needed = listOfNotNull(kernel, initrd, payload, checksum)
            if (needed.any { it.first in multiExtent }) return null
            if (kernel.second.length <= 0 || initrd.second.length <= 0) return null
            if (kernel.second.length + initrd.second.length > MAX_KERNEL_INITRD) return null
            return LinuxFiles(kind, kernel.second, initrd.second, payload?.second, checksum?.second)
        }
        return build(
            LinuxKind.CASPER,
            pick("CASPER/VMLINUZ", "CASPER/VMLINUZ.EFI"),
            pick("CASPER/INITRD", "CASPER/INITRD.GZ", "CASPER/INITRD.LZ", "CASPER/INITRD.XZ"),
            payload = null, payloadRequired = false
        ) ?: build(
            LinuxKind.LIVE,
            pickPrefix("LIVE", "VMLINUZ"),
            pickPrefix("LIVE", "INITRD"),
            pick("LIVE/FILESYSTEM.SQUASHFS"), payloadRequired = true
        ) ?: build(
            LinuxKind.ARCH,
            pick("ARCH/BOOT/X86_64/VMLINUZ-LINUX"),
            pick("ARCH/BOOT/X86_64/INITRAMFS-LINUX.IMG"),
            pick("ARCH/X86_64/AIROOTFS.SFS"), payloadRequired = true,
            checksum = pick("ARCH/X86_64/AIROOTFS.SHA512")
        )
    }

    /** The file map plus the paths that are split over several extents. */
    private fun scanAll(file: File): Pair<Map<String, Extent>, Set<String>> {
        return try {
            RandomAccessFile(file, "r").use { raf ->
                if (raf.length() < PVD_OFFSET + SECTOR) return emptyMap<String, Extent>() to emptySet()
                // Walk the volume descriptors: the primary one, plus a
                // Joliet supplementary one when the image has it.
                var primary: Record? = null
                var joliet: Record? = null
                var sector = PVD_OFFSET / SECTOR
                while (sector < PVD_OFFSET / SECTOR + 16) {
                    val desc = ByteArray(SECTOR.toInt())
                    raf.seek(sector * SECTOR)
                    raf.readFully(desc)
                    if (String(desc, 1, 5, Charsets.US_ASCII) != "CD001") break
                    when (desc[0].toInt()) {
                        1 -> primary = parseRecord(desc, ROOT_RECORD_OFFSET, jolietNames = false)
                        2 -> {
                            // Joliet escape sequences %/@, %/C, %/E at 88.
                            val esc = String(desc, 88, 3, Charsets.US_ASCII)
                            if (esc == "%/@" || esc == "%/C" || esc == "%/E") {
                                joliet = parseRecord(desc, ROOT_RECORD_OFFSET, jolietNames = true)
                            }
                        }
                        255 -> break
                    }
                    sector++
                }
                val root = joliet ?: primary
                    ?: return emptyMap<String, Extent>() to emptySet()
                val files = LinkedHashMap<String, Extent>()
                val multiExtent = HashSet<String>()
                walk(raf, root, "", 0, files, multiExtent, HashSet(), jolietNames = joliet != null)
                files to multiExtent
            }
        } catch (e: Exception) {
            emptyMap<String, Extent>() to emptySet()
        }
    }

    private data class Record(
        val extentLba: Long,
        val length: Long,
        val isDirectory: Boolean,
        val multiExtent: Boolean,
        val name: String
    )

    /** One directory record at [at] inside [bytes], or null if malformed. */
    private fun parseRecord(bytes: ByteArray, at: Int, jolietNames: Boolean): Record? {
        if (at < 0 || at >= bytes.size) return null
        val recordLength = bytes[at].toInt() and 0xff
        if (recordLength < 34 || at + recordLength > bytes.size) return null
        val nameLength = bytes[at + 32].toInt() and 0xff
        if (33 + nameLength > recordLength) return null
        val flags = bytes[at + 25].toInt() and 0xff
        return Record(
            extentLba = u32le(bytes, at + 2),
            length = u32le(bytes, at + 10),
            isDirectory = flags and 0x02 != 0,
            multiExtent = flags and 0x80 != 0,
            name = if (jolietNames && nameLength > 1) {
                // Joliet names are UCS-2 big-endian; "." and ".." stay
                // the single bytes 0x00 and 0x01.
                String(bytes, at + 33, nameLength, Charsets.UTF_16BE)
            } else {
                String(bytes, at + 33, nameLength, Charsets.US_ASCII)
            }
        )
    }

    private fun u32le(bytes: ByteArray, at: Int): Long =
        (bytes[at].toLong() and 0xff) or
            ((bytes[at + 1].toLong() and 0xff) shl 8) or
            ((bytes[at + 2].toLong() and 0xff) shl 16) or
            ((bytes[at + 3].toLong() and 0xff) shl 24)

    private fun walk(
        raf: RandomAccessFile,
        dir: Record,
        prefix: String,
        depth: Int,
        files: MutableMap<String, Extent>,
        multiExtent: MutableSet<String>,
        visited: MutableSet<Long>,
        jolietNames: Boolean
    ) {
        if (depth > MAX_DEPTH || dir.length <= 0 || dir.length > MAX_DIR_BYTES) return
        if (!visited.add(dir.extentLba)) return
        val bytes = ByteArray(dir.length.toInt())
        raf.seek(dir.extentLba * SECTOR)
        raf.readFully(bytes)
        var at = 0
        while (at < bytes.size) {
            val recordLength = bytes[at].toInt() and 0xff
            if (recordLength == 0) {
                // Records never cross a sector boundary; the rest of the
                // sector is padding.
                at = ((at / SECTOR.toInt()) + 1) * SECTOR.toInt()
                continue
            }
            val record = parseRecord(bytes, at, jolietNames) ?: return
            at += recordLength
            // "." and ".." are the single bytes 0x00 and 0x01.
            if (record.name.length == 1 && record.name[0].code <= 1) continue
            val name = record.name.substringBefore(';').uppercase()
            if (name.isEmpty()) continue
            val path = if (prefix.isEmpty()) name else "$prefix/$name"
            if (record.isDirectory) {
                walk(raf, record, path, depth + 1, files, multiExtent, visited, jolietNames)
            } else {
                if (record.multiExtent) multiExtent.add(path)
                // A later extent of a multi-extent file repeats the name;
                // keep the first, findPe rejects those paths anyway.
                files.putIfAbsent(path, Extent(record.extentLba * SECTOR, record.length))
            }
        }
    }
}
