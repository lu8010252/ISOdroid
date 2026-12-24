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
 * the same names in both trees. No Rock Ridge. Some PE images are
 * UDF-only (HotPE, NewBeePlus: no usable ISO 9660 tree at all), so a
 * minimal read-only UDF scan runs as well and the two maps merge,
 * ISO 9660 winning on conflicts. Anything unexpected makes the scan
 * return an empty map and the caller falls back to booting the ISO
 * as it is.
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
        val wimName: String = "boot.wim",
        /** Full path inside the image, uppercase: BOOT/11PEX64.WIM.
         *  Tells same-named WIMs in different folders apart. */
        val wimPath: String = ""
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
     * image. With several candidate WIMs this is the first of
     * [findPeList]: the standard name, else the largest.
     */
    fun findPe(file: File): PeFiles? = findPeList(file).firstOrNull()

    /**
     * Pre-Vista PE (Win2003/XP kernel) cannot wimboot: it has no
     * winload.exe, bootmgr fails with 0xc000000f (FirPE 03PE on real
     * hardware). Such WIMs get no menu entry at all. Matched on the
     * file name only, so boot.wim / 11PEX64 / kernel.wim are safe.
     */
    fun isLegacyPeWim(name: String): Boolean {
        val n = name.substringAfterLast('/').uppercase()
        return listOf(
            "03PE", "XPPE", "WINPE2003", "03WINPE", "2003PE", "PE2003",
            "WIN2003"
        ).any { it in n }
    }

    /** Legacy PE WIM names in the ISO, for the skip log line. */
    fun legacyWimNames(file: File): List<String> =
        scan(file).keys
            .filter { it.endsWith(".WIM") && isLegacyPeWim(it) }
            .map { it.substringAfterLast('/') }

    /**
     * Every PE boot WIM of the ISO, one [PeFiles] per WIM, so an
     * image carrying several PEs (FirPE: BOOT/11PEX64.WIM plus
     * BOOT/03PE.WIM, sharing one BCD and boot.sdi) gets one wimboot
     * menu entry per WIM instead of only the largest. Candidates are
     * .wim files over 10 MiB except install.wim, which is not a boot
     * image. Order: the standard sources/boot.wim (or root boot.wim)
     * first, then the rest largest first. A WIM split over several
     * extents (over 4 GiB) cannot be served as one HTTP range and is
     * left out; the others still boot. A split BCD/boot.sdi leaves
     * the whole image to sanboot, as before.
     */
    fun findPeList(file: File): List<PeFiles> {
        val (files, multiExtent) = scanAll(file)
        if (files.isEmpty()) return emptyList()
        val bcdPath = listOf("BOOT/BCD", "EFI/MICROSOFT/BOOT/BCD")
            .firstOrNull { files.containsKey(it) }
        val sdiPath = "BOOT/BOOT.SDI".takeIf { files.containsKey(it) }
        if (listOfNotNull(bcdPath, sdiPath).any { it in multiExtent }) {
            return emptyList()
        }
        val standard = listOf("SOURCES/BOOT.WIM", "BOOT.WIM")
            .firstOrNull { (files[it]?.length ?: 0L) > MIN_BOOT_WIM }
        val candidates = files.entries
            .filter { (path, extent) ->
                path.endsWith(".WIM") &&
                    path.substringAfterLast('/') != "INSTALL.WIM" &&
                    !isLegacyPeWim(path) &&
                    extent.length > MIN_BOOT_WIM &&
                    path !in multiExtent
            }
            .map { it.key }
            .sortedWith(
                compareBy<String> { if (it == standard) 0 else 1 }
                    .thenByDescending { files.getValue(it).length }
                    .thenBy { it }
            )
        return candidates.map { wimPath ->
            PeFiles(
                bootWim = files.getValue(wimPath),
                bcd = bcdPath?.let { files[it] },
                bootSdi = sdiPath?.let { files[it] },
                wimName = wimPath.substringAfterLast('/').lowercase(),
                wimPath = wimPath
            )
        }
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

    /**
     * The file map plus the paths that are split over several extents.
     * ISO 9660 and UDF scans merge, ISO 9660 winning on conflicts: a
     * Joliet Linux image keeps its exact names, while a UDF-only PE
     * image is found through UDF alone.
     */
    private fun scanAll(file: File): Pair<Map<String, Extent>, Set<String>> {
        val iso = scanIso9660(file)
        val udf = scanUdf(file)
        if (udf.first.isEmpty()) return iso
        if (iso.first.isEmpty()) return udf
        val files = LinkedHashMap(udf.first)
        files.putAll(iso.first)
        val multi = (udf.second - iso.first.keys) + iso.second
        return files to multi
    }

    private fun scanIso9660(file: File): Pair<Map<String, Extent>, Set<String>> {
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

    // ----------------------------------------------------------------
    // Minimal read-only UDF (ECMA-167), enough to list the files of a
    // UDF 1.02 image: anchor volume descriptor pointer, main volume
    // descriptor sequence, one physical partition, file set, then the
    // directory tree. No VAT, sparing or metadata partitions (UDF
    // 2.50+); those return an empty map and the caller falls back.
    // ----------------------------------------------------------------

    private const val UDF_MAX_FILES = 20000
    private const val UDF_MAX_VDS_BLOCKS = 256

    /** A UDF allocation descriptor resolved to a byte range. */
    private data class UdfExtent(val offset: Long, val length: Long, val recorded: Boolean)

    /** A parsed UDF file entry: its data extents and total size. */
    private class UdfEntry(
        val extents: List<UdfExtent>,
        val infoLength: Long,
        val multiExtent: Boolean,
        val embeddedOffset: Long // >= 0 when the data sits inside the entry
    )

    private fun scanUdf(file: File): Pair<Map<String, Extent>, Set<String>> {
        val empty = emptyMap<String, Extent>() to emptySet<String>()
        return try {
            RandomAccessFile(file, "r").use { raf ->
                val fileLength = raf.length()
                if (fileLength < 257 * SECTOR) return empty
                // Anchor volume descriptor pointer at sector 256; its
                // main volume descriptor sequence extent follows.
                val avdp = readBlock(raf, 256) ?: return empty
                if (u16le(avdp, 0) != 2) return empty
                val vdsLength = u32le(avdp, 16)
                val vdsLocation = u32le(avdp, 20)
                if (vdsLength <= 0 || vdsLength > UDF_MAX_VDS_BLOCKS * SECTOR) return empty

                // Partition number -> starting sector, from partition
                // descriptors; the logical volume descriptor carries
                // the file set location and the partition maps.
                val partitionStarts = HashMap<Int, Long>()
                var fsdBlock = -1L
                var fsdPartRef = -1
                var partitionMap = emptyList<Int>() // partRef index -> partition number
                var block = vdsLocation
                val vdsEnd = vdsLocation + vdsLength / SECTOR
                while (block < vdsEnd) {
                    val desc = readBlock(raf, block) ?: break
                    when (u16le(desc, 0)) {
                        5 -> { // Partition descriptor
                            val number = u16le(desc, 22)
                            partitionStarts[number] = u32le(desc, 188)
                        }
                        6 -> { // Logical volume descriptor
                            if (u32le(desc, 212) != SECTOR) return empty
                            // Logical volume contents use: long_ad of
                            // the file set descriptor sequence.
                            fsdBlock = u32le(desc, 252)
                            fsdPartRef = u16le(desc, 256)
                            val mapLength = u32le(desc, 264).toInt()
                            val mapCount = u32le(desc, 268).toInt()
                            if (mapCount < 0 || mapCount > 16) return empty
                            val maps = ArrayList<Int>()
                            var at = 440
                            repeat(mapCount) {
                                if (at + 6 > desc.size) return empty
                                // Only type 1 (physical) maps; a type 2
                                // map is a VAT/sparing/metadata
                                // partition, which is not read here.
                                if (desc[at].toInt() != 1) return empty
                                maps.add(u16le(desc, at + 4))
                                at += desc[at + 1].toInt() and 0xff
                            }
                            if (mapLength < 0) return empty
                            partitionMap = maps
                        }
                        8 -> break // Terminating descriptor
                    }
                    block++
                }
                if (fsdBlock < 0 || partitionMap.isEmpty()) return empty

                fun partitionStart(partRef: Int): Long? =
                    partitionMap.getOrNull(partRef)?.let { partitionStarts[it] }

                // File set descriptor: root directory ICB at 400.
                val fsdStart = partitionStart(fsdPartRef) ?: return empty
                val fsd = readBlock(raf, fsdStart + fsdBlock) ?: return empty
                if (u16le(fsd, 0) != 256) return empty
                val rootBlock = u32le(fsd, 404)
                val rootPartRef = u16le(fsd, 408)

                val files = LinkedHashMap<String, Extent>()
                val multiExtent = HashSet<String>()
                val visited = HashSet<Long>()
                fun readEntry(partRef: Int, logicalBlock: Long): UdfEntry? {
                    val start = partitionStart(partRef) ?: return null
                    val sector = start + logicalBlock
                    val bytes = readBlock(raf, sector) ?: return null
                    // File entry only; an extended file entry (266,
                    // UDF 2.50) is not read.
                    if (u16le(bytes, 0) != 261) return null
                    val strategy = u16le(bytes, 20)
                    if (strategy != 4 && strategy != 4096) return null
                    val flags = u16le(bytes, 34)
                    val infoLength = u64le(bytes, 56)
                    if (infoLength < 0) return null
                    val eaLength = u32le(bytes, 168).toInt()
                    val adLength = u32le(bytes, 172).toInt()
                    val adStart = 176 + eaLength
                    if (eaLength < 0 || adLength < 0 ||
                        adStart + adLength > bytes.size
                    ) return null
                    if (flags and 0x07 == 3) {
                        // Embedded data, right after the extended
                        // attributes inside this very block.
                        return UdfEntry(
                            emptyList(), infoLength, false,
                            sector * SECTOR + adStart
                        )
                    }
                    val extents = ArrayList<UdfExtent>()
                    var multi = false
                    var at = adStart
                    val adEnd = adStart + adLength
                    while (at < adEnd) {
                        val rawLength: Long
                        val extentSector: Long
                        when (flags and 0x07) {
                            0 -> { // Short allocation descriptor
                                if (at + 8 > adEnd) return null
                                rawLength = u32le(bytes, at)
                                extentSector = start + u32le(bytes, at + 4)
                                at += 8
                            }
                            1 -> { // Long allocation descriptor
                                if (at + 16 > adEnd) return null
                                rawLength = u32le(bytes, at)
                                val ref = u16le(bytes, at + 8)
                                val refStart = partitionStart(ref) ?: return null
                                extentSector = refStart + u32le(bytes, at + 4)
                                at += 16
                            }
                            2 -> { // Extended allocation descriptor
                                if (at + 20 > adEnd) return null
                                rawLength = u32le(bytes, at)
                                val ref = u16le(bytes, at + 16)
                                val refStart = partitionStart(ref) ?: return null
                                extentSector = refStart + u32le(bytes, at + 12)
                                at += 20
                            }
                            else -> return null
                        }
                        val type = (rawLength shr 30).toInt()
                        val length = rawLength and 0x3fffffffL
                        if (length == 0L) continue
                        when (type) {
                            // 0: recorded and allocated. 1/2: holes,
                            // the bytes are not all in the image.
                            0 -> extents.add(UdfExtent(extentSector * SECTOR, length, true))
                            1, 2 -> {
                                extents.add(UdfExtent(extentSector * SECTOR, length, false))
                                multi = true
                            }
                            // 3: the allocation descriptors continue
                            // in another block; not followed, and the
                            // file counts as split either way.
                            else -> multi = true
                        }
                    }
                    if (extents.size > 1) multi = true
                    if (extents.size == 1 && extents[0].length < infoLength) multi = true
                    return UdfEntry(extents, infoLength, multi, -1)
                }

                fun directoryBytes(entry: UdfEntry): ByteArray? {
                    if (entry.infoLength <= 0 || entry.infoLength > MAX_DIR_BYTES) return null
                    if (entry.embeddedOffset >= 0) {
                        if (entry.embeddedOffset + entry.infoLength > fileLength) return null
                        val bytes = ByteArray(entry.infoLength.toInt())
                        raf.seek(entry.embeddedOffset)
                        raf.readFully(bytes)
                        return bytes
                    }
                    val bytes = ByteArray(entry.infoLength.toInt())
                    var filled = 0
                    for (extent in entry.extents) {
                        if (!extent.recorded) return null
                        val take = minOf(extent.length, entry.infoLength - filled)
                        if (take <= 0) break
                        if (extent.offset + take > fileLength) return null
                        raf.seek(extent.offset)
                        raf.readFully(bytes, filled, take.toInt())
                        filled += take.toInt()
                    }
                    return if (filled.toLong() == entry.infoLength) bytes else null
                }

                fun walkUdf(partRef: Int, logicalBlock: Long, prefix: String, depth: Int) {
                    if (depth > MAX_DEPTH || files.size > UDF_MAX_FILES) return
                    val start = partitionStart(partRef) ?: return
                    if (!visited.add(start + logicalBlock)) return
                    val entry = readEntry(partRef, logicalBlock) ?: return
                    val bytes = directoryBytes(entry) ?: return
                    var at = 0
                    while (at + 38 <= bytes.size) {
                        // File identifier descriptor.
                        if (u16le(bytes, at) != 257) return
                        val characteristics = bytes[at + 18].toInt() and 0xff
                        val nameLength = bytes[at + 19].toInt() and 0xff
                        val icbBlock = u32le(bytes, at + 24)
                        val icbPartRef = u16le(bytes, at + 28)
                        val implLength = u16le(bytes, at + 36)
                        val nameAt = at + 38 + implLength
                        val recordLength = (38 + implLength + nameLength + 3) and 3.inv()
                        if (recordLength <= 0 || at + recordLength > bytes.size) return
                        at += recordLength
                        // Parent (..) and deleted entries are skipped.
                        if (characteristics and 0x08 != 0) continue
                        if (characteristics and 0x04 != 0) continue
                        val name = decodeUdfName(bytes, nameAt, nameLength)
                            ?.uppercase() ?: continue
                        if (name.isEmpty() || name == "." || name == "..") continue
                        val path = if (prefix.isEmpty()) name else "$prefix/$name"
                        if (characteristics and 0x02 != 0) {
                            walkUdf(icbPartRef, icbBlock, path, depth + 1)
                        } else {
                            val fileEntry = readEntry(icbPartRef, icbBlock) ?: continue
                            val extent = when {
                                fileEntry.embeddedOffset >= 0 ->
                                    Extent(fileEntry.embeddedOffset, fileEntry.infoLength)
                                fileEntry.extents.isNotEmpty() ->
                                    Extent(fileEntry.extents[0].offset, fileEntry.infoLength)
                                else -> Extent(0, fileEntry.infoLength)
                            }
                            if (fileEntry.multiExtent) multiExtent.add(path)
                            files.putIfAbsent(path, extent)
                        }
                    }
                }
                walkUdf(rootPartRef, rootBlock, "", 0)
                files to multiExtent
            }
        } catch (e: Exception) {
            empty
        }
    }

    private fun readBlock(raf: RandomAccessFile, sector: Long): ByteArray? {
        if (sector < 0 || (sector + 1) * SECTOR > raf.length()) return null
        val bytes = ByteArray(SECTOR.toInt())
        raf.seek(sector * SECTOR)
        raf.readFully(bytes)
        return bytes
    }

    private fun u16le(bytes: ByteArray, at: Int): Int =
        (bytes[at].toInt() and 0xff) or ((bytes[at + 1].toInt() and 0xff) shl 8)

    private fun u64le(bytes: ByteArray, at: Int): Long =
        u32le(bytes, at) or (u32le(bytes, at + 4) shl 32)

    /** UDF d-string: compression ID 8 (8-bit) or 16 (UTF-16BE). */
    private fun decodeUdfName(bytes: ByteArray, at: Int, length: Int): String? {
        if (length <= 0 || at + length > bytes.size) return null
        return when (bytes[at].toInt() and 0xff) {
            8 -> String(bytes, at + 1, length - 1, Charsets.UTF_8)
            16 -> String(bytes, at + 1, length - 1, Charsets.UTF_16BE)
            else -> null
        }
    }
}
