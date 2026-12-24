package com.rodrig20.isodroid.network

import java.io.File
import java.io.RandomAccessFile

/**
 * Minimal read-only disk-image reader for the .img fast channel: find
 * the PE boot files (boot.wim, BCD, boot.sdi) inside a raw disk image
 * so wimboot can download them over HTTP in one go, instead of the
 * BIOS reading the whole image sector by sector through sanboot.
 *
 * Partition tables: MBR (including extended/logical partitions) and
 * GPT. Filesystems: FAT12/16/32 only, with long file names. NTFS and
 * exFAT partitions are recognised but not read: a full NTFS reader
 * (MFT records, attribute runs, resident/non-resident data) is a much
 * bigger and riskier piece of code, and the PE images this targets
 * (FirPE and friends) keep their boot files on a FAT partition. When
 * the WIM only exists on NTFS the caller keeps the sanboot entry and
 * the log says why.
 *
 * A file can only be served as one HTTP range when its cluster chain
 * is contiguous, so every needed file is checked: a fragmented
 * boot.wim/BCD/boot.sdi makes the whole fast channel fall back to
 * sanboot, with the reason logged. Nothing here writes to the image.
 */
object DiskImage {

    /**
     * Outcome of a scan: [pes], one per boot WIM the fast channel
     * can serve (empty when it cannot be used at all), and a
     * human-readable [reason] for the log when [pes] is empty or a
     * WIM had to be left out (the caller still offers the image
     * through sanboot either way).
     */
    data class Result(val pes: List<Iso9660.PeFiles>, val reason: String?)

    private const val SECTOR = 512L
    private const val MAX_DEPTH = 8
    private const val MAX_FILES = 20000
    private const val MAX_DIR_BYTES = 4L * 1024 * 1024
    private const val MIN_BOOT_WIM = 10L * 1024 * 1024

    /** One file found on a FAT volume, before contiguity is checked. */
    private class FatFile(
        val volume: FatVolume,
        val firstCluster: Long,
        val size: Long
    )

    fun findPe(file: File): Result {
        return try {
            RandomAccessFile(file, "r").use { raf ->
                val fileLength = raf.length()
                if (fileLength < 2 * SECTOR) {
                    return Result(emptyList(), "image too small")
                }
                val partitions = partitionOffsets(raf, fileLength)
                val files = LinkedHashMap<String, FatFile>()
                var sawFat = false
                var sawNtfs = false
                var sawExfat = false
                for (offset in partitions) {
                    val boot = readAt(raf, offset, SECTOR.toInt()) ?: continue
                    val oem = String(boot, 3, 8, Charsets.US_ASCII)
                    when {
                        oem.startsWith("NTFS") -> sawNtfs = true
                        oem.startsWith("EXFAT") -> sawExfat = true
                        else -> {
                            val volume = FatVolume.parse(raf, offset, boot, fileLength)
                                ?: continue
                            sawFat = true
                            // First partition wins on a name clash: the
                            // EFI/boot partition is listed before data.
                            for ((path, fatFile) in volume.scan()) {
                                files.putIfAbsent(path, fatFile)
                            }
                        }
                    }
                }
                if (files.isEmpty()) {
                    return Result(
                        emptyList(),
                        when {
                            sawNtfs -> "boot files are on an NTFS partition, " +
                                "which the fast channel does not read"
                            sawExfat -> "boot files are on an exFAT partition, " +
                                "which the fast channel does not read"
                            sawFat -> "no files found on the FAT partition"
                            else -> "no FAT partition found"
                        }
                    )
                }
                // Same WIM candidates as ISO images: every .wim
                // over 10 MiB except install.wim, the standard name
                // first, then largest first, one fast-channel entry
                // per WIM.
                val standard = listOf("SOURCES/BOOT.WIM", "BOOT.WIM")
                    .firstOrNull { (files[it]?.size ?: 0L) > MIN_BOOT_WIM }
                val candidates = files.entries
                    .filter { (path, fatFile) ->
                        path.endsWith(".WIM") &&
                            path.substringAfterLast('/') != "INSTALL.WIM" &&
                            !Iso9660.isLegacyPeWim(path) &&
                            fatFile.size > MIN_BOOT_WIM
                    }
                    .map { it.key }
                    .sortedWith(
                        compareBy<String> { if (it == standard) 0 else 1 }
                            .thenByDescending { files.getValue(it).size }
                            .thenBy { it }
                    )
                if (candidates.isEmpty()) {
                    return Result(
                        emptyList(),
                        if (sawNtfs) {
                            "no boot.wim on the FAT partition " +
                                "(it may be on the NTFS partition)"
                        } else {
                            "no boot.wim larger than 10 MiB on the FAT partition"
                        }
                    )
                }
                val bcdPath = listOf("BOOT/BCD", "EFI/MICROSOFT/BOOT/BCD", "EFI/BOOT/BCD")
                    .firstOrNull { files.containsKey(it) }
                val sdiPath = "BOOT/BOOT.SDI".takeIf { files.containsKey(it) }
                // BCD/boot.sdi must be one contiguous run of
                // clusters; a single HTTP range cannot serve a
                // fragmented file. A fragmented WIM only loses its
                // own entry, the other WIMs still boot fast.
                fun extentOf(path: String): Iso9660.Extent? =
                    files.getValue(path).let { it.volume.contiguousExtent(it) }
                val bcd = bcdPath?.let {
                    extentOf(it) ?: return Result(
                        emptyList(), "$it is fragmented on the FAT partition"
                    )
                }
                val bootSdi = sdiPath?.let {
                    extentOf(it) ?: return Result(
                        emptyList(), "$it is fragmented on the FAT partition"
                    )
                }
                val pes = ArrayList<Iso9660.PeFiles>()
                val skipped = ArrayList<String>()
                files.keys
                    .filter { it.endsWith(".WIM") && Iso9660.isLegacyPeWim(it) }
                    .forEach {
                        skipped.add(
                            "skipping ${it.substringAfterLast('/')}, " +
                                "pre-Vista PE cannot wimboot (no winload.exe)"
                        )
                    }
                for (wimPath in candidates) {
                    val bootWim = extentOf(wimPath)
                    if (bootWim == null) {
                        skipped.add("$wimPath is fragmented on the FAT partition")
                        continue
                    }
                    pes.add(
                        Iso9660.PeFiles(
                            bootWim = bootWim,
                            bcd = bcd,
                            bootSdi = bootSdi,
                            wimName = wimPath.substringAfterLast('/').lowercase(),
                            wimPath = wimPath
                        )
                    )
                }
                Result(
                    pes,
                    skipped.takeIf { it.isNotEmpty() }?.joinToString("; ")
                )
            }
        } catch (e: Exception) {
            Result(emptyList(), "cannot read image: ${e.message}")
        }
    }

    /**
     * Byte offsets where partitions start, from the MBR or GPT table.
     * Offset 0 is always included last, for a superfloppy image with
     * no partition table at all (its boot sector is the FAT BPB); the
     * BPB validation rejects it when it is really an MBR.
     */
    private fun partitionOffsets(raf: RandomAccessFile, fileLength: Long): List<Long> {
        val offsets = LinkedHashSet<Long>()
        val mbr = readAt(raf, 0, SECTOR.toInt()) ?: return listOf(0L)
        if ((mbr[510].toInt() and 0xff) == 0x55 && (mbr[511].toInt() and 0xff) == 0xaa) {
            var protective = false
            for (i in 0 until 4) {
                val at = 446 + i * 16
                val type = mbr[at + 4].toInt() and 0xff
                val lba = u32le(mbr, at + 8)
                val sectors = u32le(mbr, at + 12)
                if (type == 0 || lba == 0L || sectors == 0L) continue
                when (type) {
                    0xee -> protective = true
                    0x05, 0x0f -> addLogicalPartitions(raf, lba, fileLength, offsets)
                    else -> {
                        val offset = lba * SECTOR
                        if (offset in SECTOR until fileLength) offsets.add(offset)
                    }
                }
            }
            if (protective) {
                // GPT header at LBA 1 (512-byte sectors; 4096-byte
                // sector images put it at 4096).
                for (sectorSize in listOf(SECTOR, 4096L)) {
                    val header = readAt(raf, sectorSize, SECTOR.toInt()) ?: continue
                    if (String(header, 0, 8, Charsets.US_ASCII) != "EFI PART") continue
                    val entryLba = u64le(header, 72)
                    val entryCount = u32le(header, 80)
                    val entrySize = u32le(header, 84)
                    if (entryLba <= 0 || entryCount !in 1..256 || entrySize !in 128..1024) {
                        continue
                    }
                    var index = 0L
                    while (index < entryCount) {
                        val entry = readAt(
                            raf,
                            entryLba * sectorSize + index * entrySize,
                            128
                        ) ?: break
                        index++
                        // An all-zero type GUID is an unused entry.
                        if (entry.all { it == 0.toByte() }) continue
                        val firstLba = u64le(entry, 32)
                        val lastLba = u64le(entry, 40)
                        if (firstLba <= 0 || lastLba < firstLba) continue
                        val offset = firstLba * sectorSize
                        if (offset in SECTOR until fileLength) offsets.add(offset)
                    }
                    break
                }
            }
        }
        offsets.add(0L)
        return offsets.toList()
    }

    /** Logical partitions of an extended partition, via its EBR chain. */
    private fun addLogicalPartitions(
        raf: RandomAccessFile,
        extendedLba: Long,
        fileLength: Long,
        offsets: MutableSet<Long>
    ) {
        var ebrLba = extendedLba
        var guard = 0
        while (guard++ < 64) {
            val ebr = readAt(raf, ebrLba * SECTOR, SECTOR.toInt()) ?: return
            if ((ebr[510].toInt() and 0xff) != 0x55 ||
                (ebr[511].toInt() and 0xff) != 0xaa
            ) return
            val logicalType = ebr[446 + 4].toInt() and 0xff
            val logicalLba = u32le(ebr, 446 + 8)
            if (logicalType != 0 && logicalLba > 0) {
                val offset = (ebrLba + logicalLba) * SECTOR
                if (offset in SECTOR until fileLength) offsets.add(offset)
            }
            // Second entry points at the next EBR, relative to the
            // start of the extended partition.
            val nextType = ebr[446 + 16 + 4].toInt() and 0xff
            val nextLba = u32le(ebr, 446 + 16 + 8)
            if ((nextType != 0x05 && nextType != 0x0f) || nextLba == 0L) return
            ebrLba = extendedLba + nextLba
        }
    }

    /**
     * One FAT12/16/32 volume inside the image. Directory traversal
     * collects every file as "DIR/NAME" (uppercase) to its first
     * cluster and size; [contiguousExtent] then proves a file is one
     * run of clusters before it may be served as an HTTP range.
     */
    private class FatVolume(
        private val raf: RandomAccessFile,
        private val bytesPerSector: Long,
        private val sectorsPerCluster: Long,
        private val fatStart: Long, // byte offset of the first FAT
        private val dataStart: Long, // byte offset of cluster 2
        private val clusterCount: Long,
        private val fatBits: Int,
        private val rootCluster: Long, // FAT32 only
        private val rootDirOffset: Long, // FAT12/16 only
        private val rootDirBytes: Long, // FAT12/16 only
        private val fileLength: Long
    ) {
        private val clusterBytes: Long = bytesPerSector * sectorsPerCluster

        // One cached FAT sector: chains are walked cluster by
        // cluster and consecutive entries usually share a sector.
        private var cachedFatSector = -1L
        private var cachedFatBytes: ByteArray? = null

        companion object {
            /** Parses and validates a FAT BPB, or null when it is not one. */
            fun parse(
                raf: RandomAccessFile,
                partitionOffset: Long,
                boot: ByteArray,
                fileLength: Long
            ): FatVolume? {
                // A FAT boot sector starts with a jump instruction.
                val jump = boot[0].toInt() and 0xff
                if (jump != 0xeb && jump != 0xe9) return null
                if ((boot[510].toInt() and 0xff) != 0x55 ||
                    (boot[511].toInt() and 0xff) != 0xaa
                ) return null
                val bytesPerSector = u16le(boot, 11).toLong()
                if (bytesPerSector !in listOf(512L, 1024L, 2048L, 4096L)) return null
                val sectorsPerCluster = boot[13].toLong() and 0xff
                if (sectorsPerCluster == 0L || sectorsPerCluster > 128 ||
                    sectorsPerCluster and (sectorsPerCluster - 1) != 0L
                ) return null
                val reserved = u16le(boot, 14).toLong()
                val fatCount = boot[16].toLong() and 0xff
                val rootEntries = u16le(boot, 17).toLong()
                val total16 = u16le(boot, 19).toLong()
                val fatSize16 = u16le(boot, 22).toLong()
                val total32 = u32le(boot, 32)
                val fatSize32 = u32le(boot, 36)
                val total = if (total16 > 0) total16 else total32
                val fatSize = if (fatSize16 > 0) fatSize16 else fatSize32
                if (reserved == 0L || fatCount !in 1..2 || total == 0L || fatSize == 0L) {
                    return null
                }
                // The volume must fit inside the image (a truncated
                // or misread table must not send reads past the end).
                if (partitionOffset + total * bytesPerSector > fileLength + bytesPerSector) {
                    return null
                }
                val rootDirSectors =
                    (rootEntries * 32 + bytesPerSector - 1) / bytesPerSector
                val dataSectors = total - reserved - fatCount * fatSize - rootDirSectors
                if (dataSectors <= 0) return null
                val clusterCount = dataSectors / sectorsPerCluster
                if (clusterCount < 1) return null
                // The FAT type is defined by the cluster count alone.
                val fatBits = when {
                    clusterCount < 4085 -> 12
                    clusterCount < 65525 -> 16
                    else -> 32
                }
                val rootCluster = if (fatBits == 32) u32le(boot, 44) else 0L
                if (fatBits == 32 && rootCluster < 2) return null
                return FatVolume(
                    raf = raf,
                    bytesPerSector = bytesPerSector,
                    sectorsPerCluster = sectorsPerCluster,
                    fatStart = partitionOffset + reserved * bytesPerSector,
                    dataStart = partitionOffset +
                        (reserved + fatCount * fatSize + rootDirSectors) * bytesPerSector,
                    clusterCount = clusterCount,
                    fatBits = fatBits,
                    rootCluster = rootCluster,
                    rootDirOffset = partitionOffset +
                        (reserved + fatCount * fatSize) * bytesPerSector,
                    rootDirBytes = rootEntries * 32,
                    fileLength = fileLength
                )
            }
        }

        /** Every file of the volume as "DIR/NAME" (uppercase). */
        fun scan(): Map<String, FatFile> {
            val files = LinkedHashMap<String, FatFile>()
            val rootBytes = if (fatBits == 32) {
                directoryBytes(rootCluster)
            } else {
                readAt(raf, rootDirOffset, rootDirBytes.toInt())
            } ?: return files
            walk(rootBytes, "", 0, files, HashSet())
            return files
        }

        private fun walk(
            dirBytes: ByteArray,
            prefix: String,
            depth: Int,
            files: MutableMap<String, FatFile>,
            visited: MutableSet<Long>
        ) {
            if (depth > MAX_DEPTH || files.size > MAX_FILES) return
            // Long-name entries precede their short entry in reverse
            // order, numbered from 1; collect them by number.
            val lfnParts = HashMap<Int, String>()
            var at = 0
            while (at + 32 <= dirBytes.size) {
                val first = dirBytes[at].toInt() and 0xff
                if (first == 0x00) return // no further entries
                val attr = dirBytes[at + 11].toInt() and 0xff
                if (first == 0xe5) { // deleted
                    lfnParts.clear()
                    at += 32
                    continue
                }
                if (attr == 0x0f) { // long file name entry
                    val sequence = first and 0x1f
                    if (sequence in 1..20) {
                        lfnParts[sequence] = lfnText(dirBytes, at)
                    }
                    at += 32
                    continue
                }
                val shortName = shortName(dirBytes, at)
                val name = if (lfnParts.isNotEmpty()) {
                    val joined = (1..lfnParts.size)
                        .joinToString("") { lfnParts[it] ?: "" }
                        .trimEnd('\u0000', '\uffff')
                    if (joined.isEmpty()) shortName else joined
                } else {
                    shortName
                }
                lfnParts.clear()
                at += 32
                if (attr and 0x08 != 0) continue // volume label
                if (name.isEmpty() || name == "." || name == "..") continue
                val firstCluster =
                    (u16le(dirBytes, at - 32 + 20).toLong() shl 16) or
                        u16le(dirBytes, at - 32 + 26).toLong()
                val size = u32le(dirBytes, at - 32 + 28)
                val path = if (prefix.isEmpty()) {
                    name.uppercase()
                } else {
                    "$prefix/${name.uppercase()}"
                }
                if (attr and 0x10 != 0) {
                    if (firstCluster < 2 || !visited.add(firstCluster)) continue
                    val subBytes = directoryBytes(firstCluster) ?: continue
                    walk(subBytes, path, depth + 1, files, visited)
                } else {
                    files.putIfAbsent(path, FatFile(this, firstCluster, size))
                }
            }
        }

        /** The text of one long-name entry (13 UTF-16LE characters). */
        private fun lfnText(bytes: ByteArray, at: Int): String {
            val chars = CharArray(13)
            var index = 0
            for (range in listOf(1..10 step 2, 14..25 step 2, 28..31 step 2)) {
                for (offset in range) {
                    chars[index++] = u16le(bytes, at + offset).toChar()
                }
            }
            return String(chars)
        }

        /** The 8.3 name of a short entry, e.g. "BOOT.WIM" or "BCD". */
        private fun shortName(bytes: ByteArray, at: Int): String {
            val nameBytes = bytes.copyOfRange(at, at + 11)
            // 0x05 as first byte stands for a real 0xE5.
            if ((nameBytes[0].toInt() and 0xff) == 0x05) {
                nameBytes[0] = 0xe5.toByte()
            }
            val base = String(nameBytes, 0, 8, Charsets.US_ASCII).trimEnd()
            val ext = String(nameBytes, 8, 3, Charsets.US_ASCII).trimEnd()
            return if (ext.isEmpty()) base else "$base.$ext"
        }

        /**
         * The bytes of a directory cluster chain, capped; null when
         * the chain is broken or absurdly large.
         */
        private fun directoryBytes(firstCluster: Long): ByteArray? {
            val chain = clusterChain(firstCluster, MAX_DIR_BYTES / clusterBytes + 1)
                ?: return null
            if (chain.isEmpty()) return null
            val total = chain.size * clusterBytes
            if (total > MAX_DIR_BYTES + clusterBytes) return null
            val bytes = ByteArray(total.toInt())
            for ((index, cluster) in chain.withIndex()) {
                val offset = clusterOffset(cluster)
                if (offset + clusterBytes > fileLength) return null
                raf.seek(offset)
                raf.readFully(bytes, (index * clusterBytes).toInt(), clusterBytes.toInt())
            }
            return bytes
        }

        /**
         * The extent of [fatFile] when its clusters form one
         * consecutive run, else null (fragmented, truncated or a
         * broken chain): such a file cannot be served as one range.
         */
        fun contiguousExtent(fatFile: FatFile): Iso9660.Extent? {
            if (fatFile.size <= 0 || fatFile.firstCluster < 2) return null
            val needed = (fatFile.size + clusterBytes - 1) / clusterBytes
            var cluster = fatFile.firstCluster
            var count = 1L
            while (count < needed) {
                val next = fatEntry(cluster) ?: return null
                if (next != cluster + 1) return null
                cluster = next
                count++
            }
            if (cluster > clusterCount + 1) return null
            val offset = clusterOffset(fatFile.firstCluster)
            if (offset + fatFile.size > fileLength) return null
            return Iso9660.Extent(offset, fatFile.size)
        }

        private fun clusterOffset(cluster: Long): Long =
            dataStart + (cluster - 2) * clusterBytes

        /**
         * The chain starting at [firstCluster], at most [maxClusters]
         * long; null on a loop, a bad cluster or an overlong chain.
         */
        private fun clusterChain(firstCluster: Long, maxClusters: Long): List<Long>? {
            val chain = ArrayList<Long>()
            val seen = HashSet<Long>()
            var cluster = firstCluster
            while (true) {
                if (cluster < 2 || cluster > clusterCount + 1) return null
                if (!seen.add(cluster)) return null
                chain.add(cluster)
                if (chain.size > maxClusters) return null
                val next = fatEntry(cluster) ?: return null
                if (isEndOfChain(next)) return chain
                cluster = next
            }
        }

        private fun isEndOfChain(value: Long): Boolean = when (fatBits) {
            12 -> value >= 0xff8
            16 -> value >= 0xfff8
            else -> value >= 0x0ffffff8
        }

        /** The FAT entry of [cluster], or null when unreadable. */
        private fun fatEntry(cluster: Long): Long? {
            val byteOffset = when (fatBits) {
                12 -> cluster + cluster / 2
                16 -> cluster * 2
                else -> cluster * 4
            }
            val absolute = fatStart + byteOffset
            val sectorIndex = absolute / bytesPerSector
            val within = (absolute % bytesPerSector).toInt()
            val sector = fatSector(sectorIndex) ?: return null
            fun byteAt(index: Int): Int? {
                // A FAT12 entry can straddle a sector boundary.
                if (index < sector.size) return sector[index].toInt() and 0xff
                val next = fatSector(sectorIndex + 1) ?: return null
                return next[index - sector.size].toInt() and 0xff
            }
            return when (fatBits) {
                12 -> {
                    val low = byteAt(within) ?: return null
                    val high = byteAt(within + 1) ?: return null
                    val value = low or (high shl 8)
                    if (cluster % 2 == 0L) (value and 0xfff).toLong()
                    else (value shr 4).toLong()
                }
                16 -> {
                    val low = byteAt(within) ?: return null
                    val high = byteAt(within + 1) ?: return null
                    (low or (high shl 8)).toLong()
                }
                else -> {
                    if (within + 4 > sector.size) return null
                    u32le(sector, within) and 0x0fffffff
                }
            }
        }

        private fun fatSector(index: Long): ByteArray? {
            if (index == cachedFatSector) return cachedFatBytes
            val bytes = readAt(raf, index * bytesPerSector, bytesPerSector.toInt())
            cachedFatSector = index
            cachedFatBytes = bytes
            return bytes
        }
    }

    private fun readAt(raf: RandomAccessFile, offset: Long, length: Int): ByteArray? {
        if (offset < 0 || length < 0 || offset + length > raf.length()) return null
        val bytes = ByteArray(length)
        raf.seek(offset)
        raf.readFully(bytes)
        return bytes
    }

    private fun u16le(bytes: ByteArray, at: Int): Int =
        (bytes[at].toInt() and 0xff) or ((bytes[at + 1].toInt() and 0xff) shl 8)

    private fun u32le(bytes: ByteArray, at: Int): Long =
        (bytes[at].toLong() and 0xff) or
            ((bytes[at + 1].toLong() and 0xff) shl 8) or
            ((bytes[at + 2].toLong() and 0xff) shl 16) or
            ((bytes[at + 3].toLong() and 0xff) shl 24)

    private fun u64le(bytes: ByteArray, at: Int): Long =
        u32le(bytes, at) or (u32le(bytes, at + 4) shl 32)
}
