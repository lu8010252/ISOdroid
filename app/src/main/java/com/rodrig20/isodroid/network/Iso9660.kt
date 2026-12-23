package com.rodrig20.isodroid.network

import java.io.File
import java.io.RandomAccessFile

/**
 * Minimal ISO 9660 directory reader, just enough to find the files of a
 * Windows PE image inside an .iso so they can be served on their own
 * (wimboot) instead of booting the whole ISO as a CD.
 *
 * Only the primary volume descriptor and plain ISO 9660 names are read:
 * no Joliet, no Rock Ridge. PE images carry the plain uppercase names
 * (SOURCES/BOOT.WIM, BOOT/BCD, BOOT/BOOT.SDI), so that is enough.
 * Anything unexpected makes the scan return an empty map and the caller
 * falls back to booting the ISO as it is.
 */
object Iso9660 {
    /** Where one file lives inside the ISO: byte offset and length. */
    data class Extent(val offset: Long, val length: Long)

    /** The files wimboot needs from a PE image. BCD/boot.sdi may be absent. */
    data class PeFiles(val bootWim: Extent, val bcd: Extent?, val bootSdi: Extent?)

    private const val SECTOR = 2048L
    private const val PVD_OFFSET = 32768L
    private const val ROOT_RECORD_OFFSET = 156
    private const val MAX_DEPTH = 8
    private const val MAX_DIR_BYTES = 16L * 1024 * 1024
    private const val MIN_BOOT_WIM = 10L * 1024 * 1024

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
        val wimPath = listOf("SOURCES/BOOT.WIM", "BOOT.WIM")
            .firstOrNull { (files[it]?.length ?: 0L) > MIN_BOOT_WIM }
            ?: return null
        val bcdPath = listOf("BOOT/BCD", "EFI/MICROSOFT/BOOT/BCD")
            .firstOrNull { files.containsKey(it) }
        val sdiPath = "BOOT/BOOT.SDI".takeIf { files.containsKey(it) }
        val needed = listOfNotNull(wimPath, bcdPath, sdiPath)
        if (needed.any { it in multiExtent }) return null
        return PeFiles(
            bootWim = files.getValue(wimPath),
            bcd = bcdPath?.let { files[it] },
            bootSdi = sdiPath?.let { files[it] }
        )
    }

    /** The file map plus the paths that are split over several extents. */
    private fun scanAll(file: File): Pair<Map<String, Extent>, Set<String>> {
        return try {
            RandomAccessFile(file, "r").use { raf ->
                if (raf.length() < PVD_OFFSET + SECTOR) return emptyMap<String, Extent>() to emptySet()
                val pvd = ByteArray(SECTOR.toInt())
                raf.seek(PVD_OFFSET)
                raf.readFully(pvd)
                if (pvd[0].toInt() != 1 || String(pvd, 1, 5, Charsets.US_ASCII) != "CD001") {
                    return emptyMap<String, Extent>() to emptySet()
                }
                val root = parseRecord(pvd, ROOT_RECORD_OFFSET)
                    ?: return emptyMap<String, Extent>() to emptySet()
                val files = LinkedHashMap<String, Extent>()
                val multiExtent = HashSet<String>()
                walk(raf, root, "", 0, files, multiExtent, HashSet())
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
    private fun parseRecord(bytes: ByteArray, at: Int): Record? {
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
            name = String(bytes, at + 33, nameLength, Charsets.US_ASCII)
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
        visited: MutableSet<Long>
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
            val record = parseRecord(bytes, at) ?: return
            at += recordLength
            // "." and ".." are the single bytes 0x00 and 0x01.
            if (record.name.length == 1 && record.name[0].code <= 1) continue
            val name = record.name.substringBefore(';').uppercase()
            if (name.isEmpty()) continue
            val path = if (prefix.isEmpty()) name else "$prefix/$name"
            if (record.isDirectory) {
                walk(raf, record, path, depth + 1, files, multiExtent, visited)
            } else {
                if (record.multiExtent) multiExtent.add(path)
                // A later extent of a multi-extent file repeats the name;
                // keep the first, findPe rejects those paths anyway.
                files.putIfAbsent(path, Extent(record.extentLba * SECTOR, record.length))
            }
        }
    }
}
