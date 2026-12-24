package com.rodrig20.isodroid.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile

/**
 * Disk-image PE scan against hand-built MBR/GPT + FAT32 images.
 *
 * Layout (512-byte sectors): partition at LBA 2048, 69632 sectors,
 * reserved 32, two FATs of 600 sectors, one sector per cluster, so
 * the data area starts 1232 sectors into the partition and holds
 * 68400 clusters (FAT32 by cluster count). Root directory cluster 2,
 * BOOT cluster 3, SOURCES cluster 4, BCD clusters 5..20, boot.sdi
 * from cluster 100, boot.wim from cluster 7000.
 */
class DiskImageTest {

    private val sector = 512L
    private val partitionLba = 2048L
    private val partitionSectors = 69632L
    private val reserved = 32L
    private val fatSectors = 600L
    private val dataStartSector = partitionLba + reserved + 2 * fatSectors
    private val wimLength = 20L * 1024 * 1024
    private val sdiLength = 3L * 1024 * 1024

    private fun clusterOffset(cluster: Long): Long =
        (dataStartSector + cluster - 2) * sector

    private fun put16(bytes: ByteArray, at: Int, value: Int) {
        bytes[at] = value.toByte()
        bytes[at + 1] = (value shr 8).toByte()
    }

    private fun put32(bytes: ByteArray, at: Int, value: Long) {
        for (i in 0..3) bytes[at + i] = (value shr (8 * i)).toByte()
    }

    private fun put64(bytes: ByteArray, at: Int, value: Long) {
        for (i in 0..7) bytes[at + i] = (value shr (8 * i)).toByte()
    }

    /** One 32-byte short directory entry; [rawName] is the 11-byte 8.3 form. */
    private fun dirEntry(rawName: String, attr: Int, cluster: Long, size: Long): ByteArray {
        val bytes = ByteArray(32)
        rawName.padEnd(11).toByteArray(Charsets.US_ASCII).copyInto(bytes, 0)
        bytes[11] = attr.toByte()
        put16(bytes, 20, (cluster shr 16).toInt())
        put16(bytes, 26, (cluster and 0xffff).toInt())
        put32(bytes, 28, size)
        return bytes
    }

    /** One long-file-name entry carrying 13 characters of [text]. */
    private fun lfnEntry(sequence: Int, last: Boolean, text: String): ByteArray {
        val bytes = ByteArray(32)
        bytes[0] = (sequence or if (last) 0x40 else 0).toByte()
        bytes[11] = 0x0f
        val padded = text.padEnd(13, '\u0000')
        var index = 0
        for (range in listOf(1..10 step 2, 14..25 step 2, 28..31 step 2)) {
            for (offset in range) {
                put16(bytes, offset, padded[index++].code)
            }
        }
        return bytes
    }

    private fun dirCluster(vararg entries: ByteArray): ByteArray {
        val bytes = ByteArray(sector.toInt())
        var at = 0
        for (entry in entries) {
            entry.copyInto(bytes, at)
            at += entry.size
        }
        return bytes
    }

    /**
     * A FirPE-shaped image. [fragmentedWim] breaks the boot.wim
     * cluster chain after its first cluster; [gpt] wraps the same
     * partition in a GPT instead of an MBR entry.
     */
    private fun peImg(fragmentedWim: Boolean = false, gpt: Boolean = false): File {
        val file = File.createTempFile("pe", ".img")
        file.deleteOnExit()
        RandomAccessFile(file, "rw").use { raf ->
            raf.setLength((partitionLba + partitionSectors) * sector)
            fun writeAt(offset: Long, bytes: ByteArray) {
                raf.seek(offset)
                raf.write(bytes)
            }
            // Partition table.
            val mbr = ByteArray(sector.toInt())
            if (gpt) {
                mbr[446] = 0x00
                mbr[446 + 4] = 0xee.toByte()
                put32(mbr, 446 + 8, 1)
                put32(mbr, 446 + 12, partitionLba + partitionSectors - 1)
                mbr[510] = 0x55
                mbr[511] = 0xaa.toByte()
                writeAt(0, mbr)
                val header = ByteArray(sector.toInt())
                "EFI PART".toByteArray(Charsets.US_ASCII).copyInto(header, 0)
                put64(header, 72, 2) // partition entries at LBA 2
                put32(header, 80, 128)
                put32(header, 84, 128)
                writeAt(sector, header)
                val entry = ByteArray(128)
                // Microsoft basic data GUID, first bytes are enough
                // for "not an unused entry".
                byteArrayOf(
                    0xa2.toByte(), 0xa0.toByte(), 0xd0.toByte(), 0xeb.toByte()
                ).copyInto(entry, 0)
                put64(entry, 32, partitionLba)
                put64(entry, 40, partitionLba + partitionSectors - 1)
                writeAt(2 * sector, entry)
            } else {
                mbr[446] = 0x80.toByte()
                mbr[446 + 4] = 0x0c // FAT32 LBA
                put32(mbr, 446 + 8, partitionLba)
                put32(mbr, 446 + 12, partitionSectors)
                mbr[510] = 0x55
                mbr[511] = 0xaa.toByte()
                writeAt(0, mbr)
            }
            // FAT32 boot sector.
            val boot = ByteArray(sector.toInt())
            boot[0] = 0xeb.toByte()
            boot[1] = 0x58
            boot[2] = 0x90.toByte()
            "MSDOS5.0".toByteArray(Charsets.US_ASCII).copyInto(boot, 3)
            put16(boot, 11, 512) // bytes per sector
            boot[13] = 1 // sectors per cluster
            put16(boot, 14, reserved.toInt())
            boot[16] = 2 // FATs
            put16(boot, 17, 0) // root entries (FAT32: none)
            boot[21] = 0xf8.toByte()
            put32(boot, 28, partitionLba) // hidden sectors
            put32(boot, 32, partitionSectors)
            put32(boot, 36, fatSectors)
            put32(boot, 44, 2) // root cluster
            boot[510] = 0x55
            boot[511] = 0xaa.toByte()
            writeAt(partitionLba * sector, boot)
            // FAT: chains for the directories and files.
            val fat = ByteArray((fatSectors * sector).toInt())
            fun setFat(cluster: Long, value: Long) =
                put32(fat, (cluster * 4).toInt(), value)
            fun chain(first: Long, clusters: Long) {
                for (i in 0 until clusters - 1) setFat(first + i, first + i + 1)
                setFat(first + clusters - 1, 0x0fffffff)
            }
            setFat(0, 0x0ffffff8)
            setFat(1, 0x0fffffff)
            chain(2, 1) // root
            chain(3, 1) // BOOT
            chain(4, 1) // SOURCES
            chain(5, 16) // BCD, 8192 bytes
            chain(100, sdiLength / sector) // boot.sdi
            if (fragmentedWim) {
                setFat(7000, 20000) // jump away: not one run
                chain(20000, wimLength / sector - 1)
            } else {
                chain(7000, wimLength / sector)
            }
            writeAt((partitionLba + reserved) * sector, fat)
            // Directories.
            writeAt(
                clusterOffset(2),
                dirCluster(
                    dirEntry("BOOT", 0x10, 3, 0),
                    dirEntry("SOURCES", 0x10, 4, 0)
                )
            )
            writeAt(
                clusterOffset(3),
                dirCluster(
                    dirEntry("BCD", 0x20, 5, 8192),
                    dirEntry("BOOT    SDI", 0x20, 100, sdiLength)
                )
            )
            writeAt(
                clusterOffset(4),
                dirCluster(
                    lfnEntry(1, last = true, "boot.wim"),
                    dirEntry("BOOT    WIM", 0x20, 7000, wimLength)
                )
            )
        }
        return file
    }

    @Test
    fun findPe_mbrFat32() {
        val result = DiskImage.findPe(peImg())
        assertEquals(1, result.pes.size)
        assertNull(result.reason)
        assertEquals(clusterOffset(7000), result.pes.firstOrNull()?.bootWim?.offset)
        assertEquals(wimLength, result.pes.firstOrNull()?.bootWim?.length)
        assertEquals(clusterOffset(5), result.pes.firstOrNull()?.bcd?.offset)
        assertEquals(8192L, result.pes.firstOrNull()?.bcd?.length)
        assertEquals(clusterOffset(100), result.pes.firstOrNull()?.bootSdi?.offset)
        assertEquals("boot.wim", result.pes.firstOrNull()?.wimName)
    }

    @Test
    fun findPe_gptFat32() {
        val result = DiskImage.findPe(peImg(gpt = true))
        assertEquals(1, result.pes.size)
        assertEquals(clusterOffset(7000), result.pes.firstOrNull()?.bootWim?.offset)
        assertEquals(clusterOffset(5), result.pes.firstOrNull()?.bcd?.offset)
    }

    @Test
    fun findPe_fragmentedWimFallsBack() {
        val result = DiskImage.findPe(peImg(fragmentedWim = true))
        assertTrue(result.pes.isEmpty())
        assertTrue(result.reason?.contains("fragmented") == true)
    }

    @Test
    fun findPe_ntfsPartitionFallsBack() {
        val file = File.createTempFile("ntfs", ".img")
        file.deleteOnExit()
        RandomAccessFile(file, "rw").use { raf ->
            raf.setLength((partitionLba + 4096) * sector)
            val mbr = ByteArray(sector.toInt())
            mbr[446] = 0x80.toByte()
            mbr[446 + 4] = 0x07 // NTFS
            put32(mbr, 446 + 8, partitionLba)
            put32(mbr, 446 + 12, 4096)
            mbr[510] = 0x55
            mbr[511] = 0xaa.toByte()
            raf.seek(0)
            raf.write(mbr)
            val boot = ByteArray(sector.toInt())
            boot[0] = 0xeb.toByte()
            boot[1] = 0x52
            boot[2] = 0x90.toByte()
            "NTFS    ".toByteArray(Charsets.US_ASCII).copyInto(boot, 3)
            boot[510] = 0x55
            boot[511] = 0xaa.toByte()
            raf.seek(partitionLba * sector)
            raf.write(boot)
        }
        val result = DiskImage.findPe(file)
        assertTrue(result.pes.isEmpty())
        assertTrue(result.reason?.contains("NTFS") == true)
    }

    @Test
    fun findPe_notAnImageFallsBack() {
        val file = File.createTempFile("junk", ".img")
        file.deleteOnExit()
        file.writeBytes(ByteArray(64 * 1024))
        val result = DiskImage.findPe(file)
        assertTrue(result.pes.isEmpty())
        assertNotNull(result.reason)
    }
}
