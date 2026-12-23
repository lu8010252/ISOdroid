package com.rodrig20.isodroid.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile

/** ISO 9660 parsing against a hand-built minimal image. */
class Iso9660Test {

    private val sector = 2048

    /** One directory record: extent, length, flags and name. */
    private fun record(lba: Long, length: Long, directory: Boolean, name: ByteArray, multiExtent: Boolean = false): ByteArray {
        val size = 33 + name.size + if (name.size % 2 == 0) 1 else 0
        val bytes = ByteArray(size)
        bytes[0] = size.toByte()
        putBothEndian32(bytes, 2, lba)
        putBothEndian32(bytes, 10, length)
        var flags = if (directory) 0x02 else 0x00
        if (multiExtent) flags = flags or 0x80
        bytes[25] = flags.toByte()
        putBothEndian16(bytes, 28, 1)
        bytes[32] = name.size.toByte()
        name.copyInto(bytes, 33)
        return bytes
    }

    private fun putBothEndian32(bytes: ByteArray, at: Int, value: Long) {
        for (i in 0..3) {
            bytes[at + i] = (value shr (8 * i)).toByte()
            bytes[at + 7 - i] = (value shr (8 * i)).toByte()
        }
    }

    private fun putBothEndian16(bytes: ByteArray, at: Int, value: Int) {
        bytes[at] = value.toByte()
        bytes[at + 1] = (value shr 8).toByte()
        bytes[at + 3] = value.toByte()
        bytes[at + 2] = (value shr 8).toByte()
    }

    private fun dirSector(vararg records: ByteArray): ByteArray {
        val bytes = ByteArray(sector)
        var at = 0
        for (record in records) {
            record.copyInto(bytes, at)
            at += record.size
        }
        return bytes
    }

    /**
     * A PE-shaped ISO: SOURCES/BOOT.WIM;1, BOOT/BCD, BOOT/BOOT.SDI.
     * Layout: sector 16 PVD, 17 root, 18 SOURCES, 19 BOOT, files after.
     */
    private fun peIso(bootWimLength: Long = 20L * 1024 * 1024, multiExtentWim: Boolean = false): File {
        val file = File.createTempFile("pe", ".iso")
        file.deleteOnExit()
        RandomAccessFile(file, "rw").use { raf ->
            raf.setLength(64L * sector + bootWimLength)
            val pvd = ByteArray(sector)
            pvd[0] = 1
            "CD001".toByteArray(Charsets.US_ASCII).copyInto(pvd, 1)
            record(17, sector.toLong(), true, byteArrayOf(0)).copyInto(pvd, 156)
            raf.seek(16L * sector)
            raf.write(pvd)
            raf.seek(17L * sector)
            raf.write(
                dirSector(
                    record(17, sector.toLong(), true, byteArrayOf(0)),
                    record(17, sector.toLong(), true, byteArrayOf(1)),
                    record(18, sector.toLong(), true, "SOURCES".toByteArray()),
                    record(19, sector.toLong(), true, "BOOT".toByteArray())
                )
            )
            raf.seek(18L * sector)
            raf.write(
                dirSector(
                    record(18, sector.toLong(), true, byteArrayOf(0)),
                    record(17, sector.toLong(), true, byteArrayOf(1)),
                    record(100, bootWimLength, false, "BOOT.WIM;1".toByteArray(), multiExtentWim)
                )
            )
            raf.seek(19L * sector)
            raf.write(
                dirSector(
                    record(19, sector.toLong(), true, byteArrayOf(0)),
                    record(17, sector.toLong(), true, byteArrayOf(1)),
                    record(50, 8192, false, "BCD;1".toByteArray()),
                    record(60, 3L * 1024 * 1024, false, "BOOT.SDI;1".toByteArray())
                )
            )
        }
        return file
    }

    @Test
    fun scan_findsFilesWithExtents() {
        val files = Iso9660.scan(peIso())
        assertEquals(Iso9660.Extent(100L * sector, 20L * 1024 * 1024), files["SOURCES/BOOT.WIM"])
        assertEquals(Iso9660.Extent(50L * sector, 8192), files["BOOT/BCD"])
        assertEquals(Iso9660.Extent(60L * sector, 3L * 1024 * 1024), files["BOOT/BOOT.SDI"])
    }

    @Test
    fun findPe_returnsWimBcdAndSdi() {
        val pe = Iso9660.findPe(peIso())
        assertEquals(100L * sector, pe?.bootWim?.offset)
        assertEquals(50L * sector, pe?.bcd?.offset)
        assertEquals(60L * sector, pe?.bootSdi?.offset)
    }

    @Test
    fun findPe_smallBootWimIsNotPe() {
        assertNull(Iso9660.findPe(peIso(bootWimLength = 1024 * 1024)))
    }

    @Test
    fun findPe_multiExtentBootWimFallsBack() {
        assertNull(Iso9660.findPe(peIso(multiExtentWim = true)))
    }

    @Test
    fun scan_notAnIsoIsEmpty() {
        val file = File.createTempFile("notiso", ".iso")
        file.deleteOnExit()
        file.writeBytes(ByteArray(64 * 1024))
        assertTrue(Iso9660.scan(file).isEmpty())
        assertNull(Iso9660.findPe(file))
    }
}
