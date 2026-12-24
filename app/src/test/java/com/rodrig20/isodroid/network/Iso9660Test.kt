package com.rodrig20.isodroid.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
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

    /** A Joliet directory record: the name is UCS-2 big-endian. */
    private fun jolietRecord(lba: Long, length: Long, directory: Boolean, name: String): ByteArray =
        record(lba, length, directory, name.toByteArray(Charsets.UTF_16BE))

    /**
     * A Linux-shaped ISO with a Joliet tree (the primary tree would
     * truncate filesystem.squashfs to 8.3). Layout: sector 16 PVD,
     * 17 Joliet SVD, 18 terminator, 19 Joliet root, then the given
     * directories in order, files at the LBAs the caller picks.
     */
    private fun linuxIso(dirs: List<Pair<String, List<Triple<String, Long, Long>>>>): File {
        val file = File.createTempFile("linux", ".iso")
        file.deleteOnExit()
        RandomAccessFile(file, "rw").use { raf ->
            raf.setLength(512L * sector)
            val pvd = ByteArray(sector)
            pvd[0] = 1
            "CD001".toByteArray(Charsets.US_ASCII).copyInto(pvd, 1)
            record(19, sector.toLong(), true, byteArrayOf(0)).copyInto(pvd, 156)
            raf.seek(16L * sector)
            raf.write(pvd)
            val svd = ByteArray(sector)
            svd[0] = 2
            "CD001".toByteArray(Charsets.US_ASCII).copyInto(svd, 1)
            "%/E".toByteArray(Charsets.US_ASCII).copyInto(svd, 88)
            record(19, sector.toLong(), true, byteArrayOf(0)).copyInto(svd, 156)
            raf.seek(17L * sector)
            raf.write(svd)
            val term = ByteArray(sector)
            term[0] = 255.toByte()
            "CD001".toByteArray(Charsets.US_ASCII).copyInto(term, 1)
            raf.seek(18L * sector)
            raf.write(term)
            // Nested paths (arch/boot/x86_64) are flattened by the
            // caller into one directory per level via "a/b" names:
            // each entry is a directory whose parent chain is built
            // from the path segments already declared before it.
            val dirLba = LinkedHashMap<String, Long>()
            dirs.forEachIndexed { i, (path, _) -> dirLba[path] = 20L + i }
            raf.seek(19L * sector)
            raf.write(dirSector(
                record(19, sector.toLong(), true, byteArrayOf(0)),
                record(19, sector.toLong(), true, byteArrayOf(1)),
                *dirs.filter { !it.first.contains('/') }
                    .map { jolietRecord(dirLba.getValue(it.first), sector.toLong(), true, it.first) }
                    .toTypedArray()
            ))
            for ((path, files) in dirs) {
                val lba = dirLba.getValue(path)
                val children = dirs.filter {
                    it.first.startsWith("$path/") &&
                        !it.first.removePrefix("$path/").contains('/')
                }
                raf.seek(lba * sector)
                raf.write(dirSector(
                    record(lba, sector.toLong(), true, byteArrayOf(0)),
                    record(19, sector.toLong(), true, byteArrayOf(1)),
                    *children.map {
                        jolietRecord(
                            dirLba.getValue(it.first), sector.toLong(), true,
                            it.first.removePrefix("$path/")
                        )
                    }.toTypedArray(),
                    *files.map { (name, fileLba, length) ->
                        jolietRecord(fileLba, length, false, name)
                    }.toTypedArray()
                ))
            }
        }
        return file
    }

    @Test
    fun findLinux_casper() {
        val linux = Iso9660.findLinux(linuxIso(listOf(
            "casper" to listOf(
                Triple("vmlinuz", 100L, 12L * 1024 * 1024),
                Triple("initrd", 200L, 60L * 1024 * 1024)
            )
        )))
        assertNotNull(linux)
        assertEquals(Iso9660.LinuxKind.CASPER, linux?.kind)
        assertEquals(100L * sector, linux?.kernel?.offset)
        assertEquals(200L * sector, linux?.initrd?.offset)
        assertNull(linux?.payload)
    }

    @Test
    fun findLinux_debianLive() {
        val linux = Iso9660.findLinux(linuxIso(listOf(
            "live" to listOf(
                Triple("vmlinuz-6.1.0-21-amd64", 100L, 8L * 1024 * 1024),
                Triple("initrd.img-6.1.0-21-amd64", 200L, 40L * 1024 * 1024),
                Triple("filesystem.squashfs", 300L, 900L * 1024 * 1024)
            )
        )))
        assertEquals(Iso9660.LinuxKind.LIVE, linux?.kind)
        assertEquals(300L * sector, linux?.payload?.offset)
    }

    @Test
    fun findLinux_arch() {
        val linux = Iso9660.findLinux(linuxIso(listOf(
            "arch" to emptyList(),
            "arch/boot" to emptyList(),
            "arch/boot/x86_64" to listOf(
                Triple("vmlinuz-linux", 100L, 12L * 1024 * 1024),
                Triple("initramfs-linux.img", 200L, 30L * 1024 * 1024)
            ),
            "arch/x86_64" to listOf(
                Triple("airootfs.sfs", 300L, 800L * 1024 * 1024),
                Triple("airootfs.sha512", 400L, 128L)
            )
        )))
        assertEquals(Iso9660.LinuxKind.ARCH, linux?.kind)
        assertEquals(300L * sector, linux?.payload?.offset)
        assertEquals(400L * sector, linux?.checksum?.offset)
    }

    @Test
    fun findLinux_peIsoIsNotLinux() {
        assertNull(Iso9660.findLinux(peIso()))
    }


    /**
     * A FirPE-shaped ISO: BOOT/11PEX64.WIM and BOOT/10PEX64.WIM sharing
     * BOOT/BCD and BOOT/BOOT.SDI, plus a larger INSTALL.WIM that is
     * not a boot image. Layout: sector 16 PVD, 17 root, 18 BOOT.
     */
    private fun dualWimIso(multiExtent03: Boolean = false): File {
        val file = File.createTempFile("dualpe", ".iso")
        file.deleteOnExit()
        RandomAccessFile(file, "rw").use { raf ->
            raf.setLength(64L * sector)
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
                    record(18, sector.toLong(), true, "BOOT".toByteArray())
                )
            )
            raf.seek(18L * sector)
            raf.write(
                dirSector(
                    record(18, sector.toLong(), true, byteArrayOf(0)),
                    record(17, sector.toLong(), true, byteArrayOf(1)),
                    record(50, 8192, false, "BCD;1".toByteArray()),
                    record(60, 3L * 1024 * 1024, false, "BOOT.SDI;1".toByteArray()),
                    record(100, 20L * 1024 * 1024, false, "11PEX64.WIM;1".toByteArray()),
                    record(
                        200, 12L * 1024 * 1024, false, "10PEX64.WIM;1".toByteArray(),
                        multiExtent03
                    ),
                    record(300, 30L * 1024 * 1024, false, "INSTALL.WIM;1".toByteArray())
                )
            )
        }
        return file
    }

    @Test
    fun findPeList_dualWimImageGetsEntryPerWim() {
        val pes = Iso9660.findPeList(dualWimIso())
        // Largest first, install.wim excluded despite being biggest.
        assertEquals(listOf("11pex64.wim", "10pex64.wim"), pes.map { it.wimName })
        assertEquals(listOf("BOOT/11PEX64.WIM", "BOOT/10PEX64.WIM"), pes.map { it.wimPath })
        assertEquals(100L * sector, pes[0].bootWim.offset)
        assertEquals(200L * sector, pes[1].bootWim.offset)
        // Both entries share the one BCD and boot.sdi.
        assertEquals(50L * sector, pes[0].bcd?.offset)
        assertEquals(50L * sector, pes[1].bcd?.offset)
        assertEquals(60L * sector, pes[1].bootSdi?.offset)
        // findPe stays the first (largest) WIM.
        assertEquals("11pex64.wim", Iso9660.findPe(dualWimIso())?.wimName)
    }

    @Test
    fun findPeList_splitWimLeftOutOthersStay() {
        val pes = Iso9660.findPeList(dualWimIso(multiExtent03 = true))
        assertEquals(listOf("11pex64.wim"), pes.map { it.wimName })
    }

    // ---------------------------------------------------------------
    // UDF: HotPE/NewBeePlus-shaped image, no ISO 9660 tree at all.
    // Layout: sector 256 AVDP, 257 partition descriptor, 258 logical
    // volume descriptor, 259 terminator; partition starts at sector
    // 300: block 0 file set descriptor, 1 root entry, 2 root data,
    // 3 Boot entry, 4 Boot data, 5 BCD entry, 6 boot.sdi entry,
    // 7 HotPE entry, 8 HotPE data, 9 kernel.wim entry, file data
    // from block 20 (sector 320).
    // ---------------------------------------------------------------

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

    private fun descriptor(tag: Int): ByteArray {
        val bytes = ByteArray(sector)
        put16(bytes, 0, tag)
        return bytes
    }

    /** File entry whose data is one short allocation descriptor. */
    private fun udfEntry(infoLength: Long, dataBlock: Long, directory: Boolean): ByteArray {
        val bytes = descriptor(261)
        put16(bytes, 20, 4) // ICB strategy type
        bytes[27] = if (directory) 4 else 5 // file type in the ICB tag
        put64(bytes, 56, infoLength)
        put32(bytes, 172, 8) // allocation descriptors length
        put32(bytes, 176, infoLength) // short AD: length, then block
        put32(bytes, 180, dataBlock)
        return bytes
    }

    /** File identifier descriptor with an 8-bit d-string name. */
    private fun fid(name: String, icbBlock: Long, directory: Boolean, parent: Boolean = false): ByteArray {
        val nameBytes = byteArrayOf(8) + name.toByteArray(Charsets.UTF_8)
        val size = (38 + nameBytes.size + 3) and 3.inv()
        val bytes = ByteArray(size)
        put16(bytes, 0, 257)
        var characteristics = 0
        if (directory) characteristics = characteristics or 0x02
        if (parent) characteristics = characteristics or 0x08
        bytes[18] = characteristics.toByte()
        bytes[19] = nameBytes.size.toByte()
        put32(bytes, 20, sector.toLong()) // ICB long_ad: length, block, partRef
        put32(bytes, 24, icbBlock)
        put16(bytes, 28, 0)
        nameBytes.copyInto(bytes, 38)
        return bytes
    }

    private fun udfDir(vararg fids: ByteArray): ByteArray {
        val bytes = ByteArray(sector)
        var at = 0
        for (fid in fids) {
            fid.copyInto(bytes, at)
            at += fid.size
        }
        return bytes
    }

    private fun udfPeIso(kernelWimExtents: Int = 1): File {
        val file = File.createTempFile("udfpe", ".iso")
        file.deleteOnExit()
        val wimLength = 20L * 1024 * 1024
        RandomAccessFile(file, "rw").use { raf ->
            raf.setLength(400L * sector + wimLength)
            fun write(sectorNumber: Long, bytes: ByteArray) {
                raf.seek(sectorNumber * sector)
                raf.write(bytes)
            }
            val avdp = descriptor(2)
            put32(avdp, 16, 3L * sector) // main VDS extent: length, location
            put32(avdp, 20, 257)
            write(256, avdp)
            val partition = descriptor(5)
            put16(partition, 22, 0) // partition number
            put32(partition, 188, 300) // starting location
            put32(partition, 192, 100000) // partition length
            write(257, partition)
            val lvd = descriptor(6)
            put32(lvd, 212, sector.toLong()) // logical block size
            put32(lvd, 248, sector.toLong()) // FSD long_ad: length, block, partRef
            put32(lvd, 252, 0)
            put16(lvd, 256, 0)
            put32(lvd, 264, 6) // partition maps length
            put32(lvd, 268, 1) // number of partition maps
            lvd[440] = 1 // type 1 map, length 6, partition number 0
            lvd[441] = 6
            put16(lvd, 444, 0)
            write(258, lvd)
            write(259, descriptor(8))
            val fsd = descriptor(256)
            put32(fsd, 400, sector.toLong()) // root ICB long_ad
            put32(fsd, 404, 1)
            put16(fsd, 408, 0)
            write(300, fsd)
            val rootData = udfDir(
                fid("", 1, directory = true, parent = true),
                fid("Boot", 3, directory = true),
                fid("HotPE", 7, directory = true)
            )
            write(301, udfEntry(rootData.size.toLong(), 2, directory = true))
            write(302, rootData)
            val bootData = udfDir(
                fid("", 1, directory = true, parent = true),
                fid("BCD", 5, directory = false),
                fid("boot.sdi", 6, directory = false)
            )
            write(303, udfEntry(bootData.size.toLong(), 4, directory = true))
            write(304, bootData)
            write(305, udfEntry(8192, 30, directory = false))
            write(306, udfEntry(3L * 1024 * 1024, 40, directory = false))
            val hotpeData = udfDir(
                fid("", 1, directory = true, parent = true),
                fid("kernel.wim", 9, directory = false)
            )
            write(307, udfEntry(hotpeData.size.toLong(), 8, directory = true))
            write(308, hotpeData)
            if (kernelWimExtents == 1) {
                write(309, udfEntry(wimLength, 20, directory = false))
            } else {
                // Two short ADs: a split WIM must fall back.
                val entry = descriptor(261)
                put16(entry, 20, 4)
                entry[27] = 5
                put64(entry, 56, wimLength)
                put32(entry, 172, 16)
                put32(entry, 176, wimLength / 2)
                put32(entry, 180, 20)
                put32(entry, 184, wimLength / 2)
                put32(entry, 188, 6000)
                write(309, entry)
            }
        }
        return file
    }

    @Test
    fun scan_udfOnlyPeImage() {
        val files = Iso9660.scan(udfPeIso())
        assertEquals(Iso9660.Extent(320L * sector, 20L * 1024 * 1024), files["HOTPE/KERNEL.WIM"])
        assertEquals(Iso9660.Extent(330L * sector, 8192), files["BOOT/BCD"])
        assertEquals(Iso9660.Extent(340L * sector, 3L * 1024 * 1024), files["BOOT/BOOT.SDI"])
    }

    @Test
    fun findPe_udfKernelWim() {
        val pe = Iso9660.findPe(udfPeIso())
        assertNotNull(pe)
        assertEquals("kernel.wim", pe?.wimName)
        assertEquals(320L * sector, pe?.bootWim?.offset)
        assertEquals(330L * sector, pe?.bcd?.offset)
        assertEquals(340L * sector, pe?.bootSdi?.offset)
    }

    @Test
    fun findPe_udfSplitWimFallsBack() {
        assertNull(Iso9660.findPe(udfPeIso(kernelWimExtents = 2)))
    }

    @Test
    fun legacyPeWimNames() {
        assertEquals(true, Iso9660.isLegacyPeWim("BOOT/03PE.WIM"))
        assertEquals(true, Iso9660.isLegacyPeWim("xppe.wim"))
        assertEquals(true, Iso9660.isLegacyPeWim("WINPE2003.WIM"))
        assertEquals(false, Iso9660.isLegacyPeWim("BOOT/11PEX64.WIM"))
        assertEquals(false, Iso9660.isLegacyPeWim("sources/boot.wim"))
        assertEquals(false, Iso9660.isLegacyPeWim("kernel.wim"))
        assertEquals(false, Iso9660.isLegacyPeWim("10PEX64.WIM"))
    }
}
