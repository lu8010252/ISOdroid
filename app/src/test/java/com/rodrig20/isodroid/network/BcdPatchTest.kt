package com.rodrig20.isodroid.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** BCD ramdisk-path rewriting against hand-built hive bytes. */
class BcdPatchTest {

    /** Fake BCD: header-sized filler, then UTF-16LE strings. */
    private fun bcd(vararg strings: String): ByteArray {
        val bytes = ByteArray(4096)
        var at = 1024
        for (text in strings) {
            for (c in text) {
                bytes[at] = (c.code and 0xff).toByte()
                bytes[at + 1] = (c.code shr 8).toByte()
                at += 2
            }
            at += 2 // NUL terminator
        }
        return bytes
    }

    private fun utf16(bytes: ByteArray, at: Int, chars: Int): String {
        val sb = StringBuilder()
        for (i in 0 until chars) {
            val c = (bytes[at + i * 2].toInt() and 0xff) or
                ((bytes[at + i * 2 + 1].toInt() and 0xff) shl 8)
            if (c == 0) break
            sb.append(c.toChar())
        }
        return sb.toString()
    }

    @Test
    fun patch_hotpeKernelWimBecomesSourcesBootWim() {
        val original = bcd("\\HotPE\\kernel.wim", "\\boot\\boot.sdi")
        val result = BcdPatch.patch(original, setOf("boot.wim", "kernel.wim"))
        assertTrue(result != null)
        // Same length, so only the string bytes change.
        assertEquals(original.size, result!!.bytes.size)
        assertEquals("\\sources\\boot.wim", utf16(result.bytes, 1024, 17))
        assertEquals(1, result.changes.size)
    }

    @Test
    fun patch_standardPathsAreUntouched() {
        val original = bcd(
            "\\sources\\boot.wim", "\\boot\\boot.sdi",
            "\\windows\\system32\\winload.exe"
        )
        assertNull(BcdPatch.patch(original, setOf("boot.wim")))
    }

    @Test
    fun patch_nonStandardSdiIsRewritten() {
        val original = bcd("\\sources\\boot.wim", "\\HotPE\\boot.sdi")
        val result = BcdPatch.patch(original, setOf("boot.wim"))
        assertTrue(result != null)
        assertEquals(1, result!!.changes.size)
        assertTrue(result.changes[0].contains("boot.sdi"))
    }

    @Test
    fun patch_longerPathShortensWithNulPadding() {
        val original = bcd("\\verylongdirname\\pe.wim")
        val result = BcdPatch.patch(original, setOf("boot.wim"))
        assertTrue(result != null)
        val rewritten = utf16(result!!.bytes, 1024, 24)
        assertTrue(rewritten.endsWith("boot.wim"))
        assertTrue(rewritten.length <= 24)
    }

    @Test
    fun patch_otherWimPathRewrittenToTargetWim() {
        // FirPE-shaped BCD: default entry loads 11PEX64.WIM, second
        // entry 03PE.WIM. Patching for the 03PE menu entry must move
        // the default path onto the injected 03PE WIM (served as
        // boot.wim) and leave the 03PE path alone.
        val original = bcd("\\boot\\11pex64.wim", "\\boot\\03pe.wim", "\\boot\\boot.sdi")
        val result = BcdPatch.patch(original, setOf("boot.wim", "03pe.wim"))
        assertTrue(result != null)
        assertEquals(1, result!!.changes.size)
        assertEquals("\\sources\\boot.wim", utf16(result.bytes, 1024, 17))
        // Second string starts after the first plus its NUL.
        assertEquals("\\boot\\03pe.wim", utf16(result.bytes, 1024 + 18 * 2, 14))
    }

    @Test
    fun patch_forMainWimRewritesSecondaryPath() {
        // The other direction: patching for 11PEX64 keeps its own
        // path and moves the 03PE path onto boot.wim (the same
        // injected file), so no BCD entry points at a missing WIM.
        val original = bcd("\\boot\\11pex64.wim", "\\boot\\03pe.wim")
        val result = BcdPatch.patch(original, setOf("boot.wim", "11pex64.wim"))
        assertTrue(result != null)
        assertEquals(1, result!!.changes.size)
        assertEquals("\\boot\\11pex64.wim", utf16(result.bytes, 1024, 17))
        assertEquals("\\boot\\boot.wim", utf16(result.bytes, 1024 + 18 * 2, 14))
    }

    // ---- BCD default retargeting (FirPE defaults to \grldr) ----

    private val bootmgrGuid = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
    private val grldrGuid = "{11111111-2222-3333-4444-555555555555}"
    private val peGuid = "{12345678-9abc-def0-1122-334455667788}"

    /** GUID in Windows mixed-endian layout, as stored in the BCD. */
    private fun guidBytes(guid: String): ByteArray {
        val hex = guid.trim('{', '}').replace("-", "")
        val raw = ByteArray(16) {
            hex.substring(it * 2, it * 2 + 2).toInt(16).toByte()
        }
        return byteArrayOf(
            raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6],
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
        )
    }

    private fun utf16Bytes(text: String): ByteArray {
        val bytes = ByteArray((text.length + 1) * 2)
        for (i in text.indices) {
            bytes[i * 2] = (text[i].code and 0xff).toByte()
            bytes[i * 2 + 1] = (text[i].code shr 8).toByte()
        }
        return bytes
    }

    /**
     * Minimal BCD hive: {bootmgr} defaulting to [defaultGuid] with
     * a 5s timeout, a grldr entry, and a PE entry whose device
     * element references \boot\11pex64.wim. Returns the hive plus
     * the file positions of the default GUID and timeout data.
     */
    private fun firpeBcd(defaultGuid: String): Triple<ByteArray, Int, Int> {
        val hive = HiveBuilder()
        var defaultAt = -1
        var timeoutAt = -1
        fun element(id: String, data: ByteArray): Int =
            hive.key(id, values = listOf(hive.value(data)))
        val bootmgr = hive.key(
            bootmgrGuid,
            subkeys = listOf(
                hive.key(
                    "Elements",
                    subkeys = listOf(
                        element("23000003", guidBytes(defaultGuid))
                            .also { defaultAt = hive.lastDataAt },
                        element(
                            "25000004",
                            byteArrayOf(5, 0, 0, 0, 0, 0, 0, 0)
                        ).also { timeoutAt = hive.lastDataAt }
                    )
                )
            )
        )
        val grldr = hive.key(
            grldrGuid,
            subkeys = listOf(
                hive.key(
                    "Elements",
                    subkeys = listOf(element("12000002", utf16Bytes("\\grldr")))
                )
            )
        )
        val device = ByteArray(16) + utf16Bytes("\\boot\\11pex64.wim")
        val pe = hive.key(
            peGuid,
            subkeys = listOf(
                hive.key(
                    "Elements",
                    subkeys = listOf(
                        element("11000001", device),
                        element(
                            "12000002",
                            utf16Bytes("\\windows\\system32\\winload.exe")
                        )
                    )
                )
            )
        )
        val root = hive.key(
            "ROOT",
            subkeys = listOf(
                hive.key("Objects", subkeys = listOf(bootmgr, grldr, pe))
            )
        )
        return Triple(hive.finish(root), defaultAt, timeoutAt)
    }

    @Test
    fun patch_grldrDefaultRetargetedToPeEntry() {
        val (original, defaultAt, timeoutAt) = firpeBcd(grldrGuid)
        val result = BcdPatch.patch(original, setOf("boot.wim", "11pex64.wim"))
        assertTrue(result != null)
        assertTrue(result!!.changes.any { it.contains("BCD default") })
        // Default GUID now the PE entry, timeout zeroed.
        assertTrue(
            guidBytes(peGuid).contentEquals(
                result.bytes.copyOfRange(defaultAt, defaultAt + 16)
            )
        )
        assertTrue(
            result.bytes.copyOfRange(timeoutAt, timeoutAt + 8)
                .all { it.toInt() == 0 }
        )
    }

    @Test
    fun patch_peDefaultIsUntouched() {
        val (original, _, _) = firpeBcd(peGuid)
        // Paths standard and default already the PE entry: no patch.
        assertNull(BcdPatch.patch(original, setOf("boot.wim", "11pex64.wim")))
    }

    /** Bottom-up registry hive builder for the tests above. */
    private class HiveBuilder {
        private val bytes = ByteArray(0x1000 + 16384)
        private var next = 0x20

        /** File position of the data cell last allocated by [value]. */
        var lastDataAt = -1
            private set

        init {
            "regf".toByteArray().copyInto(bytes, 0)
            "hbin".toByteArray().copyInto(bytes, 0x1000)
        }

        private fun put32(at: Int, value: Int) {
            for (i in 0 until 4) {
                bytes[at + i] = (value shr (i * 8) and 0xff).toByte()
            }
        }

        private fun alloc(data: ByteArray): Int {
            val offset = next
            val size = (4 + data.size + 7) and 7.inv()
            put32(0x1000 + offset, -size)
            data.copyInto(bytes, 0x1000 + offset + 4)
            next += size
            return offset
        }

        fun value(data: ByteArray): Int {
            val vk = ByteArray(0x14)
            "vk".toByteArray().copyInto(vk, 0)
            if (data.size <= 4) {
                put32Into(vk, 4, data.size or Int.MIN_VALUE)
                data.copyInto(vk, 8)
                lastDataAt = -1
            } else {
                val dataOffset = alloc(data)
                lastDataAt = 0x1000 + dataOffset + 4
                put32Into(vk, 4, data.size)
                put32Into(vk, 8, dataOffset)
            }
            put32Into(vk, 12, 3) // REG_BINARY
            return alloc(vk)
        }

        private fun put32Into(target: ByteArray, at: Int, value: Int) {
            for (i in 0 until 4) {
                target[at + i] = (value shr (i * 8) and 0xff).toByte()
            }
        }

        fun key(
            name: String,
            subkeys: List<Int> = emptyList(),
            values: List<Int> = emptyList()
        ): Int {
            val nk = ByteArray(0x4c + name.length)
            "nk".toByteArray().copyInto(nk, 0)
            nk[2] = 0x20 // compressed (ASCII) name
            put32Into(nk, 0x14, subkeys.size)
            if (subkeys.isEmpty()) {
                put32Into(nk, 0x1c, -1)
            } else {
                val list = ByteArray(4 + subkeys.size * 8)
                "lf".toByteArray().copyInto(list, 0)
                list[2] = (subkeys.size and 0xff).toByte()
                list[3] = (subkeys.size shr 8 and 0xff).toByte()
                subkeys.forEachIndexed { i, offset ->
                    put32Into(list, 4 + i * 8, offset)
                }
                put32Into(nk, 0x1c, alloc(list))
            }
            put32Into(nk, 0x24, values.size)
            if (values.isEmpty()) {
                put32Into(nk, 0x28, -1)
            } else {
                val list = ByteArray(values.size * 4)
                values.forEachIndexed { i, offset ->
                    put32Into(list, i * 4, offset)
                }
                put32Into(nk, 0x28, alloc(list))
            }
            nk[0x48] = (name.length and 0xff).toByte()
            nk[0x49] = (name.length shr 8 and 0xff).toByte()
            name.toByteArray().copyInto(nk, 0x4c)
            return alloc(nk)
        }

        fun finish(root: Int): ByteArray {
            put32(0x24, root)
            return bytes
        }
    }
}
