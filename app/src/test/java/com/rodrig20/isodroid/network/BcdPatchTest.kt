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
}
