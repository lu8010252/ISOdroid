package com.rodrig20.isodroid.network

/**
 * Rewrites non-standard ramdisk paths inside a BCD store so wimboot
 * can serve them.
 *
 * wimboot exposes the injected files only in a fixed set of virtual
 * directories (\, \Boot, \Sources, \EFI, \EFI\Boot, \EFI\Microsoft,
 * \EFI\Microsoft\Boot, \Boot\Fonts, \Boot\Resources). A custom PE
 * whose BCD points at e.g. \HotPE\kernel.wim therefore fails in
 * bootmgr with 0xc000000f, because that directory does not exist in
 * the virtual filesystem.
 *
 * The BCD is a registry hive; the ramdisk device element embeds the
 * path as a NUL-terminated UTF-16LE string. Rewriting that string in
 * place is safe when the replacement is no longer than the original:
 * no length field changes, and the hive header checksum covers only
 * the first 508 bytes, never the data cells holding the path (wimboot
 * itself patches ".exe" to ".efi" in the BCD the same way). An
 * equal-length standard path is preferred; a shorter one is written
 * with its NUL terminator and the rest zeroed, which string parsers
 * stop at. Paths already standard are left untouched, so images that
 * boot today keep their original BCD byte for byte.
 */
object BcdPatch {

    /** Directories wimboot's virtual filesystem provides, lowercased. */
    private val VIRTUAL_DIRS = listOf(
        "", "\\boot", "\\sources", "\\efi", "\\efi\\boot",
        "\\efi\\microsoft", "\\efi\\microsoft\\boot",
        "\\boot\\fonts", "\\boot\\resources"
    )

    /** The hive header (with its checksum) is never patched. */
    private const val HEADER_BYTES = 512

    /** A patched copy plus the paths that were rewritten. */
    data class Result(val bytes: ByteArray, val changes: List<String>)

    /**
     * Returns a patched copy of [bcd] when it contains a .wim/.sdi
     * path outside the virtual directories, or null when every such
     * path is already standard (or cannot be shortened into one).
     * [wimNames] are the virtual file names this entry's WIM is
     * injected under (boot.wim plus the original name, e.g.
     * kernel.wim). A .wim path naming any other file is rewritten
     * onto one of these names too: in a multi-WIM image the BCD
     * default may point at a different WIM than the menu entry the
     * user picked, and every BCD entry must load the picked one.
     */
    fun patch(bcd: ByteArray, wimNames: Set<String>): Result? {
        val out = bcd.copyOf()
        val changes = mutableListOf<String>()
        for ((at, text) in utf16Strings(bcd)) {
            val lower = text.lowercase()
            val isWim = lower.endsWith(".wim")
            val isSdi = lower.endsWith(".sdi")
            if (!isWim && !isSdi) continue
            if (!text.startsWith("\\")) continue
            val dir = lower.substringBeforeLast('\\', "")
            val name = lower.substringAfterLast('\\')
            val names = if (isWim) wimNames else setOf("boot.sdi")
            if (dir in VIRTUAL_DIRS && name in names) continue
            val replacement = replacement(text.length, names) ?: continue
            writeUtf16(out, at, replacement, text.length)
            changes.add("$text -> $replacement")
        }
        return if (changes.isEmpty()) null else Result(out, changes)
    }

    /**
     * A standard path for one of [names] that fits in [length]
     * characters, preferring an exact fit so nothing but the string
     * bytes changes.
     */
    private fun replacement(length: Int, names: Set<String>): String? {
        // boot.wim first: it is always injected, so an exact-length
        // tie between it and the original name resolves to it
        // regardless of set iteration order.
        val ordered = names.sortedBy { it != "boot.wim" }
        val candidates = VIRTUAL_DIRS.flatMap { dir ->
            ordered.map { name -> "$dir\\$name" }
        }.filter { it.length <= length }
        return candidates.firstOrNull { it.length == length }
            ?: candidates.maxByOrNull { it.length }
    }

    /** Writes [text] as UTF-16LE at [at], zeroing up to [span] chars. */
    private fun writeUtf16(bytes: ByteArray, at: Int, text: String, span: Int) {
        for (i in 0 until span) {
            val c = if (i < text.length) text[i].code else 0
            bytes[at + i * 2] = (c and 0xff).toByte()
            bytes[at + i * 2 + 1] = (c shr 8).toByte()
        }
    }

    /**
     * Every printable ASCII UTF-16LE string in [bytes] as byte offset
     * to text. Strings inside the hive header are skipped.
     */
    private fun utf16Strings(bytes: ByteArray): List<Pair<Int, String>> {
        val found = mutableListOf<Pair<Int, String>>()
        var i = HEADER_BYTES
        while (i + 1 < bytes.size) {
            if (bytes[i + 1].toInt() == 0 && bytes[i].toInt() in 0x20..0x7e) {
                val start = i
                val sb = StringBuilder()
                while (i + 1 < bytes.size &&
                    bytes[i + 1].toInt() == 0 &&
                    bytes[i].toInt() in 0x20..0x7e
                ) {
                    sb.append(bytes[i].toInt().toChar())
                    i += 2
                }
                if (sb.length >= 4) found.add(start to sb.toString())
            } else {
                i++
            }
        }
        return found
    }
}
