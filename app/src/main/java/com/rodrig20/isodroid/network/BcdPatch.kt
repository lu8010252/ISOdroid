package com.rodrig20.isodroid.network

/**
 * Rewrites a BCD store so wimboot can boot the picked PE entry.
 *
 * Two fixes, both in place (no length fields change, and the hive
 * header checksum covers only the first 508 bytes, never the data
 * cells patched here; wimboot itself patches ".exe" to ".efi" in
 * the BCD the same way):
 *
 * 1. Ramdisk paths. wimboot exposes the injected files only in a
 *    fixed set of virtual directories (\, \Boot, \Sources, \EFI,
 *    \EFI\Boot, \EFI\Microsoft, \EFI\Microsoft\Boot, \Boot\Fonts,
 *    \Boot\Resources). A custom PE whose BCD points at e.g.
 *    \HotPE\kernel.wim therefore fails in bootmgr with 0xc000000f,
 *    because that directory does not exist in the virtual
 *    filesystem. The path is a NUL-terminated UTF-16LE string
 *    inside the ramdisk device element; an equal-length standard
 *    path is preferred, a shorter one is written with its NUL
 *    terminator and the rest zeroed, which string parsers stop at.
 *
 * 2. Default entry. Some images (FirPE) make the BCD default a
 *    GRUB4DOS entry (\grldr) that chain-loads the PE menu. Only
 *    the WIM/BCD/boot.sdi/bootmgr are injected, so bootmgr fails
 *    loading \grldr with 0xc000000f. When the {bootmgr} default
 *    element (0x23000003) does not point at a ramdisk PE entry,
 *    it is retargeted (the element holds a 38-character GUID
 *    string, REG_SZ, rewritten in place) to the entry whose
 *    device element references this menu entry's WIM, and the
 *    timeout element (0x25000004) is zeroed so bootmgr loads it
 *    directly instead of showing a menu whose other entries
 *    cannot load. Injecting grldr instead would chain into its
 *    own menu files, which are not injected either.
 *
 * Images whose paths are standard and whose default already is a
 * PE entry keep their original BCD byte for byte.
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

    /** First hbin starts here; cell offsets are relative to it. */
    private const val HBIN_BASE = 0x1000

    /** {bootmgr} object GUID, lowercased. */
    private const val BOOTMGR_GUID = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"

    /** A patched copy plus the changes that were made. */
    data class Result(val bytes: ByteArray, val changes: List<String>)

    /**
     * Returns a patched copy of [bcd], or null when nothing needs
     * changing. [wimNames] are the virtual file names this entry's
     * WIM is injected under (boot.wim plus the original name, e.g.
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
        // After the path rewrites, so PE entries are recognised by
        // the WIM names they will actually load.
        retargetDefault(out, wimNames)?.let { changes.add(it) }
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
    private fun utf16Strings(bytes: ByteArray): List<Pair<Int, String>> =
        utf16Strings(bytes, HEADER_BYTES, bytes.size)

    private fun utf16Strings(
        bytes: ByteArray, from: Int, until: Int
    ): List<Pair<Int, String>> {
        val found = mutableListOf<Pair<Int, String>>()
        var i = from
        while (i + 1 < until) {
            if (bytes[i + 1].toInt() == 0 && bytes[i].toInt() in 0x20..0x7e) {
                val start = i
                val sb = StringBuilder()
                while (i + 1 < until &&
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

    // ---- BCD hive: retarget the {bootmgr} default entry ----

    /**
     * If the BCD default entry is not a ramdisk PE entry loading
     * one of [wimNames] (FirPE defaults to \grldr), rewrites the
     * default GUID in place to the best PE entry and zeroes the
     * boot timeout. Returns a description, or null when the
     * default already is a PE entry or the hive cannot be parsed
     * (the path rewrites still apply then).
     */
    private fun retargetDefault(bcd: ByteArray, wimNames: Set<String>): String? {
        return try {
            val hive = Hive(bcd)
            val objects = hive.child(hive.root(), "Objects") ?: return null
            var bootmgr: Int? = null
            // GUID (lowercased) to score: an entry referencing the
            // WIM's original name beats one rewritten to boot.wim,
            // which is how the picked entry is told apart from the
            // other WIMs of a multi-WIM image.
            val peEntries = mutableMapOf<String, Int>()
            for (obj in hive.subkeys(objects)) {
                val guid = hive.keyName(obj).lowercase()
                if (guid == BOOTMGR_GUID) {
                    bootmgr = obj
                    continue
                }
                val score = peScore(hive, obj, wimNames)
                if (score > 0) peEntries[guid] = score
            }
            val mgr = bootmgr ?: return null
            if (peEntries.isEmpty()) return null
            val target = peEntries.maxByOrNull { it.value }!!.key
            val elements = hive.child(mgr, "Elements") ?: return null

            // Object elements (23000003) and object lists
            // (24000001) store GUIDs as UTF-16 strings
            // ("{xxxxxxxx-...}", 38 chars), NOT as 16 binary
            // bytes. Writing binary GUID bytes here corrupts the
            // element and bootmgr reports 0xc000000d.
            var changed: String? = null
            val defaultEl = hive.child(elements, "23000003")
            val defaultData = defaultEl?.let { hive.firstValue(it) }
            if (defaultData != null) {
                val current = guidString(bcd, defaultData)
                    ?: return null
                if (current in peEntries) return null
                writeUtf16(bcd, defaultData.first, target, 38)
                changed = "BCD default $current -> $target"
            }
            // Put the PE entry first in the display order too, so
            // the menu bootmgr builds starts from a loadable entry
            // even if it ignores the default element.
            val orderEl = hive.child(elements, "24000001")
            val orderData = orderEl?.let { hive.firstValue(it) }
            if (orderData != null) {
                val first = guidString(bcd, orderData)
                if (first != null && first != target) {
                    writeUtf16(bcd, orderData.first, target, 38)
                    changed = (changed?.plus(", ") ?: "") +
                        "BCD display order $first -> $target"
                }
            }
            if (changed == null) return null
            // Boot the retargeted entry directly; the menu's other
            // entries (grldr) cannot load from the injected files.
            val timeoutEl = hive.child(elements, "25000004")
            val timeoutData = timeoutEl?.let { hive.firstValue(it) }
            if (timeoutData != null && timeoutData.second >= 4) {
                for (i in 0 until minOf(timeoutData.second, 8)) {
                    bcd[timeoutData.first + i] = 0
                }
            }
            changed
        } catch (e: Exception) {
            null
        }
    }

    /**
     * How well object [obj] matches this entry's WIM: 2 when an
     * element references the WIM's original name, 1 for boot.wim,
     * 0 when no element references a .wim in [wimNames] at all
     * (the grldr entry, a partition entry, ...).
     */
    private fun peScore(hive: Hive, obj: Int, wimNames: Set<String>): Int {
        val elements = hive.child(obj, "Elements") ?: return 0
        val ids = mutableSetOf<String>()
        var best = 0
        for (el in hive.subkeys(elements)) {
            ids.add(hive.keyName(el).lowercase())
            for ((at, size) in hive.values(el)) {
                for ((_, text) in utf16Strings(hive.bytes, at, at + size)) {
                    val lower = text.lowercase()
                    if (!lower.endsWith(".wim")) continue
                    val name = lower.substringAfterLast('\\')
                    if (name !in wimNames) continue
                    best = maxOf(best, if (name == "boot.wim") 1 else 2)
                }
            }
        }
        if (best == 0) return 0
        // A loadable osloader entry needs at least device and
        // path; an object that merely mentions the WIM (e.g. a
        // ramdisk-options or resume object) must not be picked.
        if ("11000001" !in ids || "12000002" !in ids) return 0
        var score = best * 10
        if ("21000001" in ids) score += 2
        if ("22000002" in ids) score += 1
        return score
    }

    /**
     * GUID string stored in an object/object-list element value
     * (UTF-16LE "{xxxxxxxx-...}"), lowercased, or null when the
     * value is not a 38-character GUID string.
     */
    private fun guidString(bytes: ByteArray, data: Pair<Int, Int>): String? {
        val (at, size) = data
        if (size < 38 * 2) return null
        val sb = StringBuilder()
        for (i in 0 until 38) {
            val c = (bytes[at + i * 2].toInt() and 0xff) or
                ((bytes[at + i * 2 + 1].toInt() and 0xff) shl 8)
            if (c !in 0x20..0x7e) return null
            sb.append(c.toChar())
        }
        val text = sb.toString().lowercase()
        return if (text.startsWith("{") && text.endsWith("}")) text else null
    }

    /**
     * Minimal read-only registry hive walker: nk keys, lf/lh/li/ri
     * subkey lists and vk values, enough for the BCD Objects tree.
     * Offsets are cell offsets relative to the first hbin; every
     * read is bounds-checked and malformed hives throw, which the
     * caller turns into "no retarget".
     */
    private class Hive(val bytes: ByteArray) {

        init {
            require(bytes.size > HBIN_BASE + 0x20)
            require(String(bytes, 0, 4, Charsets.US_ASCII) == "regf")
        }

        fun root(): Int = u32(0x24)

        /** File position of a cell's data (past its size word). */
        private fun cell(offset: Int): Int {
            val pos = HBIN_BASE + offset + 4
            require(offset >= 0 && pos in 0..bytes.size)
            return pos
        }

        private fun u16(at: Int): Int {
            require(at in 0..bytes.size - 2)
            return (bytes[at].toInt() and 0xff) or
                ((bytes[at + 1].toInt() and 0xff) shl 8)
        }

        private fun u32(at: Int): Int {
            require(at in 0..bytes.size - 4)
            return (bytes[at].toInt() and 0xff) or
                ((bytes[at + 1].toInt() and 0xff) shl 8) or
                ((bytes[at + 2].toInt() and 0xff) shl 16) or
                ((bytes[at + 3].toInt() and 0xff) shl 24)
        }

        private fun signature(at: Int): String {
            require(at in 0..bytes.size - 2)
            return String(bytes, at, 2, Charsets.US_ASCII)
        }

        fun keyName(offset: Int): String {
            val pos = cell(offset)
            require(signature(pos) == "nk")
            val flags = u16(pos + 2)
            val nameLen = u16(pos + 0x48)
            require(pos + 0x4c + nameLen <= bytes.size)
            return if (flags and 0x20 != 0) {
                String(bytes, pos + 0x4c, nameLen, Charsets.US_ASCII)
            } else {
                String(bytes, pos + 0x4c, nameLen, Charsets.UTF_16LE)
            }
        }

        fun subkeys(offset: Int): List<Int> {
            val pos = cell(offset)
            require(signature(pos) == "nk")
            val count = u32(pos + 0x14)
            val listOffset = u32(pos + 0x1c)
            if (count == 0 || listOffset == -1) return emptyList()
            return subkeyList(listOffset, 0)
        }

        private fun subkeyList(offset: Int, depth: Int): List<Int> {
            require(depth < 4)
            val pos = cell(offset)
            val count = u16(pos + 2)
            val out = mutableListOf<Int>()
            when (signature(pos)) {
                "lf", "lh" -> for (i in 0 until count) {
                    out.add(u32(pos + 4 + i * 8))
                }
                "li" -> for (i in 0 until count) {
                    out.add(u32(pos + 4 + i * 4))
                }
                "ri" -> for (i in 0 until count) {
                    out.addAll(subkeyList(u32(pos + 4 + i * 4), depth + 1))
                }
                else -> throw IllegalArgumentException("bad subkey list")
            }
            return out
        }

        fun child(offset: Int, name: String): Int? =
            subkeys(offset).firstOrNull {
                keyName(it).equals(name, ignoreCase = true)
            }

        /** Value data as (file position, size) pairs. */
        fun values(offset: Int): List<Pair<Int, Int>> {
            val pos = cell(offset)
            require(signature(pos) == "nk")
            val count = u32(pos + 0x24)
            val listOffset = u32(pos + 0x28)
            if (count == 0 || listOffset == -1) return emptyList()
            val listPos = cell(listOffset)
            val out = mutableListOf<Pair<Int, Int>>()
            for (i in 0 until count) {
                val vkPos = cell(u32(listPos + i * 4))
                require(signature(vkPos) == "vk")
                val rawSize = u32(vkPos + 4)
                val size = rawSize and 0x7fffffff
                // High bit: data of at most 4 bytes sits inline in
                // the offset field itself.
                val dataPos = if (rawSize < 0) vkPos + 8
                else cell(u32(vkPos + 8))
                require(dataPos in 0..bytes.size && size <= bytes.size - dataPos)
                out.add(dataPos to size)
            }
            return out
        }

        fun firstValue(offset: Int): Pair<Int, Int>? =
            values(offset).firstOrNull()
    }
}
