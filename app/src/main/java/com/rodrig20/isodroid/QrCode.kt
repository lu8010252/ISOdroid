package com.rodrig20.isodroid

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

/**
 * Minimal QR encoder, written in-house so sharing an SMB / iSCSI address does
 * not need a new dependency (the app has no QR library).
 *
 * Scope is deliberately narrow, which keeps it small and auditable:
 * byte mode only (UTF-8), error-correction level M, versions 1-10 picked
 * automatically. That holds up to 213 bytes - far more than an
 * smb:// URL or the iSCSI target text - at 21x21 to 57x57 modules.
 * All 8 masks are tried and the lowest-penalty one wins, as in the spec.
 *
 * The algorithm follows the QR specification (ISO/IEC 18004): data
 * codewords, Reed-Solomon over GF(256) with primitive polynomial 0x11D,
 * block interleaving, function patterns, format/version BCH information.
 */
object QrEncoder {

    // Error-correction codewords per block and block count, level M, V1-V10.
    private val ECC_PER_BLOCK = intArrayOf(10, 16, 26, 18, 24, 16, 18, 22, 22, 26)
    private val NUM_BLOCKS = intArrayOf(1, 1, 1, 2, 2, 4, 4, 4, 5, 5)
    private val ALIGNMENT = arrayOf(
        intArrayOf(),
        intArrayOf(6, 18),
        intArrayOf(6, 22),
        intArrayOf(6, 26),
        intArrayOf(6, 30),
        intArrayOf(6, 34),
        intArrayOf(6, 22, 38),
        intArrayOf(6, 24, 42),
        intArrayOf(6, 26, 46),
        intArrayOf(6, 28, 50)
    )
    private const val MAX_VERSION = 10

    /**
     * Encodes [text] into a module matrix (true = dark), without quiet zone,
     * or returns null when it does not fit in version 10-M byte mode.
     */
    fun encode(text: String): Array<BooleanArray>? {
        val data = text.toByteArray(Charsets.UTF_8)
        var version = 0
        for (v in 1..MAX_VERSION) {
            val lengthBits = if (v <= 9) 8 else 16
            if (4 + lengthBits + data.size * 8 <= dataCodewords(v) * 8) {
                version = v
                break
            }
        }
        if (version == 0) return null

        val codewords = addEccAndInterleave(makeDataCodewords(data, version), version)
        val size = 17 + version * 4
        val modules = Array(size) { BooleanArray(size) }
        val function = Array(size) { BooleanArray(size) }

        fun setFunction(x: Int, y: Int, dark: Boolean) {
            if (x in 0 until size && y in 0 until size) {
                modules[y][x] = dark
                function[y][x] = true
            }
        }

        // Timing patterns.
        for (i in 0 until size) {
            setFunction(6, i, i % 2 == 0)
            setFunction(i, 6, i % 2 == 0)
        }
        // Finder patterns with separators.
        for ((cx, cy) in listOf(3 to 3, size - 4 to 3, 3 to size - 4)) {
            for (dy in -4..4) {
                for (dx in -4..4) {
                    val dist = max(abs(dx), abs(dy))
                    setFunction(cx + dx, cy + dy, dist != 2 && dist != 4)
                }
            }
        }
        // Alignment patterns, skipping the three finder corners.
        val align = ALIGNMENT[version - 1]
        for ((i, cy) in align.withIndex()) {
            for ((j, cx) in align.withIndex()) {
                val corner = (i == 0 && j == 0) ||
                    (i == 0 && j == align.lastIndex) ||
                    (i == align.lastIndex && j == 0)
                if (corner) continue
                for (dy in -2..2) {
                    for (dx in -2..2) {
                        setFunction(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
                    }
                }
            }
        }
        // Reserve the format-information cells; the real bits depend on the
        // mask chosen below. Also draws the always-dark module.
        drawFormatBits(modules, function, 0)
        // Version information (versions 7 and up).
        if (version >= 7) {
            var rem = version
            repeat(12) { rem = (rem shl 1) xor ((rem ushr 11) * 0x1F25) }
            val bits = (version shl 12) or rem
            for (i in 0 until 18) {
                val dark = ((bits ushr i) and 1) != 0
                setFunction(size - 11 + i % 3, i / 3, dark)
                setFunction(i / 3, size - 11 + i % 3, dark)
            }
        }

        // Place the codeword bits in the two-column zigzag, skipping the
        // vertical timing column. Modules past the last bit are the
        // remainder bits, which stay light before masking.
        val totalBits = codewords.size * 8
        var bitIndex = 0
        var right = size - 1
        while (right >= 1) {
            if (right == 6) right = 5
            for (vert in 0 until size) {
                for (j in 0..1) {
                    val x = right - j
                    val upward = ((right + 1) and 2) == 0
                    val y = if (upward) size - 1 - vert else vert
                    if (!function[y][x]) {
                        modules[y][x] = bitIndex < totalBits &&
                            ((codewords[bitIndex / 8].toInt() ushr (7 - bitIndex % 8)) and 1) != 0
                        bitIndex++
                    }
                }
            }
            right -= 2
        }

        // Try every mask, keep the lowest penalty score.
        var best: Array<BooleanArray>? = null
        var bestPenalty = Int.MAX_VALUE
        for (mask in 0..7) {
            val candidate = Array(size) { modules[it].copyOf() }
            for (y in 0 until size) {
                for (x in 0 until size) {
                    if (!function[y][x] && maskCondition(mask, x, y)) {
                        candidate[y][x] = !candidate[y][x]
                    }
                }
            }
            drawFormatBits(candidate, function, mask)
            val penalty = penaltyScore(candidate)
            if (penalty < bestPenalty) {
                bestPenalty = penalty
                best = candidate
            }
        }
        return best
    }

    private fun drawFormatBits(
        modules: Array<BooleanArray>,
        function: Array<BooleanArray>,
        mask: Int
    ) {
        val size = modules.size
        // Level M has format indicator bits 00; the 5 data bits are
        // (level, mask), followed by 10 BCH bits, XORed with 0x5412.
        val data = mask
        var rem = data
        repeat(10) { rem = (rem shl 1) xor ((rem ushr 9) * 0x537) }
        val bits = ((data shl 10) or rem) xor 0x5412
        fun bit(i: Int) = ((bits ushr i) and 1) != 0
        fun set(x: Int, y: Int, dark: Boolean) {
            modules[y][x] = dark
            function[y][x] = true
        }
        for (i in 0..5) set(8, i, bit(i))
        set(8, 7, bit(6))
        set(8, 8, bit(7))
        set(7, 8, bit(8))
        for (i in 9..14) set(14 - i, 8, bit(i))
        for (i in 0..7) set(size - 1 - i, 8, bit(i))
        for (i in 8..14) set(8, size - 15 + i, bit(i))
        set(8, size - 8, true)
    }

    private fun maskCondition(mask: Int, x: Int, y: Int): Boolean = when (mask) {
        0 -> (x + y) % 2 == 0
        1 -> y % 2 == 0
        2 -> x % 3 == 0
        3 -> (x + y) % 3 == 0
        4 -> (x / 3 + y / 2) % 2 == 0
        5 -> (x * y) % 2 + (x * y) % 3 == 0
        6 -> ((x * y) % 2 + (x * y) % 3) % 2 == 0
        else -> ((x + y) % 2 + (x * y) % 3) % 2 == 0
    }

    /** Spec penalty rules: runs, 2x2 blocks, finder-like patterns, balance. */
    private fun penaltyScore(modules: Array<BooleanArray>): Int {
        val size = modules.size
        var score = 0
        // Rows and columns, as lines of modules.
        val lines = ArrayList<BooleanArray>(size * 2)
        for (y in 0 until size) lines.add(modules[y])
        for (x in 0 until size) lines.add(BooleanArray(size) { modules[it][x] })
        for (line in lines) {
            var run = 1
            for (i in 1 until size) {
                if (line[i] == line[i - 1]) {
                    run++
                } else {
                    if (run >= 5) score += 3 + (run - 5)
                    run = 1
                }
            }
            if (run >= 5) score += 3 + (run - 5)
            // 1:1:3:1:1 pattern with four light modules on either side.
            // Outside the matrix counts as light: the quiet zone is drawn.
            for (start in -4 until size - 6) {
                var before = true
                var after = true
                for (k in 0..10) {
                    val idx = start + k
                    val dark = idx in 0 until size && line[idx]
                    // Pattern B W B B B W B, then 4 light; or 4 light first.
                    val expectAfter = k == 0 || k == 2 || k == 3 || k == 4 || k == 6
                    val expectBefore = k == 4 || k == 6 || k == 7 || k == 8 || k == 10
                    if (dark != expectAfter) after = false
                    if (dark != expectBefore) before = false
                }
                if (before || after) score += 40
            }
        }
        for (y in 0 until size - 1) {
            for (x in 0 until size - 1) {
                val c = modules[y][x]
                if (c == modules[y][x + 1] && c == modules[y + 1][x] &&
                    c == modules[y + 1][x + 1]
                ) {
                    score += 3
                }
            }
        }
        var dark = 0
        for (row in modules) for (cell in row) if (cell) dark++
        val total = size * size
        val k = (abs(dark * 20 - total * 10) + total - 1) / total - 1
        if (k > 0) score += k * 10
        return score
    }

    // ---- Codeword construction ----

    private fun numRawDataModules(version: Int): Int {
        var result = (16 * version + 128) * version + 64
        if (version >= 2) {
            val numAlign = version / 7 + 2
            result -= (25 * numAlign - 10) * numAlign - 55
            if (version >= 7) result -= 36
        }
        return result
    }

    private fun dataCodewords(version: Int): Int =
        numRawDataModules(version) / 8 -
            ECC_PER_BLOCK[version - 1] * NUM_BLOCKS[version - 1]

    private fun makeDataCodewords(data: ByteArray, version: Int): ByteArray {
        val capacityBits = dataCodewords(version) * 8
        val bits = ArrayList<Boolean>(capacityBits)
        fun append(value: Int, count: Int) {
            for (i in count - 1 downTo 0) bits.add(((value ushr i) and 1) != 0)
        }
        append(0b0100, 4) // byte mode
        append(data.size, if (version <= 9) 8 else 16)
        for (b in data) append(b.toInt() and 0xFF, 8)
        append(0, min(4, capacityBits - bits.size))
        append(0, (8 - bits.size % 8) % 8)
        var pad = 0xEC
        while (bits.size < capacityBits) {
            append(pad, 8)
            pad = pad xor 0xEC xor 0x11
        }
        val out = ByteArray(bits.size / 8)
        for ((i, bit) in bits.withIndex()) {
            if (bit) out[i / 8] = (out[i / 8].toInt() or (1 shl (7 - i % 8))).toByte()
        }
        return out
    }

    private fun addEccAndInterleave(data: ByteArray, version: Int): ByteArray {
        val numBlocks = NUM_BLOCKS[version - 1]
        val eccPerBlock = ECC_PER_BLOCK[version - 1]
        val totalCodewords = numRawDataModules(version) / 8
        val numShortBlocks = numBlocks - totalCodewords % numBlocks
        val shortBlockLen = totalCodewords / numBlocks
        val divisor = reedSolomonDivisor(eccPerBlock)

        val dataBlocks = ArrayList<ByteArray>(numBlocks)
        val eccBlocks = ArrayList<ByteArray>(numBlocks)
        var offset = 0
        for (i in 0 until numBlocks) {
            val datLen = shortBlockLen - eccPerBlock + if (i >= numShortBlocks) 1 else 0
            val block = data.copyOfRange(offset, offset + datLen)
            offset += datLen
            dataBlocks.add(block)
            eccBlocks.add(reedSolomonRemainder(block, divisor))
        }
        val result = ByteArray(totalCodewords)
        var pos = 0
        val maxDataLen = dataBlocks.maxOf { it.size }
        for (i in 0 until maxDataLen) {
            for (block in dataBlocks) {
                if (i < block.size) result[pos++] = block[i]
            }
        }
        for (i in 0 until eccPerBlock) {
            for (block in eccBlocks) result[pos++] = block[i]
        }
        return result
    }

    // ---- Reed-Solomon over GF(256), primitive polynomial x^8+x^4+x^3+x^2+1 ----

    private fun reedSolomonDivisor(degree: Int): ByteArray {
        val result = ByteArray(degree)
        result[degree - 1] = 1
        var root = 1
        repeat(degree) {
            for (j in result.indices) {
                result[j] = gfMultiply(result[j].toInt() and 0xFF, root).toByte()
                if (j + 1 < result.size) {
                    result[j] = (result[j].toInt() xor result[j + 1].toInt()).toByte()
                }
            }
            root = gfMultiply(root, 0x02)
        }
        return result
    }

    private fun reedSolomonRemainder(data: ByteArray, divisor: ByteArray): ByteArray {
        val result = ByteArray(divisor.size)
        for (b in data) {
            val factor = (b.toInt() xor result[0].toInt()) and 0xFF
            result.copyInto(result, 0, 1)
            result[result.lastIndex] = 0
            for (i in divisor.indices) {
                result[i] = (result[i].toInt() xor
                    gfMultiply(divisor[i].toInt() and 0xFF, factor)).toByte()
            }
        }
        return result
    }

    private fun gfMultiply(x: Int, y: Int): Int {
        var z = 0
        for (i in 7 downTo 0) {
            z = (z shl 1) xor ((z ushr 7) * 0x11D)
            if (((y ushr i) and 1) != 0) z = z xor x
        }
        return z and 0xFF
    }
}

/**
 * Draws [content] as a QR code on a white square (with the 4-module quiet
 * zone scanners need), whatever the app theme is. Falls back to a text note
 * when the content is too long to encode.
 */
@Composable
fun QrCodeView(content: String, modifier: Modifier = Modifier) {
    val modules = remember(content) { QrEncoder.encode(content) }
    if (modules == null) {
        Text(tr("Text too long for a QR code"), style = MaterialTheme.typography.bodySmall)
        return
    }
    Canvas(
        modifier = modifier
            .background(Color.White)
            .semantics { contentDescription = content }
    ) {
        val quiet = 4
        val count = modules.size + quiet * 2
        val cell = min(size.width, size.height) / count
        val originX = (size.width - cell * count) / 2f
        val originY = (size.height - cell * count) / 2f
        drawRect(Color.White, size = size)
        for (y in modules.indices) {
            for (x in modules.indices) {
                if (modules[y][x]) {
                    drawRect(
                        color = Color.Black,
                        topLeft = Offset(originX + (x + quiet) * cell, originY + (y + quiet) * cell),
                        // A hair of overlap so no light seams show between modules.
                        size = Size(cell + 0.5f, cell + 0.5f)
                    )
                }
            }
        }
    }
}
