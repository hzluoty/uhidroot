package com.uhidroot.app.calib

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * 从 arm64 kernel Image 里还原 kallsyms。
 * 从内核 Image 还原 kallsyms；UAR/DirtyWrap 的符号地址由它提供。
 *
 * 只支持 6.4+ 新布局：
 *   num_syms u32 | names | markers | token_table | token_index | offsets | relative_base u64
 *
 * 锚点统一用 markers（从 0 起、步长稳定的升序 u32 数组）。
 *
 * 真实镜像验证：
 *   - 6.6.118-android15-8-g554929766a0d：111075 个符号，与源码常量逐位一致
 */
object KallsymsFinder {

    data class Result(
        val symbols: Map<String, Long>,
        val relativeBase: Long,
    )

    private const val MIN_MARKERS = 128
    private const val MAX_MARKERS = 4096
    private const val STEP_MIN = 32
    private const val STEP_MAX = 20000
    private const val NAME_WINDOW = 8 * 1024 * 1024

    private fun align(v: Int, a: Int) = (v + a - 1) and (a - 1).inv()

    fun find(image: ByteArray, onProgress: (String) -> Unit = {}): Result? {
        val buf = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)

        onProgress("扫描 markers…")
        val markerCandidates = findMarkers(buf, image.size)
        if (markerCandidates.isEmpty()) return null
        onProgress("markers 候选 ${markerCandidates.size} 组")

        for ((markersOff, mCount) in markerCandidates) {
            val markers = IntArray(mCount) { buf.getInt(markersOff + 4 * it) }

            modernLayout(buf, image, markersOff, markers, onProgress)?.let { return it }
        }
        return null
    }

    // ------------------------------------------------------------ 6.4+ 新布局

    private fun modernLayout(
        buf: ByteBuffer,
        image: ByteArray,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Result? {
        val mCount = markers.size
        val tableOff = align(markersOff + 4 * mCount, 8)
        val parsed = parseTokens(image, tableOff) ?: return null
        val tokens = parsed.first
        val tableEnd = parsed.second

        val tiOff = findTokenIndex(buf, tableEnd) ?: return null
        val offsetsOff = align(tiOff + 512, 4)

        val namesStart = findNamesStart(buf, image, tokens, markersOff, markers, onProgress) ?: run {
            onProgress("没找到 names 起点")
            return null
        }

        onProgress("解码符号表…")
        val walked = walkNames(buf, namesStart, markersOff, mCount)
        val count = walked.first
        if (count <= 0 || walked.second.size < mCount) return null
        if (!markersMatch(walked.second, markers)) return null

        val baseOff = align(offsetsOff + 4 * count, 8)
        if (baseOff + 8 > image.size) return null
        val base = buf.getLong(baseOff)
        if (!plausibleBase(base)) return null

        val symbols = buildSymbols(buf, image, tokens, namesStart, count, offsetsOff, base)
        if (symbols.isEmpty()) return null
        if (!sanityOk(symbols, base)) return null
        onProgress("符号 ${symbols.size} 个，base=${hex(base)}（新布局）")
        return Result(symbols, base)
    }

    private fun markersMatch(positions: IntArray, markers: IntArray): Boolean {
        if (positions.size < markers.size) return false
        for (i in 0 until markers.size) if (positions[i] != markers[i]) return false
        return true
    }

    private fun plausibleBase(base: Long): Boolean {
        val u = base.toULong()
        return u >= 0xFFFFFF8000000000uL && (base and 0xFFF) == 0L
    }

    /** 结构自检：_text 应等于 base 或至少落在 base 附近。 */
    private fun sanityOk(symbols: Map<String, Long>, base: Long): Boolean {
        val text = symbols["_text"] ?: symbols["_stext"] ?: return true
        return text == base || (text - base) in 0..0x200000
    }

    private fun buildSymbols(
        buf: ByteBuffer,
        image: ByteArray,
        tokens: Array<ByteArray>,
        namesStart: Int,
        count: Int,
        offsetsOff: Int,
        base: Long,
    ): Map<String, Long> {
        val symbols = HashMap<String, Long>(count * 2)
        var q = namesStart
        for (i in 0 until count) {
            val packedHdr = readRecordHeaderPacked(image, q)
            val nameAt = (packedHdr ushr 32).toInt()
            val len = (packedHdr and 0xFFFF_FFFFL).toInt()
            if (len <= 0 || nameAt + len > image.size) break
            q = nameAt
            val raw = ByteArray(len)
            System.arraycopy(image, q, raw, 0, len)
            q += len
            val name = decodeName(tokens, raw)
            if (name.length >= 2) {
                val off = buf.getInt(offsetsOff + 4 * i)
                val uoff = off.toUInt().toLong()
                val addr = if (uoff >= 0x80000000L) base - (0x100000000L - uoff) else base + uoff
                symbols.putIfAbsent(name.substring(1), addr)
            }
        }
        return symbols
    }

    // ---------------------------------------------------------------- 各阶段

    private fun findMarkers(buf: ByteBuffer, size: Int): List<Pair<Int, Int>> {
        val out = ArrayList<Pair<Int, Int>>()
        var o = 0
        while (o + 8 <= size) {
            if (buf.getInt(o) == 0 && buf.getInt(o + 4) > STEP_MIN) {
                var run = 1
                var prev = 0
                var p = o + 4
                while (p + 4 <= size && run < MAX_MARKERS) {
                    val v = buf.getInt(p)
                    val d = v - prev
                    if (d <= STEP_MIN || d > STEP_MAX) break
                    run++
                    prev = v
                    p += 4
                }
                if (run >= MIN_MARKERS) {
                    out.add(o to run)
                    o = p
                    continue
                }
            }
            o += 4
        }
        return out
    }

    /** 256 个 NUL 结尾的可打印 token；返回 tokens 与 table 结束位置。 */
    private fun parseTokens(img: ByteArray, start: Int): Pair<Array<ByteArray>, Int>? {
        if (start <= 0 || start >= img.size) return null
        val tokens = Array(256) { ByteArray(0) }
        var p = start
        for (i in 0 until 256) {
            var q = p
            val limit = minOf(p + 512, img.size)
            while (q < limit && img[q] != 0.toByte()) q++
            if (q >= limit) return null
            val tok = img.copyOfRange(p, q)
            for (b in tok) {
                val c = b.toInt() and 0xFF
                if (c < 0x20 || c > 0x7E) return null
            }
            tokens[i] = tok
            p = q + 1
        }
        return tokens to p
    }

    private fun findTokenIndex(buf: ByteBuffer, tableEnd: Int): Int? {
        for (delta in 0..32) {
            val cand = tableEnd + delta
            if (cand + 512 > buf.capacity()) continue
            if (buf.getShort(cand) != 0.toShort()) continue
            var prev = -1
            var ok = true
            for (i in 0 until 256) {
                val v = buf.getShort(cand + 2 * i).toInt() and 0xFFFF
                if (v <= prev || v > 8192) { ok = false; break }
                prev = v
            }
            if (ok) return cand
        }
        return null
    }

    /**
     * names 起点：窗口里枚举所有"记录解出来像标识符"的候选，逐个做**完整** markers 比对，
     * 只有唯一解才接受。
     *
     * 旧实现只校验"走 256 条 == markers[1]"这一条弱条件：伪起点（偏前若干字节）也能通过，
     * 6.6.66 的 108,525 条符号表就是这样被拒的（伪记录 r__ksymtab_… 恰好满足该条件）。
     */
    private fun findNamesStart(
        buf: ByteBuffer,
        img: ByteArray,
        tokens: Array<ByteArray>,
        markersOff: Int,
        markers: IntArray,
        onProgress: (String) -> Unit,
    ): Int? {
        val marker1 = if (markers.size > 1) markers[1] else return null
        val solutions = ArrayList<Int>(2)
        var weak = 0
        val from = maxOf(0, markersOff - NAME_WINDOW)
        var p = from
        var lastBeat = from
        while (p < markersOff) {
            /* 8 MB 窗口逐字节扫，必须零分配：以前每个位置都 copyOfRange + 建 StringBuilder，
             * 在手机上把解析拖到几分钟。当前实现连 (偏移,长度) 都打包进 Long（readRecordHeaderPacked），
             * 只有真正的弱候选（通常个位数）才会走完整走表验证。 */
            if (p - lastBeat >= 0x100000) {
                lastBeat = p
                onProgress("names 起点：已扫描 " + ((p - from) / 1024) + " KB / " + ((markersOff - from) / 1024) + " KB")
            }
            val packed = readRecordHeaderPacked(img, p)
            val len = (packed and 0xFFFF_FFFFL).toInt()
            val nameAt = (packed ushr 32).toInt()
            if (len in 1..64 && nameAt + len <= markersOff && looksLikeSymbol(tokens, img, nameAt, len)) {
                    var q = p
                    var ok = true
                    for (i in 0 until 256) {
                        val hp = readRecordHeaderPacked(img, q)
                        val hLen = (hp and 0xFFFF_FFFFL).toInt()
                        val hAt = (hp ushr 32).toInt()
                        if (hLen !in 1..512 || hAt + hLen >= img.size) { ok = false; break }
                        q = hAt + hLen
                    }
                    if (ok && q - p == marker1) {
                        weak++
                        val walked = walkNames(buf, p, markersOff, markers.size)
                        if (walked.first > 0 && markersMatch(walked.second, markers)) solutions.add(p)
                    }
            }
            p++
        }
        if (solutions.size == 1) {
            onProgress("names 起点：弱候选 " + weak + " 个，唯一完整解 0x" + solutions[0].toString(16))
            return solutions[0]
        }
        onProgress(
            "names 起点：弱候选 " + weak + " 个，完整解 " + solutions.size + " 个" +
                if (solutions.size > 1) "（歧义，拒绝）" else "（无法定位）",
        )
        return null
    }

    /** 不解码整串、不分配内存地判断"这条记录像不像符号名"（只看前两位字符）。 */
    private fun looksLikeSymbol(tokens: Array<ByteArray>, img: ByteArray, nameAt: Int, len: Int): Boolean {
        if (len < 1) return false
        val t0 = tokens[img[nameAt].toInt() and 0xFF]
        if (t0.isEmpty()) return false
        val c0 = (t0[0].toInt() and 0xFF).toChar()
        if (!(c0.isLetter() || c0 == '_' || c0 == '.' || c0 == '$')) return false
        val c1 = if (t0.size >= 2) {
            (t0[1].toInt() and 0xFF).toChar()
        } else if (len >= 2) {
            val t1 = tokens[img[nameAt + 1].toInt() and 0xFF]
            if (t1.isEmpty()) return false
            (t1[0].toInt() and 0xFF).toChar()
        } else {
            return false
        }
        return c1.isLetterOrDigit() || c1 == '_' || c1 == '.' || c1 == '$'
    }

    /** 返回 (记录数, 每第 256 条记录的起始偏移)。末尾允许 ≤4 字节对齐填充。 */
    private fun walkNames(buf: ByteBuffer, start: Int, markersOff: Int, mCount: Int): Pair<Int, IntArray> {
        val positions = IntArray(mCount) { -1 }
        var q = start
        var count = 0
        while (q < markersOff && q + 2 < buf.capacity()) {
            val hdr = readRecordHeader(buf, q)
            val len = hdr.second
            if (len !in 1..512) {
                // 末尾允许 ≤8 字节对齐填充（6.6.89 上是 5 字节）
                if (markersOff - q <= 8) break
                return -1 to positions
            }
            if (count % 256 == 0 && count / 256 < mCount) positions[count / 256] = q - start
            q = hdr.first + len
            count++
        }
        return count to positions
    }

    /** 记录头：byte len，若最高位则再读一字节拼成 14 位长度。返回 (名字起点, 长度)。 */
    private fun readRecordHeader(buf: ByteBuffer, q: Int): Pair<Int, Int> {
        var pos = q
        var len = buf.get(pos).toInt() and 0xFF
        pos++
        if (len and 0x80 != 0) {
            len = (len and 0x7F) or ((buf.get(pos).toInt() and 0xFF) shl 7)
            pos++
        }
        return pos to len
    }

    /**
     * 零分配版：high32 = 名字起始偏移，low32 = 长度。
     * 热循环里每个字节都会调用，返回 Pair 会造成每字节一次分配（8 MB 窗口 = 800 万次），
     * 在手机上直接吃掉几十毫秒 GC。
     */
    private fun readRecordHeaderPacked(img: ByteArray, q: Int): Long {
        var pos = q
        var len = img[pos].toInt() and 0xFF
        pos++
        if (len and 0x80 != 0) {
            len = (len and 0x7F) or ((img[pos].toInt() and 0xFF) shl 7)
            pos++
        }
        return (pos.toLong() shl 32) or (len.toLong() and 0xFFFF_FFFFL)
    }

    private fun decodeName(tokens: Array<ByteArray>, raw: ByteArray): String {
        val sb = StringBuilder(raw.size * 4)
        for (b in raw) {
            val t = tokens[b.toInt() and 0xFF]
            for (x in t) sb.append((x.toInt() and 0xFF).toChar())
        }
        return sb.toString()
    }

    private fun hex(v: Long) = "0x" + java.lang.Long.toHexString(v)
}
