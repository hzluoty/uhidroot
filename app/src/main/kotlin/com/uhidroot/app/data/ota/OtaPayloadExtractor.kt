package com.uhidroot.app.data.ota

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.util.Locale
import kotlin.math.min

/**
 * High-performance streaming OTA partition extractor in pure Kotlin.
 * Downloads only the payload metadata and the blocks needed for the boot partition.
 */
object OtaPayloadExtractor {

    private const val END_BYTES_SIZE = 65536
    private const val LOCAL_HEADER_PROBE_SIZE = 256

    suspend fun extractBoot(
        url: String,
        workDir: File,
        onLog: (String) -> Unit,
    ): File {
        val reader = HttpRangeReader()
        val fileLength = reader.fileLength(url)
        if (fileLength <= 0L) {
            throw IOException("Remote file length is zero or invalid")
        }

        onLog("locating payload metadata (file size: ${formatSize(fileLength)})...")

        // 1. Determine payload.bin start offset within the file
        val payloadStart = locatePayloadStart(reader, url, fileLength, onLog)

        // 2. Read payload header (24 bytes)
        val headerBytes = reader.read(url, payloadStart, PayloadBinUtils.HEADER_SIZE)
        val payloadHeader = PayloadBinUtils.parseHeader(headerBytes) ?: throw IOException("Invalid payload.bin header (missing CrAU magic)")

        // 3. Read manifest bytes
        val manifestStart = payloadStart + PayloadBinUtils.HEADER_SIZE
        if (payloadHeader.manifestSize > Int.MAX_VALUE) {
            throw IOException("Payload manifest size exceeds maximum supported memory (${payloadHeader.manifestSize} bytes)")
        }
        val manifest = reader.read(url, manifestStart, payloadHeader.manifestSize.toInt())

        // 4. 只处理 boot 分区
        val partitions = PayloadBinUtils.listPartitions(manifest)
        if ("boot" !in partitions) {
            throw IOException("Payload does not contain 'boot' partition (found: ${partitions.joinToString()})")
        }
        onLog("analyzing partition: boot")

        val blockSize = PayloadBinUtils.blockSize(manifest)
        val dataBase = payloadStart + PayloadBinUtils.HEADER_SIZE + payloadHeader.manifestSize + payloadHeader.signatureSize
        val ops = PayloadBinUtils.partitionOperations(manifest, "boot")
        if (ops.isEmpty()) throw IOException("Partition 'boot' has no operations in payload")

        val totalDownloadBytes = ops.sumOf { it.dataLength }
        var currentDownloadedBytes = 0L
        var lastLogTime = 0L

        var lastProgressLine = ""

        fun reportProgress(force: Boolean = false) {
            val now = System.currentTimeMillis()
            if (!force && now - lastLogTime < 2000) return
            lastLogTime = now
            val percent = if (totalDownloadBytes > 0) {
                currentDownloadedBytes.toDouble() / totalDownloadBytes * 100.0
            } else 0.0
            val line = "download: ${formatSize(currentDownloadedBytes)} / ${formatSize(totalDownloadBytes)} (" +
                String.format(Locale.US, "%.1f", percent) + "%)"
            /* 收尾的 force 上报会与上一次完全相同，去掉重复行。 */
            if (line == lastProgressLine) return
            lastProgressLine = line
            onLog(line)
        }

        val timestamp = System.currentTimeMillis()
        val outFile = File(workDir, "uhidroot_ota_boot_${timestamp}.img")
        try {
            val totalSize = ops.flatMap { it.destExtents }
                .maxOfOrNull { (it.startBlock + it.numBlocks) * blockSize }
                ?: throw IOException("Partition 'boot' has zero length")
            withContext(Dispatchers.IO) {
                RandomAccessFile(outFile, "rw").use { raf ->
                    raf.setLength(totalSize)
                    for (op in ops) {
                        when (op.type) {
                            PayloadBinUtils.OP_ZERO, PayloadBinUtils.OP_DISCARD -> Unit

                            PayloadBinUtils.OP_REPLACE -> {
                                val data = reader.read(url, dataBase + op.dataOffset, op.dataLength.toInt())
                                writeExtents(raf, data, op.destExtents, blockSize)
                                currentDownloadedBytes += op.dataLength
                                reportProgress()
                            }

                            PayloadBinUtils.OP_REPLACE_XZ -> {
                                val compressed = reader.read(url, dataBase + op.dataOffset, op.dataLength.toInt())
                                val uncompressedSize = op.destExtents.sumOf { it.numBlocks } * blockSize
                                val decompressed = XzDecoder.decode(compressed, uncompressedSize.toInt())
                                writeExtents(raf, decompressed, op.destExtents, blockSize)
                                currentDownloadedBytes += op.dataLength
                                reportProgress()
                            }

                            PayloadBinUtils.OP_REPLACE_BZ -> {
                                val compressed = reader.read(url, dataBase + op.dataOffset, op.dataLength.toInt())
                                val decompressed = inflateBounded(ByteArrayInputStream(compressed)) {
                                    BZip2CompressorInputStream(it)
                                }
                                writeExtents(raf, decompressed, op.destExtents, blockSize)
                                currentDownloadedBytes += op.dataLength
                                reportProgress()
                            }

                            PayloadBinUtils.OP_REPLACE_ZSTD -> {
                                val compressed = reader.read(url, dataBase + op.dataOffset, op.dataLength.toInt())
                                val uncompressedSize = op.destExtents.sumOf { it.numBlocks } * blockSize
                                val decompressed = inflateBounded(ByteArrayInputStream(compressed)) {
                                    org.apache.commons.compress.compressors.zstandard
                                        .ZstdCompressorInputStream(it)
                                }
                                if (decompressed.size.toLong() < uncompressedSize) {
                                    throw IOException("ZSTD 解压长度不足：${decompressed.size} < $uncompressedSize")
                                }
                                writeExtents(raf, decompressed, op.destExtents, blockSize)
                                currentDownloadedBytes += op.dataLength
                                reportProgress()
                            }

                            else -> throw IOException(
                                "不支持的 payload 操作类型 ${op.type}（boot 分区）；" +
                                    "请升级 App 或用 payload-dumper-go 抽出 boot.img 后本地导入"
                            )
                        }
                    }
                }
            }
            reportProgress(force = true)
            onLog("extracted boot=${outFile.name} (${formatSize(outFile.length())}) from payload")
            return outFile
        } catch (error: Exception) {
            outFile.delete()
            throw error
        }
    }

    private suspend fun locatePayloadStart(
        reader: HttpRangeReader, url: String, fileLength: Long, onLog: (String) -> Unit
    ): Long {
        // Probe head first: is it already a raw payload.bin?
        val headBytes = reader.read(url, 0L, 4)
        if (headBytes.contentEquals(PayloadBinUtils.PAYLOAD_MAGIC)) {
            onLog("detected direct payload.bin")
            return 0L
        }

        // Locate via ZIP Central Directory
        val tailSize = min(fileLength, END_BYTES_SIZE.toLong()).toInt()
        val tailBytes = reader.read(url, fileLength - tailSize, tailSize)

        val cd = ZipFileUtils.locateCentralDirectory(tailBytes, fileLength)
        if (cd.offset < 0 || cd.size <= 0 || cd.offset + cd.size > fileLength) {
            throw IOException("Failed to locate ZIP Central Directory in remote file")
        }

        val cdBytes = reader.read(url, cd.offset, cd.size.toInt())

        val entry = ZipFileUtils.locateEntries(
            cdBytes, setOf(PayloadBinUtils.PAYLOAD_ENTRY)
        )[PayloadBinUtils.PAYLOAD_ENTRY] ?: throw IOException("Remote OTA ZIP does not contain '${PayloadBinUtils.PAYLOAD_ENTRY}'")

        if (entry.method != 0) {
            throw IOException("payload.bin in remote ZIP must be Stored (uncompressed), found compression method ${entry.method}")
        }

        val headerOffset = entry.localHeaderOffset
        if (headerOffset !in 0..<fileLength) {
            throw IOException("Invalid local header offset in ZIP: $headerOffset")
        }

        val probeSize = min(fileLength - headerOffset, LOCAL_HEADER_PROBE_SIZE.toLong()).toInt()
        val localHeaderBytes = reader.read(url, headerOffset, probeSize)

        val internalOffset = ZipFileUtils.locateLocalFileOffset(localHeaderBytes)
        /* 4K 对齐的 OTA 常在 local header 里塞 >226B 的 extra field，合法 zip 的
         * payload 起点会超过 256B 的探测窗口；这里按文件剩余长度校验，而不是探测长度。 */
        val maxInternalOffset = fileLength - headerOffset
        if (internalOffset !in 0..maxInternalOffset) {
            throw IOException("Failed to parse local file header offset for payload.bin")
        }

        val payloadStart = headerOffset + internalOffset
        onLog("located payload.bin in OTA zip at offset $payloadStart (${formatSize(entry.uncompressedSize)})")
        return payloadStart
    }

    /**
     * 带上限的流式解压（L1）：恶意 OTA 服务器可用解压炸弹打爆内存。
     * 上限取宽庙值（512 MiB）——真实 boot 分区远小于此，炸弹则会被拦住。
     */
    private inline fun inflateBounded(
        input: ByteArrayInputStream,
        maxBytes: Long = 512L shl 20,
        factory: (ByteArrayInputStream) -> java.io.InputStream,
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(1 shl 16)
        factory(input).use { stream ->
            while (true) {
                val n = stream.read(buffer)
                if (n < 0) break
                if (out.size() + n > maxBytes) {
                    throw IOException("解压输出超过上限 $maxBytes 字节（疑似解压炸弹）")
                }
                out.write(buffer, 0, n)
            }
        }
        return out.toByteArray()
    }

    internal fun writeExtents(
        raf: RandomAccessFile, data: ByteArray, extents: List<PayloadBinUtils.Extent>, blockSize: Long
    ) {
        val expected = extents.sumOf { it.numBlocks * blockSize }
        if (expected <= 0L || data.size.toLong() < expected) {
            throw IOException("分区数据不足：需要 $expected 字节，实际 ${data.size} 字节")
        }
        var dataOffset = 0
        for (extent in extents) {
            val extentBytes = (extent.numBlocks * blockSize).toInt()
            val end = dataOffset + extentBytes
            raf.seek(extent.startBlock * blockSize)
            raf.write(data, dataOffset, extentBytes)
            dataOffset = end
        }
        if (dataOffset.toLong() < expected) {
            throw IOException("分区写入不完整：已写 $dataOffset / $expected 字节")
        }
    }

    fun formatSize(bytes: Long): String {
        if (bytes < 0) return "0 B"
        val units = arrayOf("B", "KiB", "MiB", "GiB", "TiB")
        var value = bytes.toDouble()
        var unit = 0
        while (value >= 1024.0 && unit + 1 < units.size) {
            value /= 1024.0
            unit++
        }
        return String.format(Locale.US, "%.1f %s", value, units[unit])
    }
}
