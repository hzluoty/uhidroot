package com.uhidroot.app.backend

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** Regression guard for the all-attempts-pi=0 failure seen on 6.6/Oryon. */
class UarRaceWindowTest {

    @Test
    fun `old P payload covers the observed V send window`() {
        val source = listOf(
            File("native/tool/src/uar_stage.c"),
            File("../native/tool/src/uar_stage.c"),
        ).firstOrNull { it.isFile } ?: error("找不到 uar_stage.c")
        val text = source.readText()
        val size = Regex("static\\s+unsigned\\s+char\\s+old_payload\\[(\\d+)]")
            .find(text)?.groupValues?.get(1)?.toIntOrNull()
        assertTrue("old_payload 必须覆盖实测 V 发送窗口", size != null && size >= 512 * 1024)
        assertTrue(
            "扩大后的缓冲区必须实际传给 old 发送线程",
            text.contains("lab_old_payload_len = sizeof(old_payload);"),
        )
    }

    @Test
    fun `old P payload uses resumable sends and reports progress`() {
        val text = listOf(
            File("native/tool/src/uar_race.c"),
            File("../native/tool/src/uar_race.c"),
        ).firstOrNull { it.isFile }?.readText() ?: error("找不到 uar_race.c")
        assertTrue(
            "old 大缓冲区必须处理非阻塞短写",
            text.contains("error_number = send_all_nonblocking(argument->fd,"),
        )
        assertTrue(
            "old 发送字节数必须按共享状态协议发布",
            text.contains("atomic_store_explicit(&argument->send_bytes"),
        )
        assertTrue("RACETIME 必须输出发送错误", text.contains("old_bytes=%zu oe=%d"))
    }
}
