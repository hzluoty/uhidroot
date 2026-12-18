package com.uhidroot.app.backend

import android.app.Application
import com.uhidroot.app.domain.model.ToolFields
import com.uhidroot.app.domain.model.ImportResult
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ProfileStoreTest {
    private lateinit var app: Application
    private lateinit var store: ProfileStore

    @Before
    fun setUp() {
        app = RuntimeEnvironment.getApplication()
        app.getSharedPreferences("uhidroot_prefs", 0).edit().clear().commit()
        File(app.filesDir, "profiles").deleteRecursively()
        store = ProfileStore(app)
    }

    @After
    fun tearDown() {
        File(app.filesDir, "profiles").deleteRecursively()
    }

    @Test
    fun `builtin profile passes full validation`() {
        val builtin = store.entries().first()
        assertTrue(builtin.name, builtin.problems.isEmpty())
        assertTrue(builtin.releases.isNotEmpty())
    }

    @Test
    fun `import validates the complete profile schema`() {
        val ok = store.import("copy", store.builtinText())
        assertTrue((ok as ImportResult.Ok).name.endsWith(".json"))
        assertTrue(store.profileText(ok.name).isNotBlank())
    }

    @Test
    fun `import rejects non-numeric geometry`() {
        val bad = """{"format":1,"release":"6.6.118-test","kaslr_align":"abc","ts_off_cred":2080}"""
        val result = store.import("bad", bad)
        assertTrue(result is ImportResult.Failed)
    }

    @Test
    fun `import rejects profiles missing required keys`() {
        val base = store.builtinText()
        val required = listOf(
            "verified", "label", "ts_off_cred", "ts_off_real_cred",
            "io_ring_ctx_sq_creds_off", "skb_destructor_off", "cred_bytes",
            "sock_sk_wmem_alloc_off", "selinux_state_enforcing_off",
            "dw_libbase_path", "root_method", "uar_passes", "kaslr_align",
        )
        for (key in required) {
            val json = JSONObject(base).apply { remove(key) }.toString()
            val result = store.import("missing-" + key, json)
            assertTrue("缺少 " + key + " 应被拒绝", result is ImportResult.Failed)
            val reason = (result as ImportResult.Failed).reason
            assertTrue("拒绝原因应指出 " + key + "：" + reason, reason.contains(key))
        }
    }

    @Test
    fun `import rejects duplicate profile keys`() {
        val text = store.builtinText().replaceFirst("\"format\": 1,", "\"format\": 1,\n  \"format\": 1,")
        val result = store.import("dup", text)
        assertTrue("重复键应被拒绝", result is ImportResult.Failed)
        assertTrue((result as ImportResult.Failed).reason.contains("duplicate profile key"))
    }

    @Test
    fun `stale preference keys are cleaned on init`() {
        val prefs = app.getSharedPreferences("uhidroot_prefs", 0)
        prefs.edit()
            .putString("mode", "real_cred")
            .putBoolean("allow_unvalidated", true)
            .putBoolean("kill_holder", true)
            .commit()
        val fresh = ProfileStore(app)
        val cleaned = app.getSharedPreferences("uhidroot_prefs", 0)
        assertFalse("旧键 mode 应被清理", cleaned.contains("mode"))
        assertFalse("旧键 allow_unvalidated 应被清理", cleaned.contains("allow_unvalidated"))
        assertFalse("旧键 kill_holder 应被清理", cleaned.contains("kill_holder"))
        assertEquals(4096, fresh.settings().spray)
    }

    @Test
    fun `rename keeps active selection and refuses to delete itself`() {
        val name = (store.import("foo", store.builtinText()) as ImportResult.Ok).name
        store.select(name)

        val same = store.rename(name, "foo")
        assertEquals(ImportResult.Ok(name), same)
        assertTrue(store.profileText(name).isNotBlank())

        val renamed = store.rename(name, "bar")
        assertEquals(ImportResult.Ok("bar.json"), renamed)
        assertEquals("bar.json", store.activeName())
        assertFalse(File(app.filesDir, "profiles/foo.json").exists())
    }

    @Test
    fun `rename refuses an existing target`() {
        val a = (store.import("a", store.builtinText()) as ImportResult.Ok).name
        val b = (store.import("b", store.builtinText()) as ImportResult.Ok).name
        val result = store.rename(a, b)
        assertTrue(result is ImportResult.Failed)
        assertTrue(store.profileText(a).isNotBlank())
        assertTrue(store.profileText(b).isNotBlank())
    }

    @Test
    fun `path traversal is rejected`() {
        assertTrue(store.profileText("../escape.json").isEmpty())
        assertFalse(store.delete("../escape.json"))
    }

    @Test
    fun `missing active file falls back to builtin`() {
        val name = (store.import("gone", store.builtinText()) as ImportResult.Ok).name
        store.select(name)
        assertEquals(name, store.activeName())
        File(app.filesDir, "profiles/" + name).delete()
        assertEquals(ProfileStore.BUILTIN, store.activeName())
        assertTrue(store.activeText().isNotBlank())
        /* 同名重新导入不应恢复已被清掉的激活态。 */
        store.import("gone", store.builtinText())
        assertEquals(ProfileStore.BUILTIN, store.activeName())
    }

    @Test
    fun `double-dot profile names stay readable and deletable`() {
        val name = (store.import("a..b", store.builtinText()) as ImportResult.Ok).name
        assertEquals("a..b.json", name)
        assertTrue(store.profileText(name).isNotBlank())
        store.select(name)
        assertEquals(name, store.activeName())
        assertTrue(store.delete(name))
        assertEquals(ProfileStore.BUILTIN, store.activeName())
    }

    @Test
    fun `deleting the active profile clears the stored selection`() {
        val name = (store.import("reborn", store.builtinText()) as ImportResult.Ok).name
        store.select(name)
        assertTrue(store.delete(name))
        /* 同名重新导入后不应意外恢复激活态。 */
        store.import("reborn", store.builtinText())
        assertEquals(ProfileStore.BUILTIN, store.activeName())
    }

    @Test
    fun `general updates do not clobber app-level switches`() {
        store.setSafeModeEnabled(true)
        store.setSoftRebootEnabled(true)
        store.setManagerPackage("me.weishu.kernelsu")
        val applied = store.updateGeneral(mapOf(ToolFields.SPRAY to 8192L))
        assertEquals(8192, applied.spray)
        assertTrue(applied.safeMode)
        assertTrue(applied.softReboot)
        assertEquals("me.weishu.kernelsu", applied.managerPackage)
    }

}
