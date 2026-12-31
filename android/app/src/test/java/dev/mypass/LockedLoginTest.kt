package dev.mypass

import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import smallthingz.ui.components.NativeMaterialButtonView
import smallthingz.ui.components.NativeSettingsRow
import java.nio.file.Files

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LockedLoginTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val vault get() = app.noBackupFilesDir.resolve("personal.mypass")
    private val key get() = app.noBackupFilesDir.resolve("personal.mypass.deposit-key")

    @Test fun metadataGatesAndWipesFailedDeposit() {
        val session = LoginSession(app)
        assertFalse(session.canDeposit())
        vault.writeText("fixture")
        assertFalse(session.canDeposit())
        Files.createSymbolicLink(key.toPath(), vault.toPath())
        assertFalse(session.canDeposit())
        val pass = "synthetic".toCharArray()
        assertThrows(IllegalStateException::class.java) { session.deposit("Title", "", "", pass) }
        assertTrue(pass.all { it == '\u0000' })
        key.delete()
        key.writeText("fixture key")
        assertTrue(session.canDeposit())
        assertEquals("fixture", vault.readText())
        vault.delete()
        assertFalse(session.canDeposit())
    }

    @Test fun oneShotHelperCanOnlyAcknowledgeAnAppend() {
        vault.writeText("fixture")
        key.writeText("fixture key")
        val session = LoginSession(app)
        val dir = Files.createTempDirectory(app.cacheDir.toPath(), "deposit-test").toFile()
        val original = app.applicationInfo.nativeLibraryDir
        try {
            app.applicationInfo.nativeLibraryDir = dir.path
            val helper = dir.resolve("libmypass.so")
            helper.writeText("""#!/bin/sh
                |test "$1" = --mobile || exit 2
                |IFS= read -r request || exit 2
                |test "${'$'}request" = '{"op":"deposit","title":"Example","origin":"","username":"user","password":"synthetic"}' || exit 2
                |printf 'OK\n'
                |""".trimMargin())
            assertTrue(helper.setExecutable(true))
            val pass = "synthetic".toCharArray()
            session.deposit("Example", "", "user", pass)
            assertTrue(pass.all { it == '\u0000' })
            assertFalse(session.active())
            helper.writeText("#!/bin/sh\ncat >/dev/null\nprintf 'OK\\nextra'\n")
            assertThrows(IllegalStateException::class.java) {
                session.deposit("Example", "", "user", "synthetic".toCharArray())
            }
            assertFalse(session.active())
            assertEquals("fixture", vault.readText())
        } finally {
            app.applicationInfo.nativeLibraryDir = original
            dir.deleteRecursively()
        }
    }

    @Test fun utf8BoundsIncludeMultibyteCredentials() {
        assertTrue("é".repeat(2048).fitsDeposit(4096))
        assertFalse("é".repeat(2049).fitsDeposit(4096))
        assertFalse("\ud800".fitsDeposit(4096))
    }

    private fun View.descendants(): List<View> = if (this is ViewGroup)
        (0 until childCount).flatMap { getChildAt(it).descendants() } + this else listOf(this)

    @Test fun cancelClearsLockedDraftAndReturnsToUnlock() {
        vault.writeText("fixture")
        key.writeText("fixture key")
        Robolectric.buildActivity(MainActivity::class.java).setup().use { ctrl ->
            val a = ctrl.get()
            val decor = a.window.decorView
            val clock = shadowOf(Looper.getMainLooper())
            val busy = MainActivity::class.java.getDeclaredField("busy").apply { isAccessible = true }
            val end = System.nanoTime() + 3_000_000_000L
            while (busy.getBoolean(a) && System.nanoTime() < end) {
                Thread.sleep(5)
                clock.idle()
            }
            val views = decor.descendants()
            assertEquals(1, views.filterIsInstance<NativeMaterialButtonView>().size)
            val add = views.filterIsInstance<NativeSettingsRow>().single {
                it.isShown && it.contentDescription?.startsWith("Add login while locked") == true
            }
            val master = views.filterIsInstance<EditText>().single()
            master.setText("discard me")
            assertTrue(add.performClick())
            assertTrue(master.text.isEmpty())
            val fields = decor.descendants().filterIsInstance<EditText>()
            assertEquals(4, fields.size)
            fields.forEach { it.setText("synthetic") }
            val back = MainActivity::class.java.getDeclaredField("back").apply { isAccessible = true }
            (back.get(a) as Function0<*>).invoke()
            assertTrue(fields.all { it.text.isEmpty() })
            assertEquals("Master password", decor.descendants().filterIsInstance<EditText>().single().hint)
            assertEquals("fixture", vault.readText())
        }
    }
}
