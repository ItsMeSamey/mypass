package dev.mypass

import android.content.ClipboardManager
import android.content.Context
import android.os.Looper
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.time.Duration

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ClipboardFocusActivityTest {
    @Test fun actualActivityRegainClearsItsExpiredClipboardAfterFocusWasLost() {
        val app = RuntimeEnvironment.getApplication()
        // Owned fresh test process only, never start a real personal vault.
        check(app.noBackupFilesDir.canonicalFile.toPath().startsWith(java.io.File(System.getProperty("java.io.tmpdir")).canonicalFile.toPath()))
        val clipboard = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val main = shadowOf(Looper.getMainLooper())
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        val activity = controller.get()
        try {
            controller.windowFocusChanged(true)
            main.idle()
            assertTrue("real Activity must be focused", activity.hasWindowFocus())
            val copy = MainActivity::class.java.getDeclaredMethod("copySecret", CharArray::class.java, VerificationWindow::class.java)
                .apply { isAccessible = true }
            val owned = "owned synthetic clipboard only".toCharArray()
            try { copy.invoke(activity, owned, null) } finally { owned.fill('\u0000') }
            assertTrue(clipboard.hasPrimaryClip())
            controller.windowFocusChanged(false)
            main.idle()
            assertFalse("real Activity must lose focus", activity.hasWindowFocus())
            main.idleFor(Duration.ofSeconds(31))
            assertTrue("do not clear while unfocused", clipboard.hasPrimaryClip())
            controller.windowFocusChanged(true)
            main.idle()
            assertTrue("real Activity focus returned", activity.hasWindowFocus())
            assertFalse("expired own clipboard must be cleared on regain", clipboard.hasPrimaryClip())
        } finally {
            controller.pause().stop().destroy()
            clipboard.clearPrimaryClip()
        }
    }
}
