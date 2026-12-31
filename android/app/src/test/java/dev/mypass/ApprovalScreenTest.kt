package dev.mypass

import android.app.Activity
import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.ScrollView
import dev.mypass.passkeys.ApprovalScreen
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowChoreographer
import org.robolectric.shadows.ShadowSystemClock
import smallthingz.ui.components.NativeMaterialButtonView
import smallthingz.ui.components.NativeSettingsRow
import smallthingz.ui.text.view.ParagraphView
import java.io.File
import java.time.Duration

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "w390dp-h720dp-mdpi")
class ApprovalScreenTest {
    private fun View.tree(): Sequence<View> = sequence {
        yield(this@tree)
        if (this@tree is ViewGroup) for (i in 0 until childCount) yieldAll(getChildAt(i).tree())
    }

    private fun frames() {
        repeat(18) {
            ShadowSystemClock.advanceBy(Duration.ofMillis(16))
            shadowOf(Looper.getMainLooper()).idle()
        }
    }

    private fun render(decor: View, name: String) {
        val target = System.getenv("MYPASS_RENDER_DIR") ?: return
        val bitmap = Bitmap.createBitmap(decor.width,decor.height,Bitmap.Config.ARGB_8888)
        decor.draw(Canvas(bitmap))
        File(target,"mypass-$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG,100,it) }
        bitmap.recycle()
    }

    @Test @Config(qualifiers = "w320dp-h480dp-night-mdpi")
    fun narrowFillApprovalScrollsWithoutHidingCancelOrTruncatingIdentity() {
        org.robolectric.RuntimeEnvironment.setFontScale(1.6f)
        try {
            Robolectric.buildActivity(Activity::class.java).setup().use { controller ->
                controller.windowFocusChanged(true)
                ShadowChoreographer.setPaused(true)
                ShadowChoreographer.setFrameDelay(Duration.ofMillis(16))
                val activity = controller.get()
                val decor = activity.window.decorView
                val ui = ApprovalScreen(activity, "Fill this login?") { true }
                val app = ui.group("Only for this app and signer")
                val name = "org.example.verylongapplicationname.android"
                ui.detail(app,"Requesting app",name)
                ui.detail(app,"Signing certificate","0123456789abcdef".repeat(4).chunked(16).joinToString("\n"))
                var confirmed = false
                ui.action("Confirm and fill") { confirmed = true }
                frames()
                val identity = decor.tree().filterIsInstance<ParagraphView>().single { it.getText() == name }
                assertTrue(identity.height > 32)
                val scroll = ui.page.parent as ScrollView
                scroll.fullScroll(View.FOCUS_DOWN)
                frames()
                render(decor,"narrow-fill")
                val confirm = decor.tree().filterIsInstance<NativeMaterialButtonView>().single()
                val visible = android.graphics.Rect()
                assertTrue(confirm.getGlobalVisibleRect(visible))
                assertEquals(confirm.height,visible.height())
                assertTrue(confirm.height >= 48)
                assertTrue(decor.tree().single { it.tooltipText == "Cancel" }.isShown)
                assertFalse(confirmed)
                assertTrue(confirm.performClick())
                assertTrue(confirmed)
                ui.clear()
            }
        } finally { org.robolectric.RuntimeEnvironment.setFontScale(1f) }
    }

    @Test fun choicesStayBelowOnePinnedHeaderAndRequireLiveConsent() {
        Robolectric.buildActivity(Activity::class.java).setup().use { controller ->
            controller.windowFocusChanged(true)
            ShadowChoreographer.setPaused(true)
            ShadowChoreographer.setFrameDelay(Duration.ofMillis(16))
            val activity = controller.get()
            val decor = activity.window.decorView
            var ready = false
            var selected = ""
            val ui = ApprovalScreen(activity,"Create a passkey") { ready }
            val summary = ui.group()
            ui.detail(summary,"Website","example.com")
            ui.detail(summary,"Requesting app","https://example.com · Chrome")
            ui.detail(summary,"Account","test@example.com")
            val choices = ui.group("Save passkey in")
            ui.choice(choices,"MyPass","Syncs when My Sync is connected") { selected = "vault" }
            ui.choice(choices,"This device only","Does not sync") { selected = "device" }
            frames()
            val cancel = decor.tree().single { it.tooltipText == "Cancel" }
            assertEquals("Cancel",cancel.contentDescription)
            val scroll = ui.page.parent as ScrollView
            assertFalse(scroll.tree().contains(cancel))
            val header = decor.tree().filterIsInstance<ParagraphView>().single { it.getText() == "Create a passkey" }
            assertTrue(header.isAccessibilityHeading)
            assertFalse(scroll.tree().contains(header))
            val rows = choices.tree().filterIsInstance<NativeSettingsRow>().toList()
            assertEquals(2,rows.size)
            assertTrue(rows.all { it.filterTouchesWhenObscured })
            assertFalse(decor.tree().any { it is NativeMaterialButtonView })
            render(decor,"passkey-approval")
            rows.first().performClick()
            assertEquals("",selected)
            ready = true
            assertTrue(rows.last().performClick())
            assertEquals("device",selected)
            repeat(24) { ui.choice(choices,"Login $it","MyPass") {} }
            frames()
            scroll.scrollTo(0,800)
            assertTrue(scroll.scrollY > 0)
            assertTrue(cancel.isShown)
            ui.clear()
            ui.heading("Unlock MyPass")
            val password = ui.password("MyPass vault password")
            assertFalse(password.isSaveEnabled)
            assertTrue(password.filterTouchesWhenObscured)
            password.setText("synthetic")
            ui.clear()
            assertEquals(0,password.length())
            assertEquals(0,scroll.scrollY)
            ui.heading("Fill this login?")
            val login = ui.group()
            ui.detail(login,"Login","Example")
            ui.detail(login,"Username","test@example.com")
            val app = ui.group("Only for this app and signer")
            ui.detail(app,"Requesting app","org.example.app")
            ui.detail(app,"Signing certificate","0123456789abcdef".repeat(4).chunked(16).joinToString("\n"))
            ui.action("Confirm and fill") { selected = "confirmed" }
            frames()
            assertEquals("Fill this login?",header.getText())
            val confirm = decor.tree().filterIsInstance<NativeMaterialButtonView>().single()
            assertTrue(confirm.filterTouchesWhenObscured)
            render(decor,"fill-approval")
            assertTrue(cancel.performClick())
            frames()
            assertTrue(activity.isFinishing)
            assertEquals("device",selected)
        }
    }
}
