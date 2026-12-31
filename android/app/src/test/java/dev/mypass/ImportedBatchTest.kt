package dev.mypass

import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import java.io.File
import java.nio.file.Files
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w390dp-h720dp-mdpi")
class ImportedBatchTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val grant = "A".repeat(22)
    private val id = "a".repeat(64)
    private val setup = "otpauth://totp/Fixture:alex?secret=GEZDGNBVGY3TQOJQ"

    private fun spec(type: String, kind: Int = 0, index: Int = 0, initial: String? = null,
                     present: Boolean = true, hidden: Boolean = false): ImportedEdit {
        val selector = JSONObject().put("type", type)
        if (type == "field") selector.put("kind", kind)
        if (type in setOf("field", "website", "custom")) selector.put("index", index)
        val view = JSONObject().put("label", type).put("concealed", hidden).put("present", present)
            .put("value", initial ?: JSONObject.NULL).put("name", JSONObject.NULL)
            .put("field_type", if (hidden && type == "custom") 1 else JSONObject.NULL)
            .put("flag", type == "favorite").put("default_match", JSONObject.NULL).put("match_mode", JSONObject.NULL)
        return ImportedEdit(selector, JSONObject().put("grant", grant).put("view", view))
    }

    @Test fun attachAuthenticatorDoesNotResubmitAnyOtherField() {
        val optional = spec("totp", hidden = true, present = false)
        val fields = listOf(spec("title", initial = "Mail"), spec("field", 1, initial = "line 1\nline 2"),
            spec("field", 2, initial = "alex"), spec("field", 3, hidden = true), spec("favorite"),
            spec("website", initial = "https://example.org"), spec("website", index = 1, present = false),
            spec("custom", hidden = true), spec("custom", index = 1, present = false), optional)
        val changes = fields.mapNotNull { it.change(if (it === optional) setup else it.initial) }
        val change = changes.single()
        assertEquals(2, change.length())
        assertEquals("totp", change.getString("type"))
        assertEquals(setup, change.getString("value"))
        val existing = spec("totp", hidden = true)
        assertNull(existing.change(""))
        assertTrue(requireNotNull(existing.change("", remove = true)).isNull("value"))
        assertEquals(setup, existing.change(setup)?.getString("value"))
    }

    @Test fun preserveNullValuesAndNeverInterpretModeChangesAsRemoval() {
        val custom = spec("custom", index = 4)
        val rename = requireNotNull(custom.change("", nextName = "Alias"))
        assertTrue(rename.has("value") && rename.isNull("value"))
        val update = requireNotNull(custom.change("Example"))
        assertTrue(update.has("name") && update.isNull("name"))
        val empty = spec("custom", initial = "")
        assertEquals("", empty.change("", nextName = "Alias")?.getString("value"))
        val website = spec("website")
        assertNull(website.change(""))
        assertThrows(IllegalArgumentException::class.java) { website.change("", nextMatch = 0) }
        val removed = requireNotNull(website.change("", remove = true))
        assertTrue(removed.has("uri") && removed.isNull("uri"))
    }

    @Test fun supplementalFieldsFavoriteAndSecretRenameRetainTypes() {
        val hidden = spec("custom", index = 4, hidden = true)
        val renamed = requireNotNull(hidden.change("", nextName = "Private"))
        assertTrue(renamed.getBoolean("preserve_value"))
        assertFalse(renamed.getBoolean("remove"))
        assertTrue(renamed.isNull("value"))
        assertEquals(1, renamed.getInt("field_type"))
        assertEquals(4, renamed.getInt("index"))
        assertThrows(IllegalArgumentException::class.java) { hidden.change("", nextType = 0) }
        val supplemental = requireNotNull(spec("field", 7, 8, hidden = true).change("fixture"))
        assertEquals(7, supplemental.getInt("kind"))
        assertEquals(8, supplemental.getInt("index"))
        val favorite = requireNotNull(spec("favorite").change("", nextFavorite = false))
        assertEquals(false, favorite.get("value"))
    }

    @Test fun staleGrantRequiresFreshVerificationWithoutReplayingTheMutation() {
        val edits = JSONArray().put(spec("totp", hidden = true).change(setup))
        val calls = mutableListOf<String>()
        val stale = importedBatch(id, grant, null, edits) { action, request ->
            calls.add(action)
            assertEquals(id, request.getString("id"))
            assertEquals(grant, request.getString("grant"))
            assertFalse(request.has("proof"))
            JSONObject().put("error", "stale_portable")
        }
        assertEquals("stale_portable", stale.getString("error"))
        assertEquals(listOf("edit_batch"), calls)
        calls.clear()
        val proof = "synthetic proof".toCharArray()
        try {
            val denied = importedBatch(id, null, proof, edits) { action, request ->
                calls.add(action)
                assertEquals(id, request.getString("id"))
                assertTrue(request.has("proof"))
                assertFalse(request.has("edits"))
                JSONObject().put("error", "authentication")
            }
            assertEquals("authentication", denied.getString("error"))
            assertEquals(listOf("edit_form"), calls)
            for (verification in listOf(null, proof)) {
                calls.clear()
                val refreshed = "B".repeat(21) + "Q"
                val result = importedBatch(id, null, verification, edits) { action, request ->
                    calls.add(action)
                    assertEquals(id, request.getString("id"))
                    if (action == "edit_form") {
                        assertEquals(verification != null, request.has("proof"))
                        JSONObject().put("grant", refreshed)
                    } else {
                        assertFalse(request.has("proof"))
                        assertEquals(refreshed, request.getString("grant"))
                        assertEquals(1, request.getJSONArray("edits").length())
                        assertEquals("totp", request.getJSONArray("edits").getJSONObject(0).getString("type"))
                        JSONObject().put("changed", true)
                    }
                }
                assertTrue(result.getBoolean("changed"))
                assertEquals(listOf("edit_form", "edit_batch"), calls)
            }
        } finally { proof.fill(0.toChar()) }
    }

    private fun View.walk(): Sequence<View> = sequence {
        yield(this@walk)
        if (this@walk is ViewGroup) for (i in 0 until childCount) yieldAll(getChildAt(i).walk())
    }

    @Test @GraphicsMode(GraphicsMode.Mode.NATIVE)
    fun initialRenderingNeverTruncatesFieldsWhenAddingAnAuthenticator() {
        val note = "line one\n" + "n".repeat(6000) + "!"
        val custom = "x".repeat(6000) + "!"
        val rows = JSONArray()
        for (spec in listOf(spec("title", initial = "Mail"), spec("field", 2, initial = "alex"),
            spec("field", 3, hidden = true), spec("totp", present = false, hidden = true),
            spec("field", 1, initial = note), spec("custom", initial = custom), spec("favorite"))) {
            rows.put(JSONObject().put("selector", spec.selector).put("label", spec.type).put("view", spec.view))
        }
        val form = JSONObject().put("grant", grant).put("editors", rows)
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            val activity = controller.get()
            val method = activity.javaClass.getDeclaredMethod("importedEditor", String::class.java, JSONObject::class.java,
                Boolean::class.javaPrimitiveType, Function0::class.java, Function0::class.java, AuthenticatorTransfer.Account::class.java).apply { isAccessible = true }
            val back: () -> Unit = {}
            method.invoke(activity, id, form, false, back, back, null)
            val views = activity.window.decorView.walk().toList()
            assertTrue(views.any { it.tooltipText == "Set up authenticator" })
            assertTrue(views.any { it.tooltipText == "Save" })
            val inputs = views.filterIsInstance<EditText>().map { it.text.toString() }
            assertTrue("Notes truncated during binding", note in inputs)
            assertTrue("Custom value truncated during binding", custom in inputs)
        }
    }

    /** Use the production mobile command parser. A native login is deliberately
     * not portable, so both commands must report a recoverable stale selection. */
    @Test fun strictRustParserAcceptsAllEditVariantsWithoutRetiringTheSession() {
        val actor = System.getenv("MYPASS_TEST_ACTOR").orEmpty()
        assumeTrue("Set MYPASS_TEST_ACTOR to the host mypass-sync build", actor.isNotEmpty())
        require(File(actor).isAbsolute && File(actor).canExecute())
        val dir = Files.createTempDirectory(app.cacheDir.toPath(), "batch-").toFile()
        val original = app.applicationInfo.nativeLibraryDir
        try {
            Files.createSymbolicLink(dir.resolve("libmypass.so").toPath(), File(actor).toPath())
            app.applicationInfo.nativeLibraryDir = dir.path
            LoginSession.probe(app) { session ->
                session.unlock("synthetic vault".toCharArray(), true)
                val source = session.save(null, "Mail", "https://example.org", "alex", "fixture".toCharArray())!!.single()
                val edits = JSONArray().put(spec("title", initial = "Mail").change("Mailbox"))
                    .put(spec("field", 1).change("line one\nline two"))
                    .put(spec("field", 3, hidden = true).change("replacement"))
                    .put(spec("totp", hidden = true).change(setup))
                    .put(spec("favorite").change("", nextFavorite = false))
                    .put(spec("website", present = false).change("https://example.org"))
                    .put(spec("custom", hidden = true).change("", nextName = "Alias"))
                for (token in listOf(null, grant)) {
                    val result = session.saveImported(source.id, token, null, edits)
                    assertEquals("stale_portable", result.getString("error"))
                    assertTrue(session.active())
                }
                assertEquals(source, session.logins().single())
            }
        } finally {
            app.applicationInfo.nativeLibraryDir = original
            dir.deleteRecursively()
        }
    }
}
