package dev.mypass

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ImportedEditTest {
    private val id = "1".repeat(64)
    private val token = "A".repeat(22)
    private fun editor(selector: String, concealed: Boolean = false, extra: JSONObject = JSONObject()) =
        ImportedEdit(JSONObject(selector), JSONObject().put("grant", token).put("view", extra
            .put("present", true).put("concealed", concealed).put("value", "fixture")))

    @Test fun passwordNeverPrefilledAndClearingIsExplicit() {
        val edit = editor("""{"type":"field","kind":3,"index":0}""", true)
        assertEquals("", edit.initial)
        assertThrows(IllegalArgumentException::class.java) { edit.commit(id, "") }
        val result = edit.commit(id, "new value")
        assertEquals(id, result.getString("id"))
        assertEquals(token, result.getString("grant"))
        assertFalse(result.has("proof"))
        val change = result.getJSONObject("edit")
        assertEquals(3, change.getInt("kind"))
        assertEquals(0, change.getInt("index"))
        assertEquals("new value", change.getString("value"))
        assertTrue(edit.commit(id, "", clear = true).getJSONObject("edit").isNull("value"))
    }

    @Test fun websiteSupportsExactFallbackInheritedAndRemoval() {
        val selector = """{"type":"website","index":2}"""
        val website = editor(selector)
        assertEquals(3, website.match)
        assertThrows(IllegalArgumentException::class.java) { website.commit(id, "https://example.org", mode = -1) }
        val inherited = editor(selector, extra = JSONObject().put("default_match", 1))
        val next = inherited.commit(id, "https://example.org").getJSONObject("edit")
        assertEquals(2, next.getInt("index"))
        assertTrue(next.isNull("match_mode"))
        assertEquals("https://example.org", next.getString("uri"))
        val removed = website.commit(id, "", clear = true).getJSONObject("edit")
        assertTrue(removed.isNull("uri") && removed.isNull("match_mode"))
    }

    @Test fun hiddenCustomRenameKeepsItsValueConcealed() {
        val edit = editor("""{"type":"custom","index":5}""", true)
        val kept = edit.commit(id, "", keep = true, fieldType = 1, name = "Updated").getJSONObject("edit")
        assertTrue(kept.getBoolean("preserve_value"))
        assertTrue(kept.isNull("value"))
        assertEquals("Updated", kept.getString("name"))
        assertThrows(IllegalArgumentException::class.java) { edit.commit(id, "", keep = true, fieldType = 0) }
        val removed = edit.commit(id, "", clear = true).getJSONObject("edit")
        assertTrue(removed.getBoolean("remove"))
        assertFalse(removed.getBoolean("preserve_value"))
        for (field in listOf("name", "field_type", "value")) assertTrue(removed.isNull(field))
    }

    @Test fun titleNotesFavoriteAndSetupKeyStayTyped() {
        assertThrows(IllegalArgumentException::class.java) { editor("""{"type":"title"}""").commit(id, "  ") }
        assertTrue(editor("""{"type":"favorite"}""").commit(id, "", favorite = true)
            .getJSONObject("edit").getBoolean("value"))
        val note = editor("""{"type":"field","kind":1,"index":0}""")
        assertTrue(note.notes)
        assertEquals("a\nb", note.commit(id, "a\nb").getJSONObject("edit").getString("value"))
        val key = editor("""{"type":"totp"}""", true)
        assertThrows(IllegalArgumentException::class.java) { key.commit(id, "x".repeat(8193)) }
        assertTrue(key.commit(id, "", clear = true).getJSONObject("edit").isNull("value"))
    }
}
