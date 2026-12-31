package dev.mypass

import android.content.Intent
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class NoteFilesTest {
    private val id = "ab".repeat(32)

    @Test fun pickerSupportsAllFileTypesWithoutSupplyingAPath() {
        val pick = filePicker(null)
        assertEquals(Intent.ACTION_OPEN_DOCUMENT, pick.action)
        assertEquals("*/*", pick.type)
        assertTrue(pick.hasCategory(Intent.CATEGORY_OPENABLE))
        val save = filePicker(NoteFile(id, "image.png", 42))
        assertEquals(Intent.ACTION_CREATE_DOCUMENT, save.action)
        assertEquals("image.png", save.getStringExtra(Intent.EXTRA_TITLE))
        assertNull(save.data)
    }

    @Test fun maximumSlashHeavyUploadFitsWithoutRaisingOrdinaryBounds() {
        val body = Base64.getEncoder().encodeToString(ByteArray(MAX_NOTE_FILE) { -1 })
        val packet = JSONObject().put("op", "attach").put("title", "fixture").put("id", id).put("body", body)
        val sent = mobileCommand(packet)
        assertTrue(sent.size < FILE_FRAME)
        assertEquals(body, JSONObject(String(sent)).getString("body"))
        assertThrows(IllegalStateException::class.java) { mobileCommand(packet.put("op", "saveNote")) }
    }

    @Test fun fullSizeNoteSurvivesJsonEscapingWithoutRaisingOtherCommandBounds() {
        val value = "\u0000".repeat(65_536)
        val packet = JSONObject().put("op", "saveNote").put("title", "Note").put("password", value)
        val bytes = mobileCommand(packet)
        assertTrue(bytes.size in 65_537..LOCAL_REPLY_LIMIT)
        assertTrue(JSONObject(String(bytes)).getString("password") == value)
        assertThrows(IllegalStateException::class.java) { mobileCommand(packet.put("op", "readNote")) }
    }

    @Test fun onlyValidMetadataCanReachThePicker() {
        val record = JSONObject().put("name", "note.pdf").put("id", id).put("size", 0)
        assertEquals(id, JSONArray().put(record).checkedFiles().fileList().single().id)
        for (name in listOf(".", "..", " ", "a/b", "a\\b", "a\u0000b", "é".repeat(128))) {
            assertFalse(validFileName(name))
        }
        assertThrows(IllegalArgumentException::class.java) { NoteFile(id, "oversize", MAX_NOTE_FILE + 1) }
        assertThrows(IllegalArgumentException::class.java) { NoteFile(id.take(32), "invalid", 1) }
        for (error in listOf("stale_note", "invalid", "missing", "too_large", "unavailable")) {
            assertThrows(FileFailure::class.java) { JSONArray().put(JSONObject().put("error", error)).checkedFiles() }
        }
    }

    @Test fun oldNotesAndBarcodesKeepTheirPrefixesOnEdit() {
        for (prefix in listOf("[Asset] ", "[Key] ", "")) {
            val row = NoteRow(id, prefix + "Example", false, false, true)
            assertEquals("Secure notes", row.kind.label)
            assertEquals(row.raw, row.kind.prefix + row.title)
            assertTrue(row.hasFiles)
        }
        val barcode = NoteRow(id, "Barcode: Grocery", false, false)
        assertEquals("Barcodes", barcode.kind.label)
        assertEquals("Grocery", barcode.title)
    }
}
