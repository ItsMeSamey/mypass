package dev.mypass

import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TrashSelectionTest {
    @Test fun hideOlderTrashOnlyAffectsDeletedItemsAndCanBeReversed() {
        val key = "a".repeat(32)
        val id = key + "b".repeat(32)
        assertFalse(visibleTrashItem(id, true, null))
        assertTrue(visibleTrashItem(id, false, null))
        assertFalse(visibleTrashItem(id, true, setOf(key)))
        assertTrue(visibleTrashItem(id, false, setOf(key)))
        assertTrue(visibleTrashItem(id, true, setOf("c".repeat(32))))
        assertTrue(visibleTrashItem(id, true, emptySet()))
    }

    @Test fun filterAndSyncDiscardHiddenAndSupersededSelections() {
        val selected = TrashSelection()
        val id = "a".repeat(32)
        val original = id + "0".repeat(32)
        val later = id + "1".repeat(32)
        selected.selectAll(listOf(original, original, "hidden", "stay"))
        assertEquals(3, selected.count)
        selected.retain(listOf(later, "stay"))
        assertEquals(1, selected.count)
        assertFalse(later in selected)
        assertTrue("stay" in selected)
        selected.toggle("stay")
        assertEquals(0, selected.count)
    }

    @Test fun batchSupports4096ExactReferencesWithoutRaisingOtherFrameLimits() {
        val ids = (1..4096).map { it.toString(16).padStart(32, '0') + "b".repeat(32) }
        val command = org.json.JSONObject().put("op", "trashBatch").put("ids", org.json.JSONArray(ids))
        assertTrue(mobileCommand(command).size in 65537..(300 * 1024))
        assertTrue(mobileCommand(command.put("op", "restoreBatch")).size in 65537..(300 * 1024))
        assertThrows(IllegalStateException::class.java) { mobileCommand(command.put("op", "trash")) }
        val pending = PendingTrash()
        assertFalse(pending.begin(ids + "c".repeat(64)))
        assertTrue(pending.begin(ids))
    }
}
