package dev.mypass

import android.view.View
import android.view.ViewGroup
import android.widget.ListView
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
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

    private fun walk(view: View): Sequence<View> = sequence {
        yield(view)
        if (view is ViewGroup) for (index in 0 until view.childCount) yieldAll(walk(view.getChildAt(index)))
    }

    @Test fun tenRowsDisappearImmediatelyAndRollbackWithoutKeepingSelection() {
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            val activity = controller.get()
            val cls = MainActivity::class.java
            fun field(name: String) = cls.getDeclaredField(name).apply { isAccessible = true }
            val ids = (1..10).map { it.toString(16).padStart(32, '0') + "a".repeat(32) }
            field("currentRows").set(activity, ids.map { LoginRow(it, "Example", "", "", false, false) })
            cls.getDeclaredMethod("localCategories", String::class.java, String::class.java)
                .apply { isAccessible = true }.invoke(activity, "Logins", "")
            field("busy").setBoolean(activity, false)
            val root = activity.window.decorView
            val list = walk(root).filterIsInstance<ListView>().single()
            val pending = field("pendingTrash").get(activity) as PendingTrash
            @Suppress("UNCHECKED_CAST")
            val repaint = field("repaintList").get(activity) as () -> Unit
            fun first() = (list.adapter.getView(0, null, list) as ViewGroup).getChildAt(0)
            assertEquals(10, list.adapter.count)
            first().performLongClick()
            walk(root).first { it.tooltipText == "Select all visible items" }.performClick()
            assertTrue(first().isSelected)
            assertTrue(pending.begin(ids))
            repaint()
            assertEquals(0, list.adapter.count)
            assertFalse(field("busy").getBoolean(activity))
            assertFalse(pending.begin(ids))
            pending.complete(ids, false)
            repaint()
            assertEquals(10, list.adapter.count)
            assertFalse(first().isSelected)
            assertTrue(pending.begin(ids))
            pending.complete(ids, true)
            pending.refreshed(ids.toSet())
            repaint()
            assertEquals(0, list.adapter.count)
            pending.refreshed(emptySet())
            assertFalse(ids.first() in pending)
        }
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

    @Test fun longPressSelectsExactRowsWithoutOpeningThem() {
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            val activity = controller.get()
            val cls = MainActivity::class.java
            cls.getDeclaredField("currentRows").apply { isAccessible = true }.set(activity, listOf(
                LoginRow("01", "First", "", "", false, false),
                LoginRow("02", "Second", "", "", false, false),
                LoginRow("03", "Conflict", "", "", false, true)
            ))
            cls.getDeclaredMethod("localCategories", String::class.java, String::class.java)
                .apply { isAccessible = true }.invoke(activity, "Logins", "")
            cls.getDeclaredField("busy").apply { isAccessible = true }.setBoolean(activity, false)
            val root = activity.window.decorView
            val list = walk(root).filterIsInstance<ListView>().single()
            fun row(index: Int) = (list.adapter.getView(index, null, list) as ViewGroup).getChildAt(0)
            fun button(name: String) = walk(root).first { it.tooltipText == name }
            assertTrue(row(0).performLongClick())
            assertTrue(row(0).isSelected)
            assertFalse(row(1).isSelected)
            assertFalse(row(2).isLongClickable)
            row(1).performClick()
            assertTrue(row(1).isSelected)
            button("Move selected to Trash").performClick()
            assertTrue(button("Confirm move to Trash").isClickable)
            button("Cancel selection").performClick()
            assertFalse(row(0).isSelected)
            assertFalse(row(1).isSelected)
            assertFalse(cls.getDeclaredField("busy").apply { isAccessible = true }.getBoolean(activity))
        }
    }
}
