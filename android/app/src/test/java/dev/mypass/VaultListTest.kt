package dev.mypass

import org.json.JSONArray
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class VaultListTest {
    @Test fun restorePrefersEarlierVisibleKeysInAtMostTwoPasses() {
        val saved = VaultPosition(5, 0, List(20) { "item$it" })
        val rows = List(1000) { if (it == 900) "item18" else "item19" }
        var calls = 0
        assertEquals(900, saved.resolve(rows.size) { calls++; rows[it] })
        assertTrue(calls <= 2 * rows.size)
        assertEquals(0, saved.resolve(3) { "item19" })
        assertEquals(5, saved.resolve(10) { null })
    }

    @Test fun scrollAnchorSurvivesDeleteAndReload() {
        val saved = VaultPosition(7, -16, listOf("a", "b", "c"))
        fun restore(vararg keys: String) = saved.resolve(keys.size) { keys[it] }
        assertEquals(2, restore("new", "x", "a", "b"))
        assertEquals(1, restore("x", "c", "other"))
        assertEquals(1, restore("x", "other"))
        assertEquals(-1, restore())
        assertEquals(-16, saved.top)
    }

    @Test fun matchesDisplayTheWholeGroupAndNeverSubstituteRevisions() {
        val groups = listOf(listOf("first", "other"), listOf("old", "third"))
        val rows = mapOf("first" to "Mail", "other" to "Personal", "new" to "Mail", "third" to "Mail")
        assertEquals(listOf(listOf("Mail", "Personal")), reviewGroups(groups, rows) { it == "Mail" })
        assertTrue(reviewGroups(groups, rows) { it == "Unrelated" }.isEmpty())
    }

    @Test fun duplicateGroupsRequireDistinctExactReferences() {
        val a = "ab".repeat(32)
        val b = "cd".repeat(32)
        fun group(vararg ids: String) = JSONArray().put(JSONArray(ids.toList()))
        assertEquals(listOf(listOf(a, b)), parseDuplicateGroups(group(a, b)))
        assertTrue(parseDuplicateGroups(JSONArray()).isEmpty())
        for (invalid in listOf(group(a), group(a, a), group(a, b.take(32)), group(a, "0".repeat(64)))) {
            assertTrue(runCatching { parseDuplicateGroups(invalid) }.isFailure)
        }
    }
}
