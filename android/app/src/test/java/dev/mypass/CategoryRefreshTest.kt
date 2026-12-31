package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class CategoryRefreshTest {
    @Test fun foldersOnlyRequestRelevantSources() {
        for (folder in listOf("", "Archive", "Trash")) {
            val view = CategoryScope(folder)
            assertTrue(view.codes && view.notes && view.imported && view.logins)
            assertTrue(LocalKind.entries.all(view::includes))
        }
        for (folder in listOf("Logins", "Duplicates")) {
            val view = CategoryScope(folder)
            assertTrue(view.imported && view.logins)
            assertTrue(view.wants("Logins", false, false))
            assertFalse(view.notes || view.codes || LocalKind.entries.any(view::includes))
        }
        assertFalse(CategoryScope("Barcodes").imported)
        assertTrue(CategoryScope("Authenticator").wants("Logins", false, true))
        assertFalse(CategoryScope("Authenticator").wants("Logins", false, false))
        assertTrue(CategoryScope("Files").wants("Secure notes", true, false))
        assertFalse(CategoryScope("Files").wants("Secure notes", false, false))
        assertTrue(CategoryScope("Cards").includes(LocalKind.Card))
        assertFalse(CategoryScope("Cards").includes(LocalKind.Identity))
    }

    @Test fun echoesDoNotReloadButNewRemoteOrReplacedWriterDoes() {
        val changes = SnapshotChanges()
        val local = "a".repeat(64).toByteArray()
        val remote = "b".repeat(64).toByteArray()
        val first = byteArrayOf(1)
        val second = byteArrayOf(2)
        assertFalse(changes.publish(local, emptyList(), first))
        assertFalse(changes.publish(local, listOf(local + first), second))
        assertTrue(changes.publish(local, listOf(local + second, remote + first), second))
        assertFalse(changes.publish(local, listOf(remote + first, local + second), second))
        assertTrue(changes.publish(local, listOf(remote + second, local + second), second))
        assertTrue(changes.publish(local, listOf(remote + second, local + first), second))
    }

    @Test fun syncWaitsForEveryBatchButNotForHiddenCommittedRows() {
        val pending = PendingTrash()
        assertTrue(pending.begin(listOf("one")))
        assertTrue(pending.begin(listOf("two")))
        pending.complete(listOf("one"), true)
        assertTrue(pending.inFlight)
        pending.complete(listOf("two"), false)
        assertFalse(pending.inFlight)
        assertTrue("one" in pending)
        assertFalse("two" in pending)
    }
}
