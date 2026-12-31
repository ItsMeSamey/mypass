package dev.mypass

/** Exact item revisions only. A refresh or filter change cannot retarget a selection. */
internal class TrashSelection {
    private val ids = linkedSetOf<String>()
    val count get() = ids.size
    operator fun contains(id: String) = id in ids

    fun toggle(id: String) {
        if (!ids.remove(id)) ids.add(id)
    }

    fun selectAll(visible: Collection<String>) {
        ids.clear()
        ids.addAll(visible)
    }

    fun retain(visible: Collection<String>) { ids.retainAll(visible.toSet()) }
    fun clear() = ids.clear()
}

// null means the device filter is enabled but the age list is still loading.
internal fun visibleTrashItem(id: String, deleted: Boolean, hidden: Set<String>?) =
    !deleted || (hidden != null && id.take(32) !in hidden)

/** Never mutate the source list. Keep exact pending revisions out of all
 * refreshes until the vault rejects them or returns the committed snapshot. */
internal class PendingTrash {
    private val hidden = mutableSetOf<String>()
    private val committed = mutableSetOf<String>()
    val inFlight get() = hidden.size > committed.size
    operator fun contains(id: String) = id in hidden

    fun begin(ids: List<String>): Boolean {
        if (ids.size !in 1..4096 || ids.any { it in hidden } || ids.distinct().size != ids.size) return false
        hidden.addAll(ids)
        return true
    }

    fun complete(ids: List<String>, changed: Boolean) {
        if (changed) committed.addAll(ids) else hidden.removeAll(ids.toSet())
    }

    fun refreshed(live: Set<String>) {
        val done = committed - live
        hidden.removeAll(done)
        committed.removeAll(done)
    }

    fun clear() { hidden.clear(); committed.clear() }
}
