package dev.mypass

import org.json.JSONArray

/** If the first item was removed, keep the next visible item at the original offset. */
internal class VaultPosition(private val first: Int, val top: Int, private val visible: List<String>) {
    fun resolve(count: Int, key: (Int) -> String?): Int {
        if (count == 0) return -1
        val fallback = first.coerceIn(0, count - 1)
        val anchor = visible.firstOrNull() ?: return fallback
        for (i in 0 until count) if (key(i) == anchor) return i
        if (visible.size == 1) return fallback

        // Only index the remaining visible rows when the original anchor disappeared.
        val priority = HashMap<String, Int>()
        for (i in visible.lastIndex downTo 1) priority[visible[i]] = i
        var best = visible.size
        var position = fallback
        for (i in 0 until count) {
            val rank = priority[key(i)] ?: continue
            if (rank == 1) return i
            if (rank < best) {
                best = rank
                position = i
            }
        }
        return position
    }
}

internal fun parseDuplicateGroups(response: JSONArray): List<List<String>> {
    val seen = HashSet<String>()
    return List(response.length()) { index ->
        val group = response.getJSONArray(index)
        check(group.length() >= 2)
        List(group.length()) { position ->
            val id = group.get(position) as String
            check(validLocalRef(id) && seen.add(id))
            id
        }
    }
}

/** Search applies to whole groups so the user can compare all matching copies. */
internal fun <T : Any> reviewGroups(groups: List<List<String>>, rows: Map<String, T>, matches: (T) -> Boolean) =
    groups.mapNotNull { ids ->
        ids.mapNotNull(rows::get).takeIf { it.size >= 2 && it.any(matches) }
    }
