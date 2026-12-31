package dev.mypass

import org.json.JSONArray

/** If the first item was removed, keep the next visible item at the original offset. */
internal class VaultPosition(private val first: Int, val top: Int, private val visible: List<String>) {
    fun resolve(count: Int, key: (Int) -> String?): Int {
        if (count == 0) return -1
        for (id in visible) {
            val index = (0 until count).firstOrNull { key(it) == id }
            if (index != null) return index
        }
        return first.coerceIn(0, count - 1)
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
