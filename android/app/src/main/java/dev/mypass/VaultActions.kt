package dev.mypass

import org.json.JSONArray

internal data class CleanupResult(val moved: Int, val restored: Int, val ambiguous: Int, val groups: Int) {
    companion object {
        fun decode(reply: JSONArray): CleanupResult? {
            if (reply.length() != 1) return null
            val item = reply.optJSONObject(0) ?: return null
            if (item.length() != 4) return null
            fun count(key: String) = (item.opt(key) as? Int)?.takeIf { it >= 0 }
            val groups = count("groups") ?: return null
            val ambiguous = count("ambiguous")?.takeIf { it <= groups } ?: return null
            return CleanupResult(count("moved") ?: return null, count("restored") ?: return null, ambiguous, groups)
        }
    }
}

internal fun batchChanged(reply: JSONArray): Boolean =
    reply.length() == 1 && reply.optJSONObject(0)?.let { it.length() == 1 && it.opt("changed") == true } == true

internal val sections = listOf("All items", "Logins", "Secure notes", "Cards", "Identities",
    "Authenticator", "Files", "Barcodes", "Archive", "Trash")
internal fun savedSection(value: String?) = value?.takeIf { it in sections }.orEmpty()
