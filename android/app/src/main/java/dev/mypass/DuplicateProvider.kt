package dev.mypass

import android.os.SystemClock
import app.smallthingz.mcp.provider.McpInputs
import app.smallthingz.mcp.provider.McpProviderService
import app.smallthingz.mcp.provider.McpTool
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/** A short-lived review snapshot. No vault handle, item IDs or password-derived values. */
internal object DuplicateReview {
    class Group(val site: String, val user: String, val count: Int) {
        val id = UUID.randomUUID().toString()
    }
    private var groups = emptyList<Group>()
    private var deadline = 0L

    @Synchronized fun publish(rows: List<Group>) {
        groups = rows.toList()
        deadline = SystemClock.elapsedRealtime() + 120_000
    }

    @Synchronized fun clear() {
        groups = emptyList()
        deadline = 0
    }

    @Synchronized fun page(offset: Long): JSONObject? {
        if (SystemClock.elapsedRealtime() >= deadline) clear()
        if (groups.isEmpty() || offset !in 0L..groups.size.toLong()) return null
        val page = JSONArray()
        for (group in groups.drop(offset.toInt()).take(8)) {
            page.put(JSONObject().put("group", group.id).put("domain", group.site)
                .put("username", group.user).put("copies", group.count))
        }
        return JSONObject().put("groups", page).put("total", groups.size)
            .put("redundantCopies", groups.sumOf { it.count - 1 })
            .put("next", (offset + page.length()).takeIf { it < groups.size } ?: JSONObject.NULL)
    }
}

class DuplicateProvider : McpProviderService() {
    override fun registeredTools() = listOf(
        McpTool.action("list_duplicate_logins",
            "Read the shared review of matching logins. Includes usernames, domains and counts. No passwords or edits.",
            "1", McpInputs.none().integer("offset", "Start at zero, then use next.")) { call, input ->
            call.requireAccess()
            val page = DuplicateReview.page(input.integer("offset"))
            if (page == null) McpTool.error("No shared review at that offset.", "unavailable")
            else McpTool.result("Shared duplicate login groups.", page)
        }
    )
}
