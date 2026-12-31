package dev.mypass

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

internal enum class SearchBy(val label: String) { ALL("All"), SITE("Site"), DOMAIN("Domain"), USER("Username") }

internal class VaultSearch(val name: String, val user: String = "", origin: String = "") {
    private val url = when {
        origin.isBlank() -> null
        "://" in origin -> origin.toHttpUrlOrNull()
        else -> "https://$origin".toHttpUrlOrNull()
    }
    val site = url?.host.orEmpty()
    private val domain by lazy { url?.topPrivateDomain() ?: site }

    fun group(by: SearchBy) = when (by) {
        SearchBy.ALL -> name
        SearchBy.SITE -> site
        SearchBy.DOMAIN -> domain
        SearchBy.USER -> user
    }

    fun matches(by: SearchBy, query: String): Boolean {
        if (by == SearchBy.ALL) return name.contains(query, true) ||
            user.contains(query, true) || site.contains(query, true)
        val key = group(by)
        return key.isNotBlank() && key.contains(query, true)
    }
}

/** Folds belong to a screen, not the vault. New searches reveal their matches. */
internal class VaultFolds {
    private val folded = mutableSetOf<String>()
    private val filtered = mutableSetOf<String>()
    private var searching = false

    fun queryChanged(hasQuery: Boolean) {
        filtered.clear()
        searching = hasQuery
    }

    private val current get() = if (searching) filtered else folded
    operator fun contains(key: String) = key in current
    fun toggle(key: String) {
        if (!current.remove(key)) current.add(key)
    }
}
