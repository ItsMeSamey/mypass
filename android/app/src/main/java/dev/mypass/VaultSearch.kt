package dev.mypass

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.util.Locale

internal enum class SearchBy(val label: String) { ALL("All"), SITE("Site"), DOMAIN("Domain"), USER("Username") }

internal fun foldSearch(value: String) = value.uppercase(Locale.ROOT).lowercase(Locale.ROOT)

internal fun parseSite(raw: String): HttpUrl? {
    val value = raw.trim()
    if (value.isEmpty()) return null
    return (if ("://" in value) value else "https://$value")
        .toHttpUrlOrNull()?.takeIf { it.username.isEmpty() && it.password.isEmpty() }
}

internal class VaultSearch(val name: String, val user: String = "", origin: String = "", login: Boolean = false) {
    val site: String
    private val domain: String
    val label: String
    private val siteKeys: List<String>
    private val domainKeys: List<String>
    private val userKey: String
    private val allKeys: List<String>

    init {
        // Keep parsed URLs and their paths and queries out of the retained search index.
        val sites = linkedSetOf<String>()
        val domains = linkedSetOf<String>()
        if (origin.isNotEmpty()) for (line in origin.lineSequence()) {
            val url = parseSite(line) ?: continue
            val host = url.host.trimEnd('.')
            if (host.isNotEmpty()) sites.add(host)
            val root = (url.topPrivateDomain() ?: url.host).trimEnd('.')
            if (root.isNotEmpty()) domains.add(root)
        }
        site = sites.firstOrNull().orEmpty()
        domain = domains.firstOrNull().orEmpty()
        label = if (login) site.ifEmpty { user.ifEmpty { "Login" } } else name
        siteKeys = sites.map(::foldSearch)
        domainKeys = if (sites.size == 1 && sites == domains) siteKeys else domains.map(::foldSearch)
        userKey = foldSearch(user)
        allKeys = buildSet {
            addAll(siteKeys)
            if (domainKeys !== siteKeys) addAll(domainKeys)
            add(userKey)
            if (!login || site.isEmpty()) add(foldSearch(name))
            if (login && site.isEmpty() && user.isEmpty()) add(foldSearch(label))
        }.toList()
    }

    fun group(by: SearchBy) = when (by) {
        SearchBy.ALL -> label
        SearchBy.SITE -> site
        SearchBy.DOMAIN -> domain
        SearchBy.USER -> user
    }

    fun rank(by: SearchBy, query: SearchText): Int {
        val keys = when (by) {
            SearchBy.ALL -> allKeys
            SearchBy.SITE -> siteKeys
            SearchBy.DOMAIN -> domainKeys
            SearchBy.USER -> return if (userKey.isEmpty()) 4 else query.rankFolded(userKey)
        }
        // Site and domain keys are nonempty by construction. ALL permits empty keys.
        var best = 4
        for (index in keys.indices) {
            best = query.rankFolded(keys[index], best)
            if (best == 0) break
        }
        return best
    }

    fun matches(by: SearchBy, query: String, fuzzy: Boolean = false) = rank(by, SearchText(query, fuzzy)) < 4
}

internal fun loginDisplay(origin: String, username: String): String {
    for (line in origin.lineSequence()) {
        val host = parseSite(line)?.host?.trimEnd('.') ?: continue
        if (host.isNotEmpty()) return host
    }
    return username.ifEmpty { "Login" }
}

/** Exact/prefix/substring first; bounded one-edit fuzzy substring second.
 * Adjacent transposition is one edit (chbs matches cbhs). */
internal class SearchText(query: String, private val fuzzy: Boolean) {
    private val needle = foldSearch(query.trim())
    val isEmpty get() = needle.isEmpty()
    fun rank(value: String): Int = rankFolded(foldSearch(value))
    // Only run comparisons that could improve an earlier key's rank.
    fun rankFolded(text: String, best: Int = 4): Int {
        if (text == needle) return 0
        if (best > 1 && text.startsWith(needle)) return 1
        if (best > 2 && text.contains(needle)) return 2
        return if (best > 3 && fuzzy && typo(text)) 3 else best
    }
    private fun typo(text: String): Boolean {
        val n = needle.length
        if (n !in 3..128 || text.length+1<n) return false
        fun remainder(t: Int, q: Int): Boolean =
            t<=text.length && text.regionMatches(t,needle,q,n-q)
        for (start in 0..text.length-n+1) {
            // With one edit, at least one of the first two query characters
            // must occur in the first two candidate positions. Both exist
            // because n >= 3 and the loop leaves at least n - 1 characters.
            if (text[start] != needle[0] && text[start] != needle[1] &&
                text[start+1] != needle[0] && text[start+1] != needle[1]) continue
            var i=0
            while (i<n && start+i<text.length && text[start+i]==needle[i]) ++i
            if (i==n) return true
            val t=start+i
            if (remainder(t,i+1)) return true
            if (t>=text.length) continue
            if (remainder(t+1,i+1) || remainder(t+1,i)) return true
            if (i+1<n && t+1<text.length && text[t]==needle[i+1] &&
                text[t+1]==needle[i] && remainder(t+2,i+2)) return true
        }
        return false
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
