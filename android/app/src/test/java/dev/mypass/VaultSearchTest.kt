package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class VaultSearchTest {
    @Test fun displayAndIndexAgreeOnFirstUsableHost() {
        val origins = "  \nhttps://ignored@example.test/\n Example.COM. \nsecond.test"
        val row = VaultSearch("Old", "Account", origins, login = true)
        assertEquals("example.com", loginDisplay(origins, "Account"))
        assertEquals(row.label, loginDisplay(origins, "Account"))
        assertTrue(row.matches(SearchBy.SITE, "second.test"))
        assertFalse(row.matches(SearchBy.ALL, "ignored"))
        assertEquals("Account", loginDisplay("https://ignored@example.test/", "Account"))
        val unnamed = VaultSearch("Old", login = true)
        assertTrue(unnamed.matches(SearchBy.ALL, "Login"))
        assertTrue(unnamed.matches(SearchBy.ALL, "Old"))
    }

    @Test fun fuzzyWindowKeepsAllLeadingEditsAndShortestTail() {
        val query = SearchText("abc", true)
        for (key in listOf("xbc", "bc", "bac", "axbc", "ac", "zzbc", "zzbac"))
            assertEquals(key, 3, query.rank(key))
        for (key in listOf("zz", "zzz", "xxc", "c"))
            assertEquals(key, 4, query.rank(key))
    }

    @Test fun fuzzyLoginRankingAndMultiOrigin() {
        val row = VaultSearch("Old custom title", "account", "https://cbhs.example/private?q=secret\nhttps://other.example/", login = true)
        assertEquals("cbhs.example", row.label)
        assertTrue(row.matches(SearchBy.ALL, "chbs", true))
        assertFalse(row.matches(SearchBy.ALL, "chbs", false))
        assertTrue(row.matches(SearchBy.SITE, "other.example"))
        assertFalse(row.matches(SearchBy.ALL, "private"))
        assertFalse(row.matches(SearchBy.ALL, "secret"))
        assertFalse(row.matches(SearchBy.ALL, "Old custom title"))
        assertEquals("account", loginDisplay("", "account"))
        assertEquals("Login", loginDisplay("", ""))
        assertEquals(0, SearchText("cbhs", true).rank("cbhs"))
        assertEquals(1, SearchText("cbhs", true).rank("cbhs.example"))
        assertEquals(3, SearchText("chbs", true).rank("cbhs"))
    }

    @Test fun bestRankAcrossOriginsAndEmptyFields() {
        val row = VaultSearch("Title", "Straße", "example.com.au\nexample.com", login = true)
        val query = SearchText("example.com", true)
        assertEquals(0, row.rank(SearchBy.SITE, query))
        assertEquals(0, row.rank(SearchBy.ALL, query))
        assertEquals(0, row.rank(SearchBy.USER, SearchText("STRASSE", false)))
        assertEquals(1, row.rank(SearchBy.USER, SearchText("stra", false)))
        val empty = SearchText("", true)
        val note = VaultSearch("Recipe")
        assertEquals(0, note.rank(SearchBy.ALL, empty))
        assertEquals(4, note.rank(SearchBy.USER, empty))
        assertEquals(1, row.rank(SearchBy.USER, empty))
    }

    @Test fun laterKeysCanOnlyImproveTheBestRank() {
        for (fuzzy in listOf(false, true)) {
            val query = SearchText("cbhs", fuzzy)
            for (key in listOf("cbhs", "cbhs.test", "x.cbhs", "chbs", "other"))
                for (best in 0..4)
                    assertEquals(minOf(best, query.rank(key)), query.rankFolded(key, best))
        }
    }

    @Test fun searchesMetadataAndGroupsByPublicSuffix() {
        val login = VaultSearch("Work", "Alice", "https://mail.Example.co.uk:8443/path?token=hidden")
        val imported = VaultSearch("Personal", "Bob", "drive.example.co.uk")
        assertEquals("mail.example.co.uk", login.group(SearchBy.SITE))
        assertEquals("example.co.uk", login.group(SearchBy.DOMAIN))
        assertEquals(login.group(SearchBy.DOMAIN), imported.group(SearchBy.DOMAIN))
        assertEquals("Alice", login.group(SearchBy.USER))
        for (query in listOf("WORK", "alice", "MAIL.")) assertTrue(login.matches(SearchBy.ALL, query))
        assertFalse(login.matches(SearchBy.ALL, "hidden"))
        assertFalse(login.matches(SearchBy.USER, "mail"))
        assertFalse(login.matches(SearchBy.DOMAIN, "mail"))
        assertTrue(login.matches(SearchBy.SITE, "mail"))
    }

    @Test fun queryExpandsMatchesAndClearingRestoresCollapsedGroups() {
        val folds = VaultFolds()
        val site = "SITE:example.test"
        folds.toggle(site)
        assertTrue(site in folds)
        assertFalse("DOMAIN:example.test" in folds)
        folds.queryChanged(true)
        assertFalse(site in folds)
        folds.toggle(site)
        assertTrue(site in folds)
        folds.queryChanged(true)
        assertFalse(site in folds)
        folds.queryChanged(false)
        assertTrue(site in folds)
        folds.toggle(site)
        assertFalse(site in folds)
    }

    @Test fun absentMetadataDoesNotCreateEmptyGroups() {
        val note = VaultSearch("Recipe")
        assertTrue(note.matches(SearchBy.ALL, "recipe"))
        for (by in listOf(SearchBy.SITE, SearchBy.DOMAIN, SearchBy.USER)) assertFalse(note.matches(by, ""))
        assertEquals("127.0.0.1", VaultSearch("Local", origin = "127.0.0.1").group(SearchBy.DOMAIN))
    }
}
