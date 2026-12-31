package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class VaultUiPolicyTest {
    private val link = SyncLink(true, "account-a", "account-a", false)
    @Test fun legacyLinkRequiresExplicitDeviceConfirmationWhenReviewedProviderAppears() {
        val account = "a".repeat(64)
        val device = "b".repeat(64)
        val linked = SyncSetting(SyncToggleState(true, true), false)
        val confirm = SyncSetting(SyncToggleState(false, true), true)
        assertEquals(linked, syncSetting(account, null, false, account, null))
        assertEquals(confirm, syncSetting(account, null, false, account, device))
        assertEquals(confirm, syncSetting(account, "c".repeat(64), false, account, device))
        assertEquals(linked, syncSetting(account, device, false, account, device))
        assertEquals(SyncSetting(SyncToggleState(false, true), false),
            syncSetting(null, null, true, account, device))
        assertEquals(SyncSetting(SyncToggleState(false, true), false),
            syncSetting(account, device, false, "d".repeat(64), device))
    }

    @Test fun savedPreferenceDoesNotImplyActiveSync() {
        val a = "a".repeat(64)
        val b = "b".repeat(64)
        fun hint(linked: String?, observed: String?, active: String?, device: String? = null) =
            syncGuidance(syncSetting(linked, null, false, observed, device), linked, observed, active)
        assertTrue(hint(a, null, a)!!.contains("connection"))
        assertTrue(hint(null, null, null)!!.contains("connection"))
        assertTrue(hint(a, b, a)!!.contains("different account"))
        assertTrue(hint(a, a, null, b)!!.contains("confirm"))
        assertTrue(hint(a, a, null)!!.contains("unlock"))
        assertNull(hint(a, a, a))
        assertNull(hint(null, a, null))
    }

    @Test fun emptySearchNeverClaimsTheFolderIsEmpty() {
        for (folder in listOf("", "Trash", "Duplicates", "Archive", "Logins", "All items"))
            assertEquals("No matching items", emptyVaultTitle(folder, true, false))
        assertEquals("No recent items in Trash", emptyVaultTitle("Trash", false, true))
        assertEquals("Trash is empty", emptyVaultTitle("Trash", false, false))
        assertEquals("No duplicate logins", emptyVaultTitle("Duplicates", false, false))
    }

    @Test fun demandAdmission() {
        assertEquals(SyncAdmission.START, syncAdmission(link, "account-a", false, false))
        assertEquals(SyncAdmission.DEFER, syncAdmission(link, "account-a", true, false))
        assertEquals(SyncAdmission.DEFER, syncAdmission(link, "account-a", false, true))
        assertEquals(SyncAdmission.IGNORE, syncAdmission(link.copy(disabled=true), "account-a", true, true))
        assertEquals(SyncAdmission.IGNORE, syncAdmission(link.copy(configured="account-b"), "account-a", false, false))
        assertEquals(SyncAdmission.IGNORE, syncAdmission(link.copy(active=null), "account-a", false, false))
        assertEquals(SyncAdmission.IGNORE, syncAdmission(link.copy(unlocked=false), "account-a", false, false))
        assertEquals(SyncAdmission.IGNORE, syncAdmission(link, "account-b", false, false))
    }
    @Test fun failureRetainsDemandOnlyForAdmittedMatchingAccount() {
        assertEquals(SyncFailure.RETRY, syncFailure(link, "account-a", true, true))
        assertEquals(SyncFailure.IGNORE, syncFailure(link, "account-a", false, true))
        assertEquals(SyncFailure.IGNORE, syncFailure(link.copy(disabled=true), "account-a", true, true))
        assertEquals(SyncFailure.IGNORE, syncFailure(link.copy(configured="account-b"), "account-a", true, true))
        assertEquals(SyncFailure.LOCK, syncFailure(link, "account-a", true, false))
        assertEquals(SyncFailure.LOCK, syncFailure(link.copy(disabled=true), "account-a", true, false))
    }
    @Test fun demandSurvivesFailureAndStaleSuccess() {
        val first = PendingDemand(false, 10).ensure()
        assertTrue(first.present)
        assertEquals(first, first.ensure())
        val later = first.signal()
        assertTrue(later.present)
        assertNotEquals(first.generation, later.generation)
        assertEquals(later, later.complete(first.generation))
        val done = later.complete(later.generation)
        assertFalse(done.present)
        assertEquals(done, done.complete(later.generation))
        assertNotEquals(done.generation, done.signal().generation)
    }
    @Test fun retiredUnsealCannotAdmitAndAlwaysWipesOwnedSecret() {
        val stale = charArrayOf('x','y')
        var called = false
        assertThrows(IllegalStateException::class.java) {
            useCurrentSecret(stale, 10L, { 11L }) { called = true }
        }
        assertFalse(called)
        assertTrue(stale.all { it == '\u0000' })
        val accepted = charArrayOf('a','b')
        assertEquals(2, useCurrentSecret(accepted, 11L, { 11L }) { it.size })
        assertTrue(accepted.all { it == '\u0000' })
        val failed = charArrayOf('z')
        assertThrows(IllegalArgumentException::class.java) {
            useCurrentSecret(failed, 11L, { 11L }) { throw IllegalArgumentException("synthetic") }
        }
        assertTrue(failed.all { it == '\u0000' })
    }
    @Test fun committedCreationCannotOfferCreateAgain() {
        assertFalse(creationRecovery(true).create)
        assertTrue(creationRecovery(true).message.contains("Unlock"))
        assertTrue(creationRecovery(false).create)
    }
    @Test fun lateDiscoveryDoesNotConfigureOrCheckSync() {
        val discovered = "a".repeat(64)
        assertNull(configuredSyncAccount(null, false))
        assertEquals(SyncToggleState(false, true), syncToggleState(null, discovered, false))
        assertEquals(SyncToggleState(false, false), syncToggleState(null, null, false))
        assertEquals(SyncToggleState(false, true), syncToggleState(discovered, discovered, true))
    }

    @Test fun existingExplicitAccountStaysCheckedOfflineButNotOnAnotherProvider() {
        val linked = "a".repeat(64)
        val different = "b".repeat(64)
        assertEquals(linked, configuredSyncAccount(linked, false))
        assertEquals(SyncToggleState(true, true), syncToggleState(linked, null, false))
        assertEquals(SyncToggleState(true, true), syncToggleState(linked, linked, false))
        assertEquals(SyncToggleState(false, true), syncToggleState(linked, different, false))
        assertNull(configuredSyncAccount(linked, true))
        assertNull(configuredSyncAccount("wrong", false))
    }

    @Test fun explicitOptInRequiresSameVerifiedAccountAndNeverUsesDiscoveryAlone() {
        val expected = "a".repeat(64)
        assertEquals(expected, confirmedSyncOptIn(expected, expected))
        assertNull(confirmedSyncOptIn(expected, "b".repeat(64)))
        assertNull(confirmedSyncOptIn(expected, null))
        assertNull(confirmedSyncOptIn(null, expected))
        assertNull(confirmedSyncOptIn("wrong", "wrong"))
    }

    @Test fun duplicateTitleAndUsernameAcrossSitesPutDistinctOriginsFirst() {
        val items = sequenceOf(
            Triple("Login", "same-user", "https://first.invalid"),
            Triple("Login", "same-user", "https://second.invalid"),
            Triple("Login", "different-user", "https://first.invalid"),
            Triple("Other", "same-user", "https://first.invalid"),
            Triple("Other", "same-user", "https://first.invalid"))
        val keys = originFirstLoginKeys(items)
        assertEquals(setOf("Login" to "same-user"), keys)
        assertEquals("https://first.invalid · same-user",
            loginIdentitySummary("same-user", "https://first.invalid", ("Login" to "same-user") in keys))
        assertEquals("https://second.invalid · same-user",
            loginIdentitySummary("same-user", "https://second.invalid", true))
        assertEquals("different-user · https://first.invalid",
            loginIdentitySummary("different-user", "https://first.invalid", false))
        assertEquals("same-user", loginIdentitySummary("same-user", "", true))
        assertEquals("https://first.invalid", loginIdentitySummary("", "https://first.invalid", false))
    }

}
