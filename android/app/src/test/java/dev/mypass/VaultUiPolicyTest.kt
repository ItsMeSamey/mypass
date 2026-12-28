package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class VaultUiPolicyTest {
    private val link = SyncLink(true, "account-a", "account-a", false)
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
}
