package dev.mypass

import java.security.Key
import java.security.KeyStoreException
import java.security.UnrecoverableKeyException
import org.junit.Assert.*
import org.junit.Test

class SavedSessionRetirementTest {
    // Opaque synthetic metadata object only; no key material or provider.
    private val existing = object : Key {
        override fun getAlgorithm() = "AES"
        override fun getFormat(): String? = null
        override fun getEncoded(): ByteArray? = null
    }

    @Test fun onlySuccessfulDeleteAndDefiniteAbsentKeyConfirmRetirement() {
        val trace = mutableListOf<String>()
        val absent = verifiedKeyRetirement {
            trace += "delete"
            trace += "getKey"
            null
        }
        assertTrue(absent)
        assertEquals(listOf("delete","getKey"), trace)
        assertTrue(retirementResult(false,absent,true).referenceGone)
        assertFalse(verifiedKeyRetirement { existing })
    }

    @Test fun deleteFailureNeverRunsLookupOrClaimsAbsence() {
        var lookup = false
        fun delete(): Unit { throw KeyStoreException("synthetic delete failure") }
        val absent = verifiedKeyRetirement {
            delete()
            lookup = true
            null
        }
        assertFalse(lookup)
        assertFalse(absent)
        assertFalse(retirementResult(false,absent,true).referenceGone)
        assertTrue(retirementResult(false,absent,true).warning().contains("unconfirmed"))
    }

    @Test fun lookupFailuresAreUnknownEvenAfterSuccessfulDelete() {
        for (failure in listOf(KeyStoreException("synthetic service failure"),
            UnrecoverableKeyException("synthetic unknown key"),
            IllegalStateException("synthetic provider outage"))) {
            var deleted = false
            val absent = verifiedKeyRetirement { deleted = true; throw failure }
            assertTrue(deleted)
            assertFalse(absent)
            assertFalse(retirementResult(false,absent,false).referenceGone)
            assertTrue(retirementResult(false,absent,true).warning().contains("unconfirmed"))
        }
    }

    @Test fun successfulPreferenceCommitStillConfirmsReferenceRemoval() {
        val failed = verifiedKeyRetirement { throw KeyStoreException("synthetic failure") }
        assertEquals(SessionRetirement(true,true), retirementResult(true,failed,true))
        assertEquals(SessionRetirement(true,true), retirementResult(true,failed,false))
        assertTrue(retirementResult(true,failed,true).warning().isEmpty())
        assertEquals(SessionRetirement(true,false), retirementResult(false,true,true))
        assertTrue(retirementResult(false,true,true).warning().contains("settings"))
    }
}
