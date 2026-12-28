package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class SessionWindowTest {
    @Test fun retirementRequiresDurableRemovalOrVerifiedMissingKey() {
        assertEquals(SessionRetirement(true,true), retirementResult(true,false,true))
        assertEquals(SessionRetirement(true,false), retirementResult(false,true,true))
        assertEquals(SessionRetirement(false,false), retirementResult(false,false,true))
        assertEquals(SessionRetirement(false,true), retirementResult(false,false,false))
        assertEquals(SessionRetirement(true,true), retirementResult(false,true,false))
        assertTrue(retirementResult(false,false,true).warning().contains("unconfirmed"))
        assertTrue(retirementResult(false,true,true).warning().contains("settings"))
        assertTrue(retirementResult(true,false,true).warning().isEmpty())
    }

    @Test fun staleEnvelopeCannotExtendCurrentLease() {
        val now=100L
        val hour=now+SessionWindow.HOUR
        assertEquals(hour,SessionWindow.activeDeadline(now,false,false,Long.MAX_VALUE))
        assertEquals(hour,SessionWindow.activeDeadline(now,true,false,Long.MAX_VALUE))
        assertEquals(Long.MAX_VALUE,SessionWindow.activeDeadline(now,true,true,Long.MAX_VALUE))
        assertEquals(300L,SessionWindow.activeDeadline(now,true,false,300L))
        assertEquals(90L,SessionWindow.activeDeadline(now,true,false,90L))
    }

    @Test fun restartNeverRenewsTheOriginalDeadline() {
        val expires = SessionWindow.deadline(500,false)
        assertEquals(3_600_500L,expires)
        val aad = SessionWindow.aad(expires,12,false,500)
        assertArrayEquals(aad,SessionWindow.aad(expires,12,false,expires - 1))
        for (now in listOf(499L, expires, expires + 1)) {
            assertThrows(IllegalStateException::class.java) { SessionWindow.aad(expires,12,false,now) }
        }
        assertFalse(aad.contentEquals(SessionWindow.aad(expires,13,false,500)))
        assertFalse(aad.contentEquals(SessionWindow.aad(expires+1,12,false,501)))
    }

    @Test fun screenOnlyModeIsExplicitAndRequiresKnownBoot() {
        val expires = SessionWindow.deadline(500,true)
        assertEquals(Long.MAX_VALUE,expires)
        assertArrayEquals(SessionWindow.aad(expires,2,true,500),SessionWindow.aad(expires,2,true,99_000_000))
        assertThrows(IllegalStateException::class.java) { SessionWindow.aad(expires,2,false,500) }
        assertThrows(IllegalStateException::class.java) { SessionWindow.aad(900,2,true,500) }
        assertThrows(IllegalStateException::class.java) { SessionWindow.aad(expires,-1,true,500) }
    }
}

@org.junit.runner.RunWith(org.robolectric.RobolectricTestRunner::class)
@org.robolectric.annotation.Config(sdk=[35])
class SessionRestartTest {
    @Test fun sessionProbeClearCannotRevokePersonalSession() {
        val app = org.robolectric.RuntimeEnvironment.getApplication()
        val personal = app.getSharedPreferences("screen-session",0)
        val fixture = app.getSharedPreferences("probe-screen",0)
        personal.edit().putString("personal.screen","synthetic").putLong("deadline",123L).commit()
        fixture.edit().putString("probe.screen","other").putLong("deadline",500L).commit()
        LoginSession.probe(app) {
            val isolated = ScreenSession.fixture(app,it)
            assertTrue(isolated.saved)
            assertEquals(500L,isolated.deadline)
            isolated.clear(disable = true)
            assertFalse(isolated.saved)
        }
        assertEquals("synthetic",personal.getString("personal.screen",null))
        assertEquals(123L,personal.getLong("deadline",0))
    }

    @Test fun sealedDataSurvivesFreshInstanceButNotChangedLockNonceOrDeadline() {
        val app = org.robolectric.RuntimeEnvironment.getApplication()
        fun fresh() = ScreenSession(app,LoginSession(app))
        val crypt = ScreenSession::class.java.getDeclaredMethod("crypt",ByteArray::class.java,
            javax.crypto.SecretKey::class.java,Boolean::class.javaPrimitiveType,ByteArray::class.java)
            .apply { isAccessible = true }
        val generator = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }
        val phone = generator.generateKey()
        val screen = generator.generateKey()
        val at = SessionWindow.aad(3_600_100L,12,false,100)
        val data = "synthetic".toByteArray()
        val first = fresh()
        val inner = crypt.invoke(first,data,screen,true,at)
        val blob = crypt.invoke(first,inner,phone,true,at)
        fun restore(nonce: javax.crypto.SecretKey, aad: ByteArray): ByteArray {
            val second = fresh()
            val wrapped = crypt.invoke(second,blob,phone,false,aad)
            return crypt.invoke(second,wrapped,nonce,false,aad) as ByteArray
        }
        assertArrayEquals(data,restore(screen,SessionWindow.aad(3_600_100L,12,false,4000)))
        for (attempt in listOf({ restore(generator.generateKey(),at) },
            { restore(screen,SessionWindow.aad(3_600_101L,12,false,4000)) },
            { restore(screen,SessionWindow.aad(3_600_100L,13,false,4000)) })) {
            val error = assertThrows(java.lang.reflect.InvocationTargetException::class.java) { attempt() }
            assertTrue(error.cause is javax.crypto.AEADBadTagException)
        }
    }
}
