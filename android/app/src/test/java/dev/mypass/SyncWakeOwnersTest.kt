package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class SyncWakeOwnersTest {
    @Test fun delayedOldRetirementCannotEraseReplacement() {
        val registry = SyncWakeOwners()
        val first = Any(); val second = Any()
        val calls = mutableListOf<String>()
        registry.register(first) { calls += "first" }
        registry.register(second) { calls += "second" }
        registry.retire(first)
        registry.notifyOwner(first)
        assertTrue(calls.isEmpty())
        registry.notifyCurrent()
        registry.notifyOwner(second)
        assertEquals(listOf("second","second"),calls)
    }

    @Test fun splitResumeFallsBackOnlyToStillActiveOwner() {
        val registry = SyncWakeOwners()
        val a = Any(); val b = Any(); val c = Any()
        val calls = mutableListOf<String>()
        registry.register(a) { calls += "a" }
        registry.register(b) { calls += "b" }
        registry.register(c) { calls += "c" }
        registry.notifyOwner(a)
        registry.notifyOwner(b)
        assertTrue(calls.isEmpty())
        registry.notifyCurrent()
        registry.retire(b)
        registry.retire(c)
        registry.notifyCurrent()
        registry.retire(a)
        registry.notifyCurrent()
        assertEquals(listOf("c","a"),calls)
    }

    @Test fun revalidationRegistersNewExactOwnerOnlyAfterPauseRetiredIt() {
        val registry = SyncWakeOwners()
        val owner = Any()
        val calls = mutableListOf<String>()
        registry.register(owner) { calls += "old" }
        registry.retire(owner)
        registry.notifyCurrent()
        registry.notifyOwner(owner)
        assertTrue(calls.isEmpty())
        registry.register(owner) { calls += "validated" }
        registry.register(owner) { calls += "new screen" }
        registry.notifyCurrent()
        registry.retire(owner)
        registry.notifyCurrent()
        assertEquals(listOf("new screen"),calls)
    }

    @Test fun staleSavedSessionRevalidationCannotAuthorizeNewForegroundVisit() {
        val lifecycle = SyncWakeVisit()
        val old = lifecycle.begin()
        assertNull(lifecycle.ready())
        assertFalse(lifecycle.permits(old))
        assertTrue(lifecycle.admit(old))
        assertTrue(lifecycle.permits(old))
        lifecycle.pause()
        assertNull(lifecycle.ready())
        assertFalse(lifecycle.permits(old))
        val next = lifecycle.begin()
        assertFalse(lifecycle.isCurrent(old))
        assertFalse(lifecycle.admit(old))
        assertFalse(lifecycle.permits(old))
        assertFalse(lifecycle.permits(next))
        assertNull(lifecycle.ready())
        assertTrue(lifecycle.admit(next))
        assertSame(next,lifecycle.ready())
        assertTrue(lifecycle.permits(next))
        lifecycle.retireAdmission()
        assertFalse(lifecycle.permits(next))
        assertNull(lifecycle.ready())
        assertSame(next,lifecycle.current())
    }

    @Test fun equalButDifferentTokensNeverClearOrInvokeAnotherOwner() {
        data class Token(val value: Int)
        val registry = SyncWakeOwners()
        val first = Token(1); val second = Token(1)
        var woke = 0
        registry.register(first) { woke++ }
        registry.retire(second)
        registry.notifyOwner(second)
        assertEquals(0,woke)
        registry.notifyOwner(first)
        assertEquals(1,woke)
    }
}
