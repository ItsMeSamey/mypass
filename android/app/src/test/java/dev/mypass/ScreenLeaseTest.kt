package dev.mypass

import android.content.Intent
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ScreenLeaseTest {
    @Test fun screenOffAndManualLockRetireTheLease() {
        val app = RuntimeEnvironment.getApplication()
        val lease = ScreenLease()
        assertThrows(IllegalStateException::class.java) { lease.current() }
        val first = lease.begin(app)
        assertEquals(first, lease.current())
        lease.onReceive(app, Intent(Intent.ACTION_SCREEN_OFF))
        assertThrows(IllegalStateException::class.java) { lease.current() }
        assertNotEquals(first, lease.begin(app))
        lease.clear()
        assertThrows(IllegalStateException::class.java) { lease.current() }
    }
}
