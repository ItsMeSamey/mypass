package dev.mypass

import android.os.SystemClock
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DuplicateReviewTest {
    @Test fun reviewIsEphemeralAndContainsNoVaultIdentifiers() {
        DuplicateReview.clear()
        assertNull(DuplicateReview.page(0))
        DuplicateReview.publish(List(9) { DuplicateReview.Group("example.test", "guest", 3) })
        val result = requireNotNull(DuplicateReview.page(0))
        assertEquals(18, result.getInt("redundantCopies"))
        assertEquals(8, result.getInt("next"))
        val first = result.getJSONArray("groups").getJSONObject(0)
        assertEquals(setOf("group","domain","username","copies"), first.keys().asSequence().toSet())
        assertEquals(1, DuplicateReview.page(8)!!.getJSONArray("groups").length())
        assertNull(DuplicateReview.page(-1))
        SystemClock.sleep(120001)
        assertNull(DuplicateReview.page(0))
        DuplicateReview.publish(listOf(DuplicateReview.Group("example.test", "guest", 3)))
        assertNotEquals(first.getString("group"), DuplicateReview.page(0)!!.getJSONArray("groups").getJSONObject(0).getString("group"))
        DuplicateReview.clear()
        assertNull(DuplicateReview.page(0))
    }
}
