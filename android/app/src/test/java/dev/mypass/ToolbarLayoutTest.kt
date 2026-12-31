package dev.mypass

import org.junit.Assert.*
import org.junit.Test

class ToolbarLayoutTest {
    @Test fun fractionalDensityUsesTwoIndividuallyRoundedButtons() {
        val density = 2.71875f
        assertEquals(131, toolbarTarget(density))
        assertTrue(2 * toolbarTarget(density) > (96 * density).toInt())
    }

    @Test fun stackOnlyWhenNeededAfterInsets() {
        val safe = 320 - 24 - 24 - 16
        assertFalse(stackToolbar(safe, 144, 96))
        assertFalse(stackToolbar(240, 144, 96))
        assertTrue(stackToolbar(239, 144, 96))
        assertTrue(stackToolbar(144, 96, 96))
        assertFalse(stackToolbar(144, 144, 0))
        assertTrue(stackToolbar(320 - 28, 48 + 192, 3 * 48))
    }
}
