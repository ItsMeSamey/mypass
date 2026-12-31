package dev.mypass

import android.graphics.Bitmap
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BarcodeTest {
    @Test fun manualDefaultsAndExactNumbers() {
        assertEquals("EAN_13", Barcode.infer("4006381333931"))
        assertEquals("CODE_128", Barcode.infer("4006381333932"))
        assertEquals("CODE_128", Barcode.infer("A001"))
        assertEquals("QR_CODE", Barcode.infer("https://example.org"))
        assertEquals("001", Loyalty.number("CODE_128\n001"))
        assertNotEquals(Loyalty.number("EAN_13\n001"), Loyalty.number("CODE_128\n1"))
        assertTrue(Loyalty.protected(" OTPAUTH://totp/test"))
        assertNull(Loyalty.title("  "))
        assertNull(Loyalty.brand("unknown store"))
    }

    @Test fun barcodeTitleAloneDoesNotConsumeTheFirstLineOfANote() {
        val ordinary = "first line\nsecond line"
        assertFalse(Loyalty.hasFormat(ordinary))
        assertEquals(ordinary, Loyalty.number(ordinary))
        assertFalse(Loyalty.hasFormat("QR_CODE"))
        assertTrue(Loyalty.hasFormat("QR_CODE\n$ordinary"))
        assertEquals(ordinary, Loyalty.number("QR_CODE\n$ordinary"))
    }

    @Test fun generatedImagesRoundTripWithoutChangingValues() {
        val examples = listOf(
            "QR_CODE\nExample ✓\n東京",
            "CODE_128\nClub 01-AZ ~",
            "EAN_13\n4006381333931",
            "EAN_13\n0123456789012"
        )
        for (body in examples) {
            val bitmap = requireNotNull(Barcode.render(body, 1000, 540))
            try { assertEquals(body, Barcode.decode(bitmap)) }
            finally { bitmap.recycle() }
        }
    }

    @Test fun byteAndCharacterLimitsAreInclusive() {
        for (body in listOf("QR_CODE\n" + "é".repeat(1000), "CODE_128\n" + "A".repeat(80))) {
            requireNotNull(Barcode.render(body, 1000, 540)).recycle()
        }
        for (body in listOf(
            "QR_CODE", "QR_CODE\n", "QR_CODE\n" + "é".repeat(1001),
            "CODE_128\n", "CODE_128\na\nb", "CODE_128\né", "CODE_128\n" + "A".repeat(81),
            "EAN_13\n400638133393", "EAN_13\n4006381333932", "EAN_13\n400638133393x",
            "UNKNOWN\n123"
        )) assertNull(Barcode.render(body, 800, 400))
    }

    @Test fun invalidOrOversizeImagesAreRejected() {
        assertNull(Barcode.render("QR_CODE\nexample", 2049, 512))
        val blank = Bitmap.createBitmap(256, 256, Bitmap.Config.ARGB_8888)
        try { assertNull(Barcode.decode(blank)) } finally { blank.recycle() }
    }
}
