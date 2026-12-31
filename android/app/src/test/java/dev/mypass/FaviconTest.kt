package dev.mypass

import android.graphics.Bitmap
import android.graphics.Color
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class FaviconTest {
    @Test fun unrelatedHostsCanLoadInParallel() {
        val started = java.util.concurrent.CountDownLatch(24)
        val release = java.util.concurrent.CountDownLatch(1)
        try {
            repeat(24) {
                Favicon.downloads.execute {
                    started.countDown()
                    release.await(10, java.util.concurrent.TimeUnit.SECONDS)
                }
            }
            assertTrue(started.await(5, java.util.concurrent.TimeUnit.SECONDS))
        } finally { release.countDown() }
    }

    @Test fun onlyPublicSameSiteHttpsIconRedirects() {
        val origin = "https://google.com/favicon.ico".toHttpUrl()
        val www = "https://www.google.com/favicon.ico".toHttpUrl()
        assertEquals(www, Favicon.redirect(origin, origin, www.toString()))
        assertEquals(www.resolve("/assets/icon.png"), Favicon.redirect(origin, www, "/assets/icon.png"))
        for (bad in listOf("//google.com.evil.com/favicon.ico", "//ads.google.com/favicon.ico", "/login",
            "http://google.com/favicon.ico", "//google.com:444/favicon.ico", "//user@google.com/favicon.ico",
            "/favicon.ico?uid=1", "//localhost/favicon.ico", "//127.0.0.1/favicon.ico")) {
            assertNull(bad, Favicon.redirect(origin, www, bad))
        }
        for (ip in listOf("10.1.2.3", "127.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "fc00::1"))
            assertFalse(Favicon.publicAddress(InetAddress.getByName(ip)))
        assertTrue(Favicon.publicAddress(InetAddress.getByName("8.8.8.8")))
    }

    private fun ico(frame: ByteArray) = ByteBuffer.allocate(22 + frame.size).order(ByteOrder.LITTLE_ENDIAN)
        .putInt(65536).putShort(1).putInt(0x0202).putShort(1).putShort(32)
        .putInt(frame.size).putInt(22).put(frame).array()

    @Test fun dibOrientationMaskEmbeddedPngAndBounds() {
        val dib = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(40).putInt(2).putInt(4).putShort(1).putShort(32)
        dib.position(40)
        dib.putInt(0x0000ff).putInt(0x0000ff).putInt(0xff0000).putInt(0xff0000)
        dib.putInt(0x40).putInt(0)
        val sample = ico(dib.array())
        val icon = requireNotNull(Favicon.decode(sample))
        assertEquals(Color.RED, icon.getPixel(0, 0))
        assertEquals(Color.BLUE, icon.getPixel(0, 47))
        assertEquals(0, Color.alpha(icon.getPixel(47, 47)))
        val png = ByteArrayOutputStream()
        Bitmap.createBitmap(2, 2, Bitmap.Config.ARGB_8888).apply {
            eraseColor(Color.BLUE)
            assertTrue(compress(Bitmap.CompressFormat.PNG, 100, png))
        }
        assertEquals(Color.BLUE, Favicon.decode(ico(png.toByteArray()))?.getPixel(0, 0))
        for (size in 0..21) assertNull(Favicon.decode(sample.copyOf(size)))
        assertNull(Favicon.decode(sample.copyOf().apply { this[21] = 127 }))
        assertNull(Favicon.decode(sample.copyOf().apply { this[17] = -1 }))
        assertNull(Favicon.decode(sample.copyOf(128 * 1024 + 1)))
    }

    @Test fun existingPngCacheSurvivesTransientFailures() {
        val app = RuntimeEnvironment.getApplication()
        val host = "cache.example.org"
        val bitmap = Bitmap.createBitmap(48, 48, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.BLUE) }
        Favicon.load(app, host) { bitmap }
        var calls = 0
        val offline: (String) -> Bitmap? = { calls++; throw IOException() }
        assertNotNull(Favicon.load(app, host, offline).bitmap)
        assertEquals(0, calls)
        val file = File(app.cacheDir, "site-icons").listFiles()!!.single()
        assertTrue(file.setLastModified(System.currentTimeMillis() - 8L * 86400000))
        assertEquals(Color.BLUE, Favicon.load(app, host, offline).bitmap?.getPixel(0, 0))
        assertEquals(1, calls)
    }
}
