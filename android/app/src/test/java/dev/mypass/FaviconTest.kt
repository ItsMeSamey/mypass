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
import okhttp3.ResponseBody.Companion.toResponseBody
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
    @Test fun largeRedirectedHomepageTriesMultipleDeclaredIconsWithoutSendingPrivateData() {
        val bitmap = Bitmap.createBitmap(48,48,Bitmap.Config.ARGB_8888).apply { eraseColor(Color.BLUE) }
        val webp = ByteArrayOutputStream().apply {
            assertTrue(bitmap.compress(Bitmap.CompressFormat.WEBP_LOSSLESS, 100, this))
        }.toByteArray()
        val html = """<html><head>
            <link rel="icon" href="https://other.example.org/icon.png">
            <link rel="icon" href="/broken.png">
            <link href="assets/brand.webp?v=3" rel="apple-touch-icon">
            </head>""" + "x".repeat(300000)
        val requests = mutableListOf<String>()
        val calls = okhttp3.OkHttpClient.Builder().addInterceptor { chain ->
            val req = chain.request()
            requests.add(req.url.toString())
            assertNull(req.header("Cookie"))
            assertNull(req.header("Authorization"))
            assertNull(req.header("Referer"))
            assertNull(req.header("Accept-Encoding"))
            val response = okhttp3.Response.Builder().request(req).protocol(okhttp3.Protocol.HTTP_1_1)
                .code(200).message("fixture")
            val body = when (req.url.toString()) {
                "https://example.org/" -> {
                    response.code(302).header("Location","https://www.example.org/")
                    byteArrayOf()
                }
                "https://www.example.org/" -> html.toByteArray()
                "https://www.example.org/assets/brand.webp" -> webp
                else -> { response.code(404); byteArrayOf() }
            }
            response.body(body.toResponseBody()).build()
        }.build()
        val host = requireNotNull(Favicon.host("android://ignored\nhttps://example.org/private?never=send\nother.example.org"))
        val icon = requireNotNull(Favicon.fetch(Favicon.Job(host),calls))
        assertEquals(Color.BLUE, icon.getPixel(0,0))
        assertEquals(listOf("https://example.org/favicon.ico","https://example.org/","https://www.example.org/",
            "https://www.example.org/broken.png","https://www.example.org/assets/brand.webp"), requests)
    }

    @Test fun pageRedirectsNeverFollowLoginPathsAndRejectForeignSites() {
        val root = "https://example.org/".toHttpUrl()
        for (bad in listOf("/private/login","/?token=value","https://user@example.org/","https://example.net/",
                "http://example.org/","https://sub.example.org/")) {
            assertNull(Favicon.redirect(root, root, bad, page = true))
        }
        assertNull(Favicon.decode("<svg/>".toByteArray()))
        assertNull(Favicon.decode(ByteArray(256 * 1024 + 1)))
    }

    @Test fun unrelatedHostsCanLoadInParallel() {
        val started = java.util.concurrent.CountDownLatch(Favicon.PARALLEL)
        val release = java.util.concurrent.CountDownLatch(1)
        try {
            repeat(Favicon.PARALLEL) {
                Favicon.downloads.execute {
                    started.countDown()
                    release.await(10, java.util.concurrent.TimeUnit.SECONDS)
                }
            }
            assertTrue(started.await(5, java.util.concurrent.TimeUnit.SECONDS))
            val pool = Favicon.downloads
            assertTrue(pool.allowsCoreThreadTimeOut())
            val canceled = Favicon.Job("queued.example.org")
            val stale = pool.submit { fail("Cancelled work ran") }
            canceled.networkWork = stale
            val live = pool.submit {}
            assertTrue(pool.queue.any { it === stale })
            canceled.cancel()
            assertTrue(stale.isCancelled)
            assertFalse(pool.queue.any { it === stale })
            assertTrue(pool.queue.any { it === live })
            assertFalse(live.isCancelled)
        } finally { release.countDown() }
    }

    @Test fun multiOriginDeclaredFallbackAndCancelledAdmission() {
        assertEquals("example.com", Favicon.host("android://bad\nhttps://example.com/path?q=private"))
        assertEquals("example.com", Favicon.host("http://example.com/"))
        for (primary in listOf("localhost", "https://private.test", "https://example.org:8443")) {
            val origins = "$primary\nhttps://example.com/"
            assertNotEquals("example.com", loginDisplay(origins, ""))
            assertNull(Favicon.host(origins))
        }
        val origin = "https://example.com/favicon.ico".toHttpUrl()
        assertEquals("https://example.com/assets/logo.png".toHttpUrl(),
            Favicon.declared(origin, """<link href='/assets/logo.png' rel="shortcut icon">"""))
        assertNull(Favicon.declared(origin, """<link href='https://unrelated.org/icon.png' rel='icon'>"""))
        assertNull(Favicon.declared(origin, """<link href='/logo.png?private' rel='icon'>"""))
        val job = Favicon.Job("example.com")
        val call = okhttp3.OkHttpClient().newCall(okhttp3.Request.Builder().url(origin).build())
        assertTrue(job.admit(call))
        job.cancel()
        assertTrue(call.isCanceled())
        assertFalse(job.admit(okhttp3.OkHttpClient().newCall(okhttp3.Request.Builder().url(origin).build())))
        assertNull(job.call.get())
    }

    @Test fun completedWhileHiddenAttachedTargetReappearsFromMemoryWithoutRebind() {
        val controller = org.robolectric.Robolectric.buildActivity(android.app.Activity::class.java).setup().visible()
        val activity = controller.get()
        val prefs = activity.getSharedPreferences("site-icons", android.content.Context.MODE_PRIVATE)
        val previous = prefs.getBoolean("enabled", true)
        prefs.edit().putBoolean("enabled", true).commit()
        val root = android.widget.FrameLayout(activity)
        val image = android.widget.ImageView(activity)
        root.addView(image, android.widget.FrameLayout.LayoutParams(48, 48))
        val host = "hidden-target.example.org"
        val bitmap = Bitmap.createBitmap(48, 48, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.BLUE) }
        try {
            activity.setContentView(root)
            controller.visible().windowFocusChanged(true)
            org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            assertTrue(image.isAttachedToWindow)
            image.visibility = android.view.View.INVISIBLE
            val target = Favicon.Target(java.lang.ref.WeakReference(image), host, null)
            image.tag = target
            target.schedule() // pending hidden observer, no request starts
            // Completion wins the race against the next visibility dispatch.
            // Inject only the already-decoded owned fixture, never a network call.
            Favicon.publishTargets(host, Favicon.Entry(bitmap, android.os.SystemClock.elapsedRealtime() + 60_000L),
                listOf(target), true)
            assertNull(image.drawable)
            image.visibility = android.view.View.VISIBLE
            val exact = android.view.View.MeasureSpec.makeMeasureSpec(240, android.view.View.MeasureSpec.EXACTLY)
            root.measure(exact, exact)
            root.layout(0, 0, 240, 240)
            root.viewTreeObserver.dispatchOnGlobalLayout()
            assertTrue(image.getGlobalVisibleRect(android.graphics.Rect()))
            assertSame(target, image.tag) // no bind/attach replacement
            assertSame(bitmap, (image.drawable as android.graphics.drawable.BitmapDrawable).bitmap)
        } finally {
            Favicon.clear(image)
            Favicon.retire()
            prefs.edit().putBoolean("enabled", previous).commit()
            controller.pause().stop().destroy()
        }
    }

    @Test fun recycledRowOnlyPaintsTheLatestCachedHostOnce() {
        val controller = org.robolectric.Robolectric.buildActivity(android.app.Activity::class.java).setup().visible()
        val activity = controller.get()
        val image = object : android.widget.ImageView(activity) {
            var paints = 0
            override fun setImageBitmap(bitmap: Bitmap?) {
                paints++
                super.setImageBitmap(bitmap)
            }
        }
        val root = android.widget.FrameLayout(activity)
        val main = org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper())
        val prefs = activity.getSharedPreferences("site-icons", android.content.Context.MODE_PRIVATE)
        val previous = prefs.getBoolean("enabled", true)
        prefs.edit().putBoolean("enabled", true).commit()
        try {
            activity.setContentView(root)
            val first = "old.example.org"
            val last = "new.example.org"
            val expiry = android.os.SystemClock.elapsedRealtime() + 60_000L
            val old = Bitmap.createBitmap(48, 48, Bitmap.Config.ARGB_8888)
            val newIcon = Bitmap.createBitmap(48, 48, Bitmap.Config.ARGB_8888)
            Favicon.publishTargets(first, Favicon.Entry(old, expiry), emptyList(), true)
            Favicon.publishTargets(last, Favicon.Entry(newIcon, expiry), emptyList(), true)
            Favicon.bind(image, first)
            root.addView(image, 48, 48)
            repeat(5) { Favicon.bind(image, last) }
            val exact = android.view.View.MeasureSpec.makeMeasureSpec(240, android.view.View.MeasureSpec.EXACTLY)
            root.measure(exact, exact)
            root.layout(0, 0, 240, 240)
            main.idle()
            assertSame(newIcon, (image.drawable as android.graphics.drawable.BitmapDrawable).bitmap)
            Favicon.bind(image, last)
            main.idle()
            assertEquals(1, image.paints)
            Favicon.bind(image, first)
            Favicon.clear(image)
            main.idle()
            assertNull(image.drawable)
            assertNull(image.tag)
            assertEquals(1, image.paints)
        } finally {
            Favicon.clear(image)
            Favicon.retire()
            prefs.edit().putBoolean("enabled", previous).commit()
            controller.pause().stop().destroy()
        }
    }

    @Test fun disabledBindingKeepsGenericIconAndCreatesNoRequestTarget() {
        val app = RuntimeEnvironment.getApplication()
        val prefs = app.getSharedPreferences("site-icons", android.content.Context.MODE_PRIVATE)
        val previous = prefs.getBoolean("enabled", true)
        prefs.edit().putBoolean("enabled", false).commit()
        try {
            val view = android.widget.ImageView(app)
            val generic = android.graphics.drawable.ColorDrawable(Color.GRAY)
            Favicon.bind(view, "example.com", generic)
            assertSame(generic, view.drawable)
            assertNull(view.tag)
            assertEquals(android.view.View.VISIBLE, view.visibility)
        } finally {
            Favicon.retire()
            prefs.edit().putBoolean("enabled", previous).commit()
        }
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

    @Test fun canceledStagedCacheCannotCreateOrOverwriteNewGeneration() {
        val app = RuntimeEnvironment.getApplication()
        val dir = File(app.cacheDir, "favicon-admission-test")
        assertTrue(dir.mkdirs() || dir.isDirectory)
        val destination = File(dir, "icon")
        val old = Bitmap.createBitmap(2, 2, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.RED) }
        val newer = Bitmap.createBitmap(2, 2, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.BLUE) }
        val canceled = Favicon.Job("example.com")
        val staged = requireNotNull(Favicon.stageIcon(destination, old))
        canceled.cancel() // exact barrier after encode/fsync and before final rename
        try {
            assertFalse(Favicon.commitIcon(staged, destination, canceled))
            assertFalse(destination.exists())
            val replacement = requireNotNull(Favicon.stageIcon(destination, newer))
            try { assertTrue(Favicon.commitIcon(replacement, destination, Favicon.Job("example.com"))) }
            finally { replacement.delete() }
            val bytes = destination.readBytes()
            assertFalse(Favicon.commitIcon(staged, destination, canceled))
            assertArrayEquals(bytes, destination.readBytes())
        } finally { staged.delete(); destination.delete(); dir.delete() }
    }

    @Test fun unchangedRevalidationKeepsFileAndFreshReadsSkipDownload() {
        val app = RuntimeEnvironment.getApplication()
        val host = "unchanged.example.org"
        val icon = Bitmap.createBitmap(48, 48, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.BLUE) }
        var calls = 0
        fun load() = Favicon.load(app, host) { calls++; icon }
        load()
        val file = File(app.cacheDir, "site-icons").listFiles()!!.single()
        val stale = System.currentTimeMillis() - 8L * 86400000
        assertTrue(file.setLastModified(stale))
        val path = file.toPath()
        val inode = java.nio.file.Files.getAttribute(path, "unix:ino")
        assertEquals(Color.BLUE, load().bitmap!!.getPixel(0,0))
        assertEquals(inode, java.nio.file.Files.getAttribute(path, "unix:ino"))
        val renewed = file.lastModified()
        assertTrue(renewed > stale)
        repeat(10) { load() }
        assertEquals(2, calls)
        assertEquals(renewed, file.lastModified())
        assertEquals(inode, java.nio.file.Files.getAttribute(path, "unix:ino"))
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
