package dev.mypass

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.AtomicFile
import android.util.LruCache
import android.view.View
import android.widget.ImageView
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.lang.ref.WeakReference
import java.net.InetAddress
import java.net.Proxy
import java.net.URI
import java.net.UnknownHostException
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

internal object Favicon {
    private const val LIMIT = 128 * 1024
    private const val WEEK = 7L * 24 * 60 * 60 * 1000
    private const val COUNT = 512
    private const val RETRY = 60_000L
    private val dnsName = Regex("""(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}""")
    private val reserved = setOf("localhost","internal","local","localdomain","lan","home","arpa",
        "test","invalid","example","onion","corp","private","intranet","alt","i2p")
    private val main = Handler(Looper.getMainLooper())
    private val disk = Executors.newFixedThreadPool(4)
    internal val downloads = Executors.newFixedThreadPool(24) as java.util.concurrent.ThreadPoolExecutor
    private val prunePending = java.util.concurrent.atomic.AtomicBoolean()
    @Volatile private var epoch = 0
    fun retire() {
        epoch++
        waiting.clear()
        downloads.queue.clear()
        memory.evictAll()
    }
    internal data class Entry(val bitmap: Bitmap?, val expires: Long)
    private data class Target(val view: WeakReference<ImageView>, val token: Any)
    private val memory = LruCache<String, Entry>(COUNT)
    private val waiting = mutableMapOf<String, MutableList<Target>>()

    internal fun host(origin: String): String? {
        if (origin.length !in 4..2048 || '\\' in origin) return null
        val url = if ("://" in origin) origin else "https://$origin"
        val uri = runCatching { URI(url) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", true) || uri.rawUserInfo != null || uri.host == null ||
            uri.port !in listOf(-1, 443)) return null
        val h = uri.host.lowercase()
        if (h.length > 253 || !dnsName.matches(h) || h.substringAfterLast('.') in reserved) return null
        return h
    }

    // Filter the actual addresses used by OkHttp. No second resolution or system proxy.
    internal fun publicAddress(address: InetAddress): Boolean {
        val bytes = address.address
        fun byte(i: Int) = bytes[i].toInt() and 255
        val a = byte(0)
        val b = byte(1)
        val c = byte(2)
        if (bytes.size == 16) {
            val prefix = a * 256 + b
            return prefix in 0x2000..0x3fff && prefix != 0x2002 && prefix != 0x3fff &&
                !(prefix == 0x2001 && (c < 2 || (c == 13 && byte(3) == 184)))
        }
        return bytes.size == 4 && a in 1..223 && a != 10 && a != 127 &&
            !(a == 100 && b in 64..127) && !(a == 169 && b == 254) &&
            !(a == 172 && b in 16..31) && !(a == 192 && (b == 168 ||
                (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99))) &&
            !(a == 198 && (b in 18..19 || (b == 51 && c == 100))) &&
            !(a == 203 && b == 0 && c == 113)
    }

    private val client by lazy {
        OkHttpClient.Builder().proxy(Proxy.NO_PROXY).followRedirects(false).followSslRedirects(false)
            .retryOnConnectionFailure(true).connectTimeout(3, TimeUnit.SECONDS)
            .callTimeout(6, TimeUnit.SECONDS)
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    val ips = Dns.SYSTEM.lookup(hostname)
                    if (ips.isEmpty() || !ips.all(::publicAddress)) throw UnknownHostException()
                    return ips
                }
            }).build()
    }

    private fun ByteArray.u8(i: Int) = this[i].toInt() and 255
    private fun ByteArray.u16(i: Int) = u8(i) or (u8(i + 1) shl 8)
    private fun ByteArray.i32(i: Int) = u16(i) or (u16(i + 2) shl 16)

    private fun png(data: ByteArray): Bitmap? {
        if (data.size < 24 || data.i32(0) != 0x474e_5089 || data.i32(4) != 0x0a1a_0a0d) return null
        val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(data, 0, data.size, opts)
        if (opts.outWidth !in 1..512 || opts.outHeight !in 1..512) return null
        return BitmapFactory.decodeByteArray(data, 0, data.size)
    }

    // ICO DIBs store bottom-up rows followed by a separate transparency mask.
    private fun dib(data: ByteArray, w: Int, h: Int): Bitmap? = with(data) {
        if (size < 40 || i32(0) != 40 || i32(4) != w || i32(8) != h * 2 ||
            u16(12) != 1 || i32(16) != 0) return null
        val bits = u16(14)
        if (bits !in listOf(1, 4, 8, 24, 32)) return null
        val maxColors = if (bits <= 8) 1 shl bits else 0
        val colors = i32(32).takeUnless { it == 0 } ?: maxColors
        if (colors !in 0..maxColors) return null
        val start = 40 + colors * 4
        val stride = (w * bits + 31) / 32 * 4
        val mask = start + stride * h
        val maskStride = (w + 31) / 32 * 4
        val hasMask = size >= mask + maskStride * h
        if (size < mask || (!hasMask && bits != 32)) return null
        val pixels = IntArray(w * h)
        var hasAlpha = false
        for (y in 0 until h) for (x in 0 until w) {
            val offset = start + y * stride + (x * bits / 8)
            val rgb = if (bits > 8) offset else {
                val index = (u8(offset) shr (8 - bits - (x * bits % 8))) and (maxColors - 1)
                if (index >= colors) return null
                40 + index * 4
            }
            val alpha = if (bits == 32) u8(rgb + 3) else 0
            if (alpha != 0) hasAlpha = true
            pixels[(h - 1 - y) * w + x] = (alpha shl 24) or (u8(rgb + 2) shl 16) or
                (u8(rgb + 1) shl 8) or u8(rgb)
        }
        if (!hasAlpha) for (y in 0 until h) for (x in 0 until w) {
            if (!hasMask || (u8(mask + maskStride * y + x / 8) and (128 shr (x % 8))) == 0) {
                val index = (h - 1 - y) * w + x
                pixels[index] = pixels[index] or (255 shl 24)
            }
        }
        Bitmap.createBitmap(pixels, w, h, Bitmap.Config.ARGB_8888)
    }

    private fun ico(bytes: ByteArray): Bitmap? = with(bytes) {
        if (size < 22 || i32(0) != 65536) return null
        val count = u16(4)
        val start = 6 + count * 16
        if (count !in 1..64 || start > size) return null
        fun dimension(pos: Int) = u8(pos).takeIf { it != 0 } ?: 256
        val entries = (6 until start step 16).sortedBy { pos ->
            val edge = minOf(dimension(pos), dimension(pos + 1))
            if (edge >= 48) edge else 512 - edge
        }
        for (pos in entries) {
            val length = i32(pos + 8)
            val offset = i32(pos + 12)
            if (offset !in start until size || length !in 1..(size - offset)) continue
            val frame = copyOfRange(offset, offset + length)
            val w = dimension(pos)
            val h = dimension(pos + 1)
            val image = png(frame) ?: dib(frame, w, h) ?: continue
            if (image.width == w && image.height == h) return image
        }
        null
    }

    internal fun decode(bytes: ByteArray): Bitmap? {
        if (bytes.size > LIMIT) return null
        val image = png(bytes) ?: ico(bytes) ?: return null
        return Bitmap.createScaledBitmap(image, 48, 48, true)
    }

    internal fun redirect(original: HttpUrl, current: HttpUrl, location: String): HttpUrl? {
        if (location.length !in 1..1024 || '\\' in location) return null
        val target = current.resolve(location) ?: return null
        val site = original.topPrivateDomain() ?: return null
        if (host(target.toString()) != target.host ||
            target.host !in setOf(original.host, site, "www.$site") ||
            target.query != null || target.fragment != null ||
            !target.encodedPath.matches(Regex("""/[A-Za-z0-9_./-]+[.](ico|png)""", RegexOption.IGNORE_CASE))) return null
        return target
    }

    private fun fetch(host: String): Bitmap? {
        val original = "https://$host/favicon.ico".toHttpUrlOrNull() ?: return null
        if (original.host != host || original.topPrivateDomain() == null) return null
        var url = original
        val seen = hashSetOf<HttpUrl>()
        repeat(4) {
            if (!seen.add(url)) return null
            val request = Request.Builder().url(url).build()
            client.newCall(request).execute().use { response ->
                if (response.code in listOf(301, 302, 303, 307, 308)) {
                    url = redirect(original, url, response.header("Location") ?: return null) ?: return null
                    return@use
                }
                if (response.code != 200 || !response.header("Content-Encoding","identity").equals("identity",true)) return null
                val body = response.body ?: return null
                if (body.contentLength() > LIMIT) return null
                val source = body.source()
                if (source.request(LIMIT + 1L)) return null
                return decode(source.readByteArray())
            }
        }
        return null
    }

    private class Cached(val file: File, val entry: Entry)
    private fun readCache(context: Context, host: String): Cached {
        val directory = File(context.cacheDir, "site-icons")
        val hash = MessageDigest.getInstance("SHA-256").digest(host.toByteArray())
            .toHexString()
        val file = File(directory, hash)
        val age = System.currentTimeMillis() - file.lastModified()
        val cached = if (age in 0 until WEEK * 4 && file.length() in 1L..LIMIT.toLong())
            runCatching { file.inputStream().use { decode(it.readNBytes(LIMIT + 1)) } }.getOrNull()
        else null

        if (cached == null && file.exists()) file.delete()
        return Cached(file, Entry(cached, if (cached == null) 0 else SystemClock.elapsedRealtime() + WEEK - age))
    }

    internal fun load(context: Context, host: String, download: (String) -> Bitmap?): Entry {
        val cache = readCache(context, host)
        return if (cache.entry.expires > SystemClock.elapsedRealtime()) cache.entry else refresh(cache, host, download)
    }

    private fun refresh(cacheFile: Cached, host: String, download: (String) -> Bitmap?): Entry {
        val cached = cacheFile.entry.bitmap
        val file = cacheFile.file
        val directory = requireNotNull(file.parentFile)
        val icon = runCatching { download(host) }.getOrNull()
            ?: return Entry(cached, SystemClock.elapsedRealtime() + RETRY)
        runCatching {
            directory.mkdirs()
            val cache = AtomicFile(file)
            val stream = cache.startWrite()
            try {
                check(icon.compress(Bitmap.CompressFormat.PNG, 100, stream))
                cache.finishWrite(stream)
            } catch (e: Exception) {
                cache.failWrite(stream)
                throw e
            }
            if (prunePending.compareAndSet(false, true)) main.postDelayed({
                prunePending.set(false)
                disk.execute {
                    val files = directory.listFiles()?.filter { it.name.length == 64 }.orEmpty()
                    if (files.size > COUNT) files.map { it to it.lastModified() }.sortedByDescending { it.second }
                        .drop(COUNT).forEach { it.first.delete() }
                }
            }, 1500)
        }
        return Entry(icon, SystemClock.elapsedRealtime() + WEEK)
    }

    fun clear(image: ImageView) {
        image.tag = null
        image.setImageDrawable(null)
        image.visibility = View.GONE
    }

    private fun show(image: ImageView, bitmap: Bitmap?) {
        if (bitmap == null) return
        image.setImageBitmap(bitmap)
        image.visibility = View.VISIBLE
    }

    fun bind(image: ImageView, origin: String) {
        clear(image)
        val host = host(origin) ?: return
        val context = image.context.applicationContext
        val prefs = context.getSharedPreferences("site-icons", Context.MODE_PRIVATE)
        if (!prefs.getBoolean("enabled", true)) return
        memory.get(host)?.let {
            show(image, it.bitmap)
            if (it.expires > SystemClock.elapsedRealtime()) return
        }
        val target = Target(WeakReference(image), Any())
        image.tag = target.token
        waiting[host]?.let { it.add(target); return }
        if (waiting.size >= COUNT) return
        waiting[host] = mutableListOf(target)
        val token = epoch
        fun enabled() = epoch == token && prefs.getBoolean("enabled", true)
        fun publish(entry: Entry, final: Boolean) {
            if (token != epoch) return
            val targets = if (final) waiting.remove(host) else waiting[host]
            if (!enabled()) return
            memory.put(host, entry)
            targets?.forEach { t ->
                val view = t.view.get()
                if (view != null && view.tag === t.token) show(view, entry.bitmap)
            }
        }
        disk.execute {
            val cache = runCatching { readCache(context, host) }.getOrNull()
            main.post {
                if (token != epoch) return@post
                if (cache == null || !enabled()) { waiting.remove(host); return@post }
                val fresh = cache.entry.expires > SystemClock.elapsedRealtime()
                if (cache.entry.bitmap != null) publish(cache.entry, fresh)
                if (fresh) return@post
                downloads.execute {
                    if (enabled()) {
                        val entry = refresh(cache, host, ::fetch)
                        main.post { publish(entry, true) }
                    }
                }
            }
        }
    }
}
