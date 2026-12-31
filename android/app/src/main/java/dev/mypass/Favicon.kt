package dev.mypass

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.LruCache
import android.view.View
import android.view.ViewTreeObserver
import android.graphics.Rect
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import okhttp3.Call
import java.util.concurrent.Future
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import android.widget.ImageView
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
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
    private val dnsName = Regex("""(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})""")
    private val reserved = setOf("localhost","internal","local","localdomain","lan","home","arpa",
        "test","invalid","example","onion","corp","private","intranet","alt","i2p")
    private val main = Handler(Looper.getMainLooper())
    private fun pool(size: Int) = (Executors.newFixedThreadPool(size) as ThreadPoolExecutor).apply {
        setKeepAliveTime(30,TimeUnit.SECONDS)
        allowCoreThreadTimeOut(true)
    }
    private val disk = pool(2)
    internal const val PARALLEL = 4
    internal val downloads = pool(PARALLEL)
    private val prunePending = AtomicBoolean()
    private var paused = false
    internal data class Entry(val bitmap: Bitmap?, val expires: Long)
    private val memory = LruCache<String, Entry>(COUNT)
    private val waiting = mutableMapOf<String, Job>()
    private val targets = java.util.Collections.newSetFromMap(java.util.WeakHashMap<Target, Boolean>())

    internal class Job(val host: String) {
        val stopped = AtomicBoolean()
        val call = AtomicReference<Call?>()
        var diskWork: Future<*>? = null
        var networkWork: Future<*>? = null
        val targets = mutableSetOf<Target>()
        fun cancel() {
            synchronized(this) { stopped.set(true) }
            call.getAndSet(null)?.cancel()
            // Drop just this row's queued work. A full purge on each detach
            // walks both queues repeatedly during rapid scroll or retirement.
            fun remove(pool: ThreadPoolExecutor, task: Future<*>?) {
                if (task != null && task.cancel(false) && task is Runnable) pool.remove(task)
            }
            remove(disk,diskWork)
            remove(downloads,networkWork)
        }
        fun commit(active: () -> Boolean, publish: () -> Boolean): Boolean = synchronized(this) {
            !stopped.get() && active() && publish()
        }
        fun admit(request: Call): Boolean {
            if (stopped.get()) return false
            call.set(request)
            if (!stopped.get()) return true
            call.getAndSet(null)?.cancel()
            return false
        }
    }

    internal class Target(val view: WeakReference<ImageView>, val host: String, val fallback: Drawable?) :
        View.OnAttachStateChangeListener, ViewTreeObserver.OnGlobalLayoutListener, ViewTreeObserver.OnScrollChangedListener {
        private var observer: ViewTreeObserver? = null
        private val visibleBounds = Rect()
        private var pending = false
        private val dispatch = Runnable {
            pending = false
            schedule()
        }

        fun postSchedule() {
            val image = view.get() ?: return
            // Detached rows schedule once on attach. Rebinding before then needs no queued work.
            if (pending || paused || image.tag !== this || !image.isAttachedToWindow) return
            pending = main.post(dispatch)
        }

        fun visible(image: ImageView) = image.isShown && image.getGlobalVisibleRect(visibleBounds)

        fun settled(entry: Entry) {
            removeObserver()
            // Retry a transient miss even if the row never moves or rebinds.
            val delay = entry.expires - SystemClock.elapsedRealtime()
            if (delay in 1..RETRY) pending = main.postDelayed(dispatch, delay)
        }

        fun removeObserver() {
            if (pending) {
                main.removeCallbacks(dispatch)
                pending = false
            }
            observer?.takeIf { it.isAlive }?.let { it.removeOnGlobalLayoutListener(this); it.removeOnScrollChangedListener(this) }
            observer = null
        }
        fun schedule() {
            val image = view.get() ?: return
            if (image.tag !== this || paused || !image.isAttachedToWindow) return
            if (observer !== image.viewTreeObserver) {
                removeObserver()
                observer = image.viewTreeObserver.also {
                    it.addOnGlobalLayoutListener(this)
                    it.addOnScrollChangedListener(this)
                }
            }
            if (visible(image)) enqueue(this)
            else unlink(this)
        }
        override fun onGlobalLayout() = schedule()
        override fun onScrollChanged() = schedule()
        override fun onViewAttachedToWindow(v: View) = postSchedule()
        override fun onViewDetachedFromWindow(v: View) { removeObserver(); unlink(this) }
    }

    private fun unlink(target: Target) {
        val job = waiting[target.host] ?: return
        job.targets.remove(target)
        if (job.targets.isEmpty()) {
            waiting.remove(target.host)
            job.cancel()
        }
    }
    fun pause() {
        paused = true
        waiting.values.forEach(Job::cancel)
        waiting.clear()
        targets.forEach(Target::removeObserver)
    }
    fun resume() {
        paused = false
        targets.toList().forEach { target ->
            if (target.view.get() == null) targets.remove(target) else target.postSchedule()
        }
    }
    fun retire() {
        pause()
        targets.toList().forEach { target ->
            target.view.get()?.let { clear(it, target.fallback) }
        }
        targets.clear()
        memory.evictAll()
        paused = false
    }

    private fun singleHost(origin: String, url: HttpUrl): String? {
        if (origin.length !in 4..2048 || '\\' in origin) return null
        val uri = runCatching { URI(if ("://" in origin) origin else "https://$origin") }.getOrNull() ?: return null
        if (uri.rawUserInfo != null || url.username.isNotEmpty() || url.password.isNotEmpty() ||
            url.port != if (url.isHttps) 443 else 80) return null
        val h = url.host.trimEnd('.')
        if (h.length > 253 || !dnsName.matches(h) || h.substringAfterLast('.') in reserved) return null
        return h
    }

    internal fun host(origin: String): String? {
        for (line in origin.lineSequence()) {
            val url = parseSite(line) ?: continue
            if (url.host.trimEnd('.').isEmpty()) continue
            // Never show a secondary site's icon beside the primary login label.
            return singleHost(line.trim(), url)
        }
        return null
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

    private fun raster(data: ByteArray, embedded: Boolean = false): Bitmap? {
        val png = data.size >= 24 && data.i32(0) == 0x474e_5089 && data.i32(4) == 0x0a1a_0a0d
        // Decode only bounded raster formats supported by the platform. Never render HTML or SVG.
        if (!png && (embedded || data.size < 12 || !(data.u16(0) == 0xd8ff ||
                (data.i32(0) == 0x4646_4952 && data.i32(8) == 0x5042_4557) ||
                (data.i32(0) == 0x3846_4947)))) return null
        val opts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(data, 0, data.size, opts)
        if (opts.outWidth !in 1..1024 || opts.outHeight !in 1..1024) return null
        opts.inSampleSize = 1
        if (!embedded) while (minOf(opts.outWidth, opts.outHeight) / opts.inSampleSize >= 96)
            opts.inSampleSize *= 2
        opts.inJustDecodeBounds = false
        return BitmapFactory.decodeByteArray(data, 0, data.size, opts)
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
            val image = raster(frame, embedded = true) ?: dib(frame, w, h) ?: continue
            if (image.width == w && image.height == h) return image
        }
        null
    }

    internal fun decode(bytes: ByteArray): Bitmap? {
        if (bytes.size > LIMIT) return null
        val image = raster(bytes) ?: ico(bytes) ?: return null
        return Bitmap.createScaledBitmap(image, 48, 48, true)
    }

    private val imagePath = Regex("""/[A-Za-z0-9_./-]+[.](ico|png|webp|jpe?g|gif)""", RegexOption.IGNORE_CASE)
    private val version = Regex("""(?:v|ver|version)=[a-zA-Z0-9_.-]{1,48}""")
    internal fun redirect(original: HttpUrl, current: HttpUrl, location: String, page: Boolean = false): HttpUrl? {
        if (location.length !in 1..1024 || '\\' in location || location.any { it.isISOControl() }) return null
        val target = current.resolve(location) ?: return null
        val site = original.topPrivateDomain() ?: return null
        if (!target.isHttps || target.port != 443 || host(target.toString()) != target.host ||
            target.host !in setOf(original.host, site, "www.$site") || target.fragment != null) return null
        if (page) return target.takeIf { it.encodedPath == "/" && it.query == null }
        if (!imagePath.matches(target.encodedPath)) return null
        // Cache-busting versions are common. Never send a query, even a version.
        val query = target.encodedQuery ?: return target
        return if (version.matches(query)) target.newBuilder().query(null).build() else null
    }

    private val links = Regex("<link\\b[^>]{0,2048}>", RegexOption.IGNORE_CASE)
    private val attrs = Regex("""(?:^|\s)([a-zA-Z][-a-zA-Z0-9]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
    private val words = Regex("""\s+""")
    private fun candidates(original: HttpUrl, page: HttpUrl, html: String): Sequence<HttpUrl> = sequence {
        for (link in links.findAll(html.substringBefore("</head>")).take(128)) {
            val fields = attrs.findAll(link.value).associate { match ->
                match.groupValues[1].lowercase() to (match.groups[2]?.value ?: match.groups[3]?.value ?: match.groupValues[4])
            }
            val rel = fields["rel"]?.lowercase()?.split(words).orEmpty()
            if (rel.none { it == "icon" || it == "apple-touch-icon" || it == "apple-touch-icon-precomposed" }) continue
            val target = fields["href"]?.let { redirect(original, page, it) } ?: continue
            if (target != original) yield(target)
        }
    }

    internal fun declared(original: HttpUrl, html: String) =
        candidates(original, original.resolve("/") ?: original, html).firstOrNull()

    internal fun fetch(job: Job, calls: Call.Factory = client): Bitmap? {
        val original = "https://${job.host}/favicon.ico".toHttpUrlOrNull() ?: return null
        if (original.host != job.host || original.topPrivateDomain() == null) return null
        val deadline = SystemClock.elapsedRealtime() + 9000L
        val seen = hashSetOf<HttpUrl>()
        var page = original.resolve("/") ?: return null
        fun get(start: HttpUrl, html: Boolean = false): ByteArray? {
            var url = start
            repeat(3) {
                val remaining = deadline - SystemClock.elapsedRealtime()
                if (remaining <= 0 || job.stopped.get() || seen.size >= 8 || !seen.add(url)) return null
                // Let OkHttp transparently decompress gzip. Bound the decoded stream below.
                val request = Request.Builder().url(url).header("Accept", if (html) "text/html" else "image/*").build()
                val call = calls.newCall(request)
                call.timeout().timeout(minOf(remaining, 3500L), TimeUnit.MILLISECONDS)
                if (!job.admit(call)) return null
                try {
                    call.execute().use { response ->
                        if (response.isRedirect) {
                            url = redirect(original, url, response.header("Location") ?: return null, html) ?: return null
                            return@use
                        }
                        if (response.code != 200 || job.stopped.get() ||
                            !response.header("Content-Encoding", "identity").equals("identity", true)) return null
                        val body = response.body ?: return null
                        val source = body.source()
                        if (html) {
                            page = url
                            // A large document can still have a small, useful head.
                            val limit = 128L * 1024
                            source.request(limit)
                            return source.readByteArray(minOf(limit, source.buffer.size))
                        }
                        if (body.contentLength() > LIMIT || source.request(LIMIT + 1L)) return null
                        return source.readByteArray().takeUnless { job.stopped.get() }
                    }
                } finally { job.call.compareAndSet(call, null) }
            }
            return null
        }
        fun icon(url: HttpUrl): Bitmap? = runCatching { get(url)?.let(::decode) }.getOrNull()
        icon(original)?.let { return it }
        val html = runCatching { get(page, true)?.toString(Charsets.UTF_8) }.getOrNull()
        if (html != null) for (url in candidates(original, page, html).distinct().take(4)) {
            icon(url)?.let { return it }
        }
        for (path in listOf("/favicon.ico", "/favicon.png", "/apple-touch-icon.png")) {
            page.resolve(path)?.let(::icon)?.let { return it }
        }
        return null
    }

    private class Cached(val file: File, val entry: Entry, val modified: Long)
    private fun readCache(context: Context, host: String): Cached {
        val directory = File(context.cacheDir, "site-icons")
        val hash = MessageDigest.getInstance("SHA-256").digest(host.toByteArray())
            .toHexString()
        val file = File(directory, hash)
        val modified = file.lastModified()
        val age = System.currentTimeMillis() - modified
        val cached = if (age in 0 until WEEK * 4 && file.length() in 1L..LIMIT.toLong())
            runCatching { file.inputStream().use { decode(it.readNBytes(LIMIT + 1)) } }.getOrNull()
        else null

        // Invalid cache data is an ordinary miss. Do not unlink a pathname
        // which a different visible generation might have just replaced.
        return Cached(file, Entry(cached, if (cached == null) 0 else SystemClock.elapsedRealtime() + WEEK - age), modified)
    }

    internal fun load(context: Context, host: String, download: (String) -> Bitmap?): Entry {
        val cache = readCache(context, host)
        return if (cache.entry.expires > SystemClock.elapsedRealtime()) cache.entry else refresh(cache, host, download)
    }

    internal fun stageIcon(file: File, icon: Bitmap): File? {
        val directory = requireNotNull(file.parentFile)
        if (!directory.isDirectory && !directory.mkdirs() && !directory.isDirectory) return null
        val staged = runCatching { File.createTempFile(".icon-", ".tmp", directory) }.getOrNull() ?: return null
        return try {
            FileOutputStream(staged).use { stream ->
                check(icon.compress(Bitmap.CompressFormat.PNG, 100, stream))
                stream.fd.sync()
            }
            staged
        } catch (_: Exception) { staged.delete(); null }
    }

    internal fun commitIcon(staged: File, file: File, job: Job? = null, active: () -> Boolean = { true }): Boolean {
        fun replace(): Boolean = runCatching {
            Files.move(staged.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            true
        }.getOrDefault(false)
        return if (job == null) active() && replace() else job.commit(active, ::replace)
    }

    private fun refresh(cacheFile: Cached, host: String, download: (String) -> Bitmap?,
                        active: () -> Boolean = { true }, job: Job? = null): Entry {
        val cached = cacheFile.entry.bitmap
        val file = cacheFile.file
        val directory = requireNotNull(file.parentFile)
        val icon = runCatching { download(host) }.getOrNull()
            ?: return Entry(cached, SystemClock.elapsedRealtime() + RETRY)
        if (!active()) return Entry(cached, 0)
        // A successful revalidation of identical pixels only needs a new
        // freshness timestamp. Never replace a newer cache generation here.
        if (cached != null && cached.sameAs(icon)) {
            val touch = {
                file.lastModified() == cacheFile.modified && file.setLastModified(System.currentTimeMillis())
            }
            val updated = if (job == null) active() && touch() else job.commit(active, touch)
            return Entry(cached, SystemClock.elapsedRealtime() + if (updated) WEEK else RETRY)
        }
        runCatching {
            val staged = stageIcon(file, icon) ?: return@runCatching
            try {
                if (!commitIcon(staged, file, job, active)) return@runCatching
            } finally { staged.delete() }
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

    fun clear(image: ImageView, fallback: Drawable? = null) {
        val target = image.tag as? Target
        if (target != null) {
            target.removeObserver()
            image.removeOnAttachStateChangeListener(target)
            targets.remove(target)
            unlink(target)
        }
        image.tag = null
        image.setImageDrawable(fallback)
        image.visibility = if (fallback == null) View.GONE else View.VISIBLE
        image.alpha = 1f
    }

    private fun show(target: Target, bitmap: Bitmap?): Boolean {
        val image = target.view.get() ?: return false
        if (image.tag !== target || !image.isAttachedToWindow || paused || !target.visible(image)) return false
        if (bitmap == null) image.setImageDrawable(target.fallback)
        else if ((image.drawable as? BitmapDrawable)?.bitmap !== bitmap) image.setImageBitmap(bitmap)
        image.alpha = if (bitmap == null && target.fallback == null) 0f else 1f
        image.visibility = View.VISIBLE
        return true
    }

    /** The actual target may become hidden after the request completed but
     * before the pending layout/scroll callback. Retain its observer in that
     * case, so showing the same attached row can use the cached icon. */
    internal fun publishTargets(host: String, entry: Entry, recipients: Collection<Target>, final: Boolean) {
        memory.put(host, entry)
        recipients.forEach { if (show(it, entry.bitmap) && final) it.settled(entry) }
    }

    fun bind(image: ImageView, origin: String, fallback: Drawable? = null) {
        val enabled = image.context.getSharedPreferences("site-icons", Context.MODE_PRIVATE).getBoolean("enabled", true)
        val host = if (enabled) host(origin) else null
        val old = image.tag as? Target
        if (host != null && old != null && old.host == host && old.fallback === fallback) {
            old.postSchedule()
            return
        }
        clear(image, fallback)
        if (host == null) return
        val target = Target(WeakReference(image), host, fallback)
        targets.add(target)
        image.tag = target
        // A hidden icon overlay has a visible parent; keep it laid out
        // while waiting without obscuring the generic marker.
        image.visibility = View.VISIBLE
        image.alpha = if (fallback == null) 0f else 1f
        image.addOnAttachStateChangeListener(target)
        target.postSchedule()
    }

    private fun enqueue(target: Target) {
        val image = target.view.get() ?: return
        val context = image.context.applicationContext
        val prefs = context.getSharedPreferences("site-icons", Context.MODE_PRIVATE)
        if (paused || !prefs.getBoolean("enabled", true) || image.tag !== target) return
        val host = target.host
        memory.get(host)?.let {
            val shown = show(target, it.bitmap)
            if (it.expires > SystemClock.elapsedRealtime()) {
                if (shown) target.settled(it)
                return
            }
        }
        waiting[host]?.let { it.targets.add(target); return }
        if (waiting.size >= 64) return
        val job = Job(host)
        waiting[host] = job
        job.targets.add(target)
        fun active() = !job.stopped.get() && prefs.getBoolean("enabled", true)
        fun publish(entry: Entry, final: Boolean) {
            if (waiting[host] !== job || !active() || paused) return
            if (final) waiting.remove(host)
            publishTargets(host, entry, job.targets, final)
        }
        job.diskWork = disk.submit {
            if (!active()) return@submit
            val cache = runCatching { readCache(context, host) }.getOrNull()
            main.post {
                if (waiting[host] !== job) return@post
                if (cache == null || !active() || paused) { waiting.remove(host); return@post }
                val fresh = cache.entry.expires > SystemClock.elapsedRealtime()
                if (cache.entry.bitmap != null) publish(cache.entry, fresh)
                if (fresh) return@post
                job.networkWork = downloads.submit {
                    if (active()) {
                        val entry = refresh(cache, host, { fetch(job) }, ::active, job)
                        main.post { publish(entry, true) }
                    }
                }
            }
        }
    }
}
