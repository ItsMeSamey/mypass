package dev.mypass

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.ListView
import java.io.File
import java.nio.file.Files
import java.time.Duration
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.json.JSONArray
import org.json.JSONObject
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowChoreographer
import org.robolectric.shadows.ShadowSystemClock
import smallthingz.ui.components.NativeMaterialButtonView
import smallthingz.ui.components.NativePopupMenu
import smallthingz.ui.text.view.ParagraphView

/** Run against the host build of the same --mobile executable shipped in the APK. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "w390dp-h720dp-mdpi")
class VaultFlowTest {
    private val app get() = RuntimeEnvironment.getApplication()
    private val password get() = "synthetic vault".toCharArray()
    private val clock get() = shadowOf(Looper.getMainLooper())

    private fun withActor(run: () -> Unit) {
        val actor = System.getenv("MYPASS_TEST_ACTOR").orEmpty()
        assumeTrue("Set MYPASS_TEST_ACTOR to a host mypass-sync build", actor.isNotEmpty())
        require(File(actor).isAbsolute && File(actor).canExecute())
        val original = app.applicationInfo.nativeLibraryDir
        val dir = Files.createTempDirectory(app.cacheDir.toPath(), "actor-").toFile()
        try {
            Files.createSymbolicLink(dir.resolve("libmypass.so").toPath(), File(actor).toPath())
            app.applicationInfo.nativeLibraryDir = dir.path
            run()
        } finally {
            app.applicationInfo.nativeLibraryDir = original
            dir.deleteRecursively()
        }
    }

    @Test fun emptyVaultReadsEveryCategory() = withActor {
        LoginSession.probe(app) { session ->
            assertTrue(session.unlock(password, true).isEmpty())
            assertTrue(session.archived().isEmpty())
            LocalKind.entries.forEach { assertTrue(session.localItems(it).isEmpty()) }
            assertTrue(session.codes().isEmpty())
            assertTrue(session.importedRows().isEmpty())
            assertTrue(session.notes().isEmpty())
            assertTrue(session.active())
        }
    }

    @Test fun fullSizeDesktopNoteCanBeReadEditedAndReopened() = withActor {
        LoginSession.probe(app) { session ->
            session.unlock(password, true)
            val value = "界".repeat(21_845) + "\n"
            assertTrue(value.fitsDeposit(65_536))
            assertFalse((value + "a").fitsDeposit(65_536))
            val note = session.notes("saveNote", null, "Before", value.toCharArray()).single()
            val text = session.readNote(note)
            try {
                assertTrue(text.contentEquals(value.toCharArray()))
                session.notes("saveNote", note, "After", text)
            } finally { text.fill('\u0000') }
            session.lock()
            session.unlock(password, false)
            val saved = session.notes().single()
            assertEquals("After", saved.title)
            assertTrue(session.readNote(saved).contentEquals(value.toCharArray()))
        }
    }

    @Test fun standaloneAuthenticatorRenamesKeepSettingsAndRejectStaleEdits() = withActor {
        LoginSession.probe(app) { session ->
            session.unlock(password, true)
            val settings = requireNotNull(TotpEnrollment.parse("SHA512", "8", "45"))
            val seed = "JBSWY3DPEHPK3PXP".toCharArray()
            val added = session.enroll("Example", "alex", seed, settings)!!.single()
            assertArrayEquals(CharArray(seed.size), seed)
            fun rename(base: Authenticator, key: String = "") =
                session.enroll("Example", "alex@example.org", key.toCharArray(), base.settings, base, "Travel")
            assertNull(rename(added, "!"))
            assertNull(rename(added, "==="))
            assertEquals(added.id, session.codes().single().id)
            val renamed = rename(added)!!.single()
            assertNotEquals(added.id, renamed.id)
            assertEquals(added.id.take(32), renamed.id.take(32))
            assertThrows(StaleCodeRows::class.java) { rename(added) }
            assertTrue(session.active())
            session.lock()
            session.unlock(password, false)
            val saved = session.codes().single()
            assertEquals("Travel", saved.title)
            assertEquals("Example", saved.issuer)
            assertEquals("alex@example.org", saved.account)
            assertEquals("SHA512", saved.settings.algorithm)
            val code = session.code(saved)
            assertEquals(8, code.digits.size)
            assertEquals(45_000L, code.window.periodMillis)
            code.clear()
        }
    }

    @Test fun nativeLoginSaveRejectRetryLockAndReopen() = withActor {
        LoginSession.probe(app) { session ->
            assertTrue(session.unlock(password, true).isEmpty())
            val row = session.save(null, "Mail","https://example.org","alex","fixture".toCharArray(),
                "A multiline\nnote")!!.single()
            assertTrue(row.hasNotes)
            assertFalse(row.hasTotp)
            fun attach(key: String) = session.save(row, row.title, row.origin, row.user, charArrayOf(), totp = key)
            assertNull(attach("!"))
            assertTrue(session.active())
            val updated = attach("JBSWY3DPEHPK3PXP")!!.single()
            assertTrue(updated.hasTotp)
            assertNotEquals(row.id, updated.id)
            session.lock()
            val saved = session.unlock(password, false).single()
            assertEquals(updated, saved)
            assertEquals("A multiline\nnote", String(session.loginNotes(saved)))
            assertEquals("fixture", String(session.reveal(saved)))
            val code = session.code(saved.id)
            assertEquals(6, code.digits.size)
            code.clear()
        }
    }


    private fun createPasskeyLogin(session: LoginSession): JSONObject {
        val actor = File(app.applicationInfo.nativeLibraryDir, "libmypass.so")
        val provider = ProcessBuilder(actor.path,"--mobile").directory(app.noBackupFilesDir).start()
        try {
            val reader = provider.inputStream.bufferedReader()
            val writer = provider.outputStream.bufferedWriter()
            val wire = JSONObject().put("origin","android:apk-key-hash:" + "A".repeat(43))
                .put("clientDataHash","A".repeat(43)).put("rpId","example.org")
                .put("username","fixture").put("userHandle","AQID")
                .put("excludeCredentialIds",JSONArray()).toString()
            fun call(op: String): JSONArray {
                val request = JSONObject().put("op",op)
                if (op == "portable_unlock") request.put("password",String(password))
                else request.put("portableRequest",wire)
                writer.write(request.toString()); writer.newLine(); writer.flush()
                return JSONArray(reader.readLine())
            }
            assertEquals(0,call("portable_unlock").length())
            assertTrue(call("portable_create").getJSONObject(0).has("publicKey"))
            assertTrue(call("portable_publish").getJSONObject(0).getBoolean("saved"))
        } finally { provider.destroyForcibly() }
        assertTrue(session.refreshVault().isEmpty())
        val row = session.importedRows().single()
        return row
    }

    @Test fun canAttachTotpToAPasskeyLoginWithoutAPassword() = withActor {
        val session = LoginSession(app)
        try {
            session.unlock(password, true)
            val row = createPasskeyLogin(session)
            val id = row.getString("id")
            val form = session.imported("edit_form", JSONObject().put("id",id))
            val edits = JSONArray()
            val note = "First line\n" + "n".repeat(6000) + "!"
            val specs = form.getJSONArray("editors")
            for (i in 0 until specs.length()) {
                val dto = specs.getJSONObject(i)
                val spec = ImportedEdit(dto.getJSONObject("selector"),
                    JSONObject().put("grant",form.getString("grant")).put("view",dto.getJSONObject("view")))
                val value = when {
                    spec.type == "totp" -> "otpauth://totp/Example:fixture?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60"
                    spec.notes -> note
                    else -> spec.initial
                }
                spec.change(value)?.let { edits.put(it) }
            }
            assertEquals(2, edits.length())
            assertTrue(session.saveImported(id,null,null,edits).getBoolean("changed"))
            session.lock()
            session.unlock(password,false)
            val saved = session.importedRows().single()
            val target = saved.getString("id")
            assertTrue(saved.getBoolean("hasTotp"))
            assertNotEquals(id,target)
            val preview = session.imported("preview", JSONObject().put("id",target).put("trash",false))
            assertEquals(1,preview.getJSONArray("passkeys").length())
            val fields = preview.getJSONArray("fields")
            assertTrue((0 until fields.length()).any { fields.getJSONObject(it).optString("value") == note })
            val code = requireNotNull(session.importedCode(target))
            assertEquals(8, code.digits.size)
            assertEquals(60_000L, code.window.periodMillis)
            code.clear()
        } finally { session.lock() }
    }


    private fun View.walk(): Sequence<View> = sequence {
        yield(this@walk)
        if (this@walk is ViewGroup) for (i in 0 until childCount) yieldAll(getChildAt(i).walk())
    }
    private fun View.labels() = walk().filterIsInstance<ParagraphView>().map { it.getText() }.toList()
    private fun frames(count: Int) {
        repeat(count) {
            ShadowSystemClock.advanceBy(Duration.ofMillis(16))
            clock.idle()
        }
    }
    private fun until(what: String, ready: () -> Boolean) {
        val deadline = System.nanoTime() + 10_000_000_000L
        do {
            frames(1)
            if (ready()) return
            Thread.sleep(10)
        } while (System.nanoTime() < deadline)
        fail(what)
    }

    private inner class VaultUi(val controller: org.robolectric.android.controller.ActivityController<MainActivity>) {
        val a = controller.get()
        val decor = a.window.decorView
        fun fields() = decor.walk().filterIsInstance<EditText>().filter { it.isShown }.toList()
        fun button(name: String) = decor.walk().firstOrNull {
            it.isShown && it.tooltipText == name
        }
        fun state(): String {
            val keys = listOf("busy","unlocked","foreground","categoryLoading","expires")
            return keys.associateWith { a.javaClass.getDeclaredField(it).apply { isAccessible = true }.get(a) }.toString() +
                " t=" + android.os.SystemClock.elapsedRealtime() + " uptime=" + android.os.SystemClock.uptimeMillis() + " focus=" + a.hasWindowFocus() + " page=" + decor.labels()
        }
        fun tap(name: String) {
            val v = checkNotNull(button(name)) { "Missing $name in ${decor.labels()}" }
            assertTrue(state(), v.isAttachedToWindow && a.hasWindowFocus())

            assertTrue("Click $name", v.performClick())

            frames(22)
        }
        fun menu(): NativePopupMenu<*> {
            val controls = a.javaClass.getDeclaredField("controls").apply { isAccessible = true }.get(a) as List<*>
            return checkNotNull(controls.filterIsInstance<NativePopupMenu<*>>().lastOrNull()) { state() }
        }
        fun captureMenu(name: String, showMenu: Boolean = true) {
            val target = System.getenv("MYPASS_RENDER_DIR") ?: return
            val overlay = if (showMenu) menu() else null
            val top = IntArray(2)
            val base = IntArray(2)
            decor.getLocationOnScreen(base)
            overlay?.getLocationOnScreen(top)
            val bitmap = android.graphics.Bitmap.createBitmap(decor.width,decor.height,android.graphics.Bitmap.Config.ARGB_8888)
            val canvas = android.graphics.Canvas(bitmap)
            decor.draw(canvas)
            canvas.translate((top[0] - base[0]).toFloat(),(top[1] - base[1]).toFloat())
            overlay?.draw(canvas)
            File(target, "mypass-$name.png").outputStream().use {
                bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG,100,it)
            }
            bitmap.recycle()
        }
        fun choose(name: String) {
            val label = menu().walk().filterIsInstance<ParagraphView>().single { it.getText() == name }
            assertTrue("Menu $name", (label.parent as View).performClick())
            frames(25)
            controller.windowFocusChanged(true)
            frames(13)
        }

        fun readImage(setup: EditText, otp: String) {
            choose("Read from image")
            deliverImage(otp)
            until("QR image fills the setup key in the same draft") { setup.text.toString() == otp }
        }
        fun deliverImage(otp: String) {
            val picker = shadowOf(a).nextStartedActivityForResult
            assertEquals("image/*", picker.intent.type)
            val qr = requireNotNull(Barcode.render("QR_CODE\n$otp",420,420))
            val png = java.io.ByteArrayOutputStream()
            try { assertTrue(qr.compress(android.graphics.Bitmap.CompressFormat.PNG,100,png)) }
            finally { qr.recycle() }
            val uri = Uri.parse("content://fixture.example/qr.png")
            shadowOf(a.contentResolver).registerInputStream(uri, png.toByteArray().inputStream())
            controller.windowFocusChanged(false)
            controller.pause()
            shadowOf(a).receiveResult(picker.intent,Activity.RESULT_OK,Intent().setData(uri))
            controller.resume().windowFocusChanged(true)
        }
        fun checkKeepOriginal() {
            val input = fields().single { it.hint?.toString() == "Unchanged" &&
                (it.parent as View).walk().any { control -> control.tooltipText == "Set up authenticator" } }
            input.setText("JBSWY3DPEHPK3PXP")
            tap("Remove authenticator")
            assertFalse(input.isEnabled)
            assertTrue(input.text.isEmpty())
            tap("Keep authenticator")
            assertTrue(input.isEnabled && input.text.isEmpty())
            assertEquals("Unchanged", input.hint.toString())
            tap("Save")
        }
    }

    private fun withVaultUi(create: Boolean, run: VaultUi.() -> Unit) {
        app.getSharedPreferences("site-icons", 0).edit().putBoolean("enabled", false).commit()
        // Keep Android's simulated wall clock in the same TOTP window as the Rust child.
        val wall = File.createTempFile("test-clock", null, app.cacheDir)
        android.os.SystemClock.setCurrentTimeMillis(wall.lastModified())
        wall.delete()
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            controller.windowFocusChanged(true)
            // Multiple ViewRoots must share the same paced virtual vsync.
            ShadowChoreographer.setPaused(true)
            ShadowChoreographer.setFrameDelay(Duration.ofMillis(16))
            with(VaultUi(controller)) {
                until("Vault password form") { fields().size == (if (create) 2 else 1) }
                fields().forEach { it.setText(String(password)) }
                decor.walk().filterIsInstance<NativeMaterialButtonView>().single { it.isShown }.performClick()
                until("Home") { button("New item") != null }
                controller.windowFocusChanged(true)
                frames(22)
                assertNull(button("Group by"))
                assertTrue(state(), button("Lock") != null)
                run.invoke(this)
            }
        }
    }

    @Test fun importedLoginQrFromPickerKeepsPasskeyAndNotes() = withActor {
        val initial = LoginSession(app)
        val note = "Already saved\\nKeep this line"
        val id = try {
            initial.unlock(password, true)
            val login = createPasskeyLogin(initial).getString("id")
            val edit = JSONObject().put("type","field").put("kind",1).put("index",0).put("value",note)
            assertTrue(initial.saveImported(login, null, null, JSONArray().put(edit)).getBoolean("changed"))
            initial.importedRows().single().getString("id")
        } finally { initial.lock() }
        withVaultUi(create = false) {
            tap("New item")
            choose("Authenticator")
            choose("Add to existing login")
            fun openLogin() {
                until("Imported login in picker") { "Choose login" in decor.labels() && "example.org" in decor.labels() }
                val list = decor.walk().filterIsInstance<ListView>().single()
                assertTrue((list.getChildAt(0) as ViewGroup).getChildAt(0).performClick())
                until("Passkey-backed editor") { button("Set up authenticator") != null && fields().any { it.text.toString() == note } }
                assertTrue("Passkeys" in decor.labels())
            }
            openLogin()
            tap("Back")
            openLogin()
            val setup = fields().single { it.hint.toString() == "Enter key or scan QR" }
            val original = fields().single { it.text.toString() == note }
            tap("Set up authenticator")
            readImage(setup, "otpauth://totp/Example:fixture?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60")
            assertTrue(original.isShown)
            assertEquals(note, original.text.toString())
            tap("Save")
            until("Imported login in Authenticator") { button("Add authenticator") != null && "example.org" in decor.labels() }
            val list = decor.walk().filterIsInstance<ListView>().single()
            assertTrue((list.getChildAt(0) as ViewGroup).getChildAt(0).performClick())
            until("Imported details") { button("Edit item") != null }
            tap("Edit item")
            until("Imported authenticator editor") { button("Remove authenticator") != null }
            checkKeepOriginal()
            until("No replacement prompt") { button("Edit item") != null }
            tap("Back")
            tap("Back")
            tap("Lock")
            until("Vault locked") { fields().size == 1 }
        }
        val reopened = LoginSession(app)
        try {
            assertTrue(reopened.unlock(password, false).isEmpty())
            assertTrue(reopened.codes().isEmpty())
            val saved = reopened.importedRows().single()
            assertTrue(saved.getBoolean("hasTotp"))
            val current = saved.getString("id")
            assertEquals(id.take(32), current.take(32))
            assertNotEquals(id, current)
            val preview = reopened.imported("preview", JSONObject().put("id",current).put("trash",false))
            val keys = preview.getJSONArray("passkeys")
            assertEquals(1, keys.length())
            assertEquals("example.org", keys.getJSONObject(0).getString("rp_id"))
            val fields = preview.getJSONArray("fields")
            assertTrue((0 until fields.length()).any { fields.getJSONObject(it).optString("value") == note })
            val code = requireNotNull(reopened.importedCode(current))
            try {
                assertEquals(8, code.digits.size)
                assertEquals(60_000L, code.window.periodMillis)
            } finally { code.clear() }
        } finally { reopened.lock() }
    }

    @Test fun legacyAssetsAndKeysShowDetailsAndAttachmentsWithoutEditing() = withActor {
        val session = LoginSession(app)
        try {
            session.unlock(password, true)
            session.notes("saveNote", null, "[Asset] Travel", "Trip details".toCharArray())
            session.notes("saveNote", null, "[Key] License", "Synthetic key".toCharArray())
        } finally { session.lock() }
        withVaultUi(create = false) {
            val notes = decor.walk().filterIsInstance<ParagraphView>().first { it.getText() == "Secure notes" }
            assertTrue((notes.parent as View).performClick())
            fun open(title: String) {
                until("Note list") { title in decor.labels() }
                val item = decor.walk().first { it.isClickable && it.contentDescription?.toString()?.substringBefore(',') == title }
                assertTrue(item.performClick())
                until("Detail and attachment controls") { button("Edit note") != null && button("Attach file") != null }
                assertNull(button("Lock"))
            }
            open("Travel")
            assertTrue("Trip details" in decor.labels())
            tap("Back")
            open("License")
            assertTrue("Key or license text" in decor.labels())
            assertFalse("Synthetic key" in decor.labels())
            assertTrue(fields().single().text.isEmpty())
            val reveal = decor.walk().first { it.isClickable && it.contentDescription == "Show Key or license text" }
            assertTrue(reveal.performClick())
            until("Reveal key in place") { fields().single().text.toString() == "Synthetic key" }
            frames(2)
            controller.windowFocusChanged(false)
            frames(2)
            assertFalse(a.hasWindowFocus())
            assertTrue(fields().single().text.isEmpty())
        }
    }

    @Test @Config(qualifiers = "w320dp-h560dp-notnight-mdpi")
    fun compactHomeLight() = inspectCompactHome("light", 1f)

    @Test @Config(qualifiers = "w320dp-h560dp-night-mdpi")
    fun compactHomeDarkLarge() = inspectCompactHome("dark", 1.6f)

    private fun inspectCompactHome(mode: String, scale: Float) = withActor {
        RuntimeEnvironment.setFontScale(scale)
        try {
            withVaultUi(create = true) {
                fun checkTarget(name: String) {
                    val v = requireNotNull(button(name)) { name }
                    val rect = android.graphics.Rect()
                    assertTrue(name, v.getGlobalVisibleRect(rect))
                    assertEquals(name, v.width, rect.width())
                    assertEquals(name, v.height, rect.height())
                }
                captureMenu("compact-$mode-home", false)
                for (name in listOf("Lock", "Change vault", "Search vault", "Password generator")) checkTarget(name)
                tap("Search vault")
                checkTarget("Lock")
                checkTarget("Close search")
                assertTrue(fields().single().width >= 96)
                captureMenu("compact-$mode-search", false)
                tap("Close search")
                tap("Change vault")
                captureMenu("compact-$mode-switch", false)
                tap("Back")
                tap("Lock")
                until("Locked") { fields().size == 1 }
                captureMenu("compact-$mode-gate", false)
            }
        } finally { RuntimeEnvironment.setFontScale(1f) }
    }

    @Test fun listOpensAndAcceptsInputBeforeMetadataAndCategoryReadsFinish() = withActor {
        val session = LoginSession(app)
        try {
            session.unlock(password, true)
            checkNotNull(session.save(null, "Mail", "https://example.org", "alex", "fixture".toCharArray(), ""))
        } finally { session.lock() }
        withVaultUi(create = false) {
            fun hold(field: String): java.util.concurrent.CountDownLatch {
                val executor = a.javaClass.getDeclaredField(field).apply { isAccessible = true }
                    .get(a) as java.util.concurrent.Executor
                val started = java.util.concurrent.CountDownLatch(1)
                val release = java.util.concurrent.CountDownLatch(1)
                executor.execute { started.countDown(); release.await(20, java.util.concurrent.TimeUnit.SECONDS) }
                until("Paused $field") { started.count == 0L }
                return release
            }
            val storage = hold("worker")
            val index = hold("indexer")
            try {
                val logins = decor.walk().filterIsInstance<ParagraphView>().first { it.getText() == "Logins" }
                // Paused Robolectric vsync measures layout. Render the first available
                // frame explicitly and report the host duration separately.
                val frame = android.graphics.Bitmap.createBitmap(decor.width, decor.height, android.graphics.Bitmap.Config.ARGB_8888)
                val hostStart = System.nanoTime()
                val start = android.os.SystemClock.uptimeMillis()
                assertTrue((logins.parent as View).performClick())
                assertNotNull(button("New login"))
                val progress = a.javaClass.getDeclaredField("progress").apply { isAccessible = true }.get(a) as View
                assertTrue(progress.isShown)
                frames(1)
                val list = decor.walk().filterIsInstance<ListView>().single()
                assertTrue(list.isShown && list.width > 0 && list.height > 0)
                assertFalse("No logins yet" in decor.labels())
                val shell = android.os.SystemClock.uptimeMillis() - start
                try { decor.draw(android.graphics.Canvas(frame)) } finally { frame.recycle() }
                val hostMicros = (System.nanoTime() - hostStart) / 1000
                assertTrue("First layout took $shell ms", shell <= 32)
                index.countDown()
                until("Partial login rows") { "example.org" in decor.labels() }
                assertTrue(progress.isShown)
                println("Host click through software draw $hostMicros us. Synthetic layout $shell ms, partial rows ${android.os.SystemClock.uptimeMillis()-start} ms (virtual clock)")
                tap("Back")
                assertNotNull(button("Lock"))
            } finally {
                index.countDown()
                storage.countDown()
            }
            until("New screen loaded") {
                !a.javaClass.getDeclaredField("categoryLoading").apply { isAccessible = true }.getBoolean(a)
            }
            assertFalse("example.org" in decor.labels())
        }
    }

    @Test fun repeatedFolderSearchRetiresQueuedIndexesAndUsesLatestQuery() = withActor {
        val session = LoginSession(app)
        try {
            session.unlock(password, true)
            for (host in listOf("alpha.test", "beta.test"))
                checkNotNull(session.save(null, "Mail", "https://$host", "alex", "fixture".toCharArray(), ""))
        } finally { session.lock() }
        withVaultUi(create = false) {
            val indexer = a.javaClass.getDeclaredField("indexer").apply { isAccessible = true }
                .get(a) as java.util.concurrent.ThreadPoolExecutor
            val started = java.util.concurrent.CountDownLatch(1)
            val release = java.util.concurrent.CountDownLatch(1)
            indexer.execute { started.countDown(); release.await(20, java.util.concurrent.TimeUnit.SECONDS) }
            try {
                until("Index worker paused") { started.count == 0L }
                fun open(query: String) {
                    val logins = decor.walk().filterIsInstance<ParagraphView>().first { it.getText() == "Logins" }
                    assertTrue((logins.parent as View).performClick())
                    tap("Search logins")
                    fields().single().setText(query)
                    frames(1)
                    assertEquals(1, indexer.queue.size)
                    assertFalse("No matching items" in decor.labels())
                }
                open("alpha")
                tap("Close search")
                tap("Back")
                assertEquals(1, indexer.queue.size)
                open("beta")
                fields().single().setText("alpha")
                fields().single().setText("beta")
            } finally { release.countDown() }
            until("Final query published") { "beta.test" in decor.labels() }
            assertFalse("alpha.test" in decor.labels())
            assertEquals(0, indexer.queue.size)
        }
    }

    @Test fun slowDetailReadCannotBlockBackOrPublishOnAnotherScreen() = withActor {
        val session = LoginSession(app)
        try {
            session.unlock(password, true)
            checkNotNull(session.save(null, "Mail", "https://example.org", "alex", "fixture".toCharArray(), "Late note"))
        } finally { session.lock() }
        withVaultUi(create = false) {
            val logins = decor.walk().filterIsInstance<ParagraphView>().first { it.getText() == "Logins" }
            assertTrue((logins.parent as View).performClick())
            until("Login list") { "example.org" in decor.labels() && button("New login") != null }
            val worker = a.javaClass.getDeclaredField("worker").apply { isAccessible = true }
                .get(a) as java.util.concurrent.Executor
            val blocked = java.util.concurrent.CountDownLatch(1)
            val release = java.util.concurrent.CountDownLatch(1)
            val drained = java.util.concurrent.CountDownLatch(1)
            worker.execute { blocked.countDown(); release.await(15, java.util.concurrent.TimeUnit.SECONDS) }
            try {
                until("Worker blocked") { blocked.count == 0L }
                val list = decor.walk().filterIsInstance<ListView>().single()
                assertTrue((list.getChildAt(0) as ViewGroup).getChildAt(0).performClick())
                assertNotNull(button("Edit login"))
                tap("Back")
                assertNotNull(button("New login"))
                tap("Back")
                tap("Password generator")
                assertNotNull(button("Copy password"))
            } finally { release.countDown() }
            worker.execute { drained.countDown() }
            until("Previous page retired") { drained.count == 0L }
            frames(8)
            assertFalse("Late note" in decor.labels())
            assertNotNull(button("Copy password"))
        }
    }

    @Test fun scanThenAttachToNativeLoginAndUndoReplacement() = withActor {
        val initial = LoginSession(app)
        try {
            initial.unlock(password, true)
            checkNotNull(initial.save(null, "Mail", "https://example.org", "alex", "fixture".toCharArray(), ""))
        } finally { initial.lock() }
        withVaultUi(create = false) {
            tap("New item")
            choose("Authenticator")
            choose("Read from image")
            deliverImage("otpauth://totp/Mail:alex?secret=GEZDGNBVGY3TQOJQ&issuer=Mail&digits=8&period=45")
            until("Attach from review") { button("Add to existing login") != null }
            tap("Add to existing login")
            until("Choose login") { "example.org" in decor.labels() && "Choose login" in decor.labels() }
            val list = decor.walk().filterIsInstance<ListView>().single()
            assertTrue((list.getChildAt(0) as ViewGroup).getChildAt(0).performClick())
            until("Single transfer prefills key") { fields().singleOrNull { it.hint?.toString() == "Enter key or scan QR" }?.text?.contains("digits=8&period=45") == true }
            tap("Save")
            until("Linked code") { button("Add authenticator") != null && "example.org" in decor.labels() }
            val codes = decor.walk().filterIsInstance<ListView>().single()
            assertTrue((codes.getChildAt(0) as ViewGroup).getChildAt(0).performClick())
            until("Edit linked login") { button("Edit login") != null }
            tap("Edit login")
            until("Native authenticator editor") { button("Remove authenticator") != null }
            checkKeepOriginal()
            until("Original retained") { button("Edit login") != null }
            tap("Back")
            tap("Back")
            tap("Lock")
            until("Vault locked") { fields().size == 1 }
        }
        val reopened = LoginSession(app)
        try {
            val saved = reopened.unlock(password, false).single()
            assertTrue(reopened.codes().isEmpty())
            assertTrue(saved.hasTotp)
            val code = reopened.code(saved.id)
            try {
                assertEquals(8, code.digits.size)
                assertEquals(45_000L, code.window.periodMillis)
            } finally { code.clear() }
        } finally { reopened.lock() }
    }

    @Test fun homeAddAndAuthenticatorMenusAttachToExistingLogin() = withActor {
        withVaultUi(create = true) {
            tap("Password generator")
            assertNull(button("Lock"))
            assertEquals(24, fields().single().length())
            assertNotNull(button("Copy password"))
            assertFalse(decor.walk().any { it is NativeMaterialButtonView && it.isShown })
            val generated = fields().single().text.toString()
            tap("Generate again")
            assertNotEquals(generated, fields().single().text.toString())
            captureMenu("generator", false)
            tap("Back")
            tap("New item")
            assertEquals(listOf("Login", "Secure note", "Card", "Identity", "Authenticator", "File", "Barcode"), menu().labels())
            captureMenu("create-menu")
            choose("Login")
            assertEquals(5, fields().size)
            listOf("alex","fixture","","https://example.org","Note").zip(fields()).forEach { (value, input) ->
                input.setText(value)
            }
            tap("Save")
            until("Logins") { button("Group by") != null }
            tap("Group by")
            assertTrue(menu().labels().containsAll(listOf("No grouping","Domain","Username")))
            captureMenu("group-menu")
            choose("Domain")
            tap("Back")
            tap("New item")
            choose("Authenticator")
            assertEquals(listOf("Scan QR code","Read from image","Enter manually","Add to existing login"),menu().labels())
            captureMenu("auth-menu")
            choose("Add to existing login")
            until("Login picker") { "Choose login" in decor.labels() && "example.org" in decor.labels() }
            val list = decor.walk().filterIsInstance<ListView>().single()
            ((list.getChildAt(0) as ViewGroup).getChildAt(0)).performClick()
            until("Login editor with notes") { fields().lastOrNull()?.text?.toString() == "Note" }
            assertFalse("Undo last edit" in decor.labels())
            assertNull(button("Lock"))
            tap("Set up authenticator")
            assertTrue(menu().labels().containsAll(listOf("Scan QR code","Read from image")))
            captureMenu("attach-menu")
            choose("Enter manually")
            val setup = fields().single { it.hint?.toString() == "Enter key or scan QR" }
            assertTrue(setup.hasFocus())
            fields().last().setText("Note in progress")
            tap("Set up authenticator")
            readImage(setup, "otpauth://totp/Example:alex?secret=JBSWY3DPEHPK3PXP&issuer=Example")
            assertSame(setup, fields().single { it.hint?.toString() == "Enter key or scan QR" })
            assertEquals("Note in progress", fields().last().text.toString())
            fields().last().setText("Note")
            tap("Save")
            until("Saved to Authenticator") { button("Add authenticator") != null && "example.org" in decor.labels() }
            tap("Back")
            val authRow = decor.walk().filterIsInstance<ParagraphView>().first { it.getText() == "Authenticator" }
            assertTrue((authRow.parent as View).performClick())
            until("Live code on the Authenticator row") {
                decor.labels().any { it.matches(Regex("[0-9]{3} [0-9]{3}")) }
            }
            assertNotNull(button("Copy code"))
            frames(6)
            assertTrue("Digits must remain visible after ListView relayout",
                decor.labels().any { it.matches(Regex("[0-9]{3} [0-9]{3}")) })
            captureMenu("authenticator-live", false)
            controller.windowFocusChanged(false)
            frames(2)
            assertFalse(a.hasWindowFocus())
            assertFalse(decor.labels().any { it.matches(Regex("[0-9]{3} [0-9]{3}")) })
            controller.windowFocusChanged(true)
            until("Code after returning to MyPass") { decor.labels().any { it.matches(Regex("[0-9]{3} [0-9]{3}")) } }
            val codes = decor.walk().filterIsInstance<ListView>().single()
            assertTrue(((codes.getChildAt(0) as ViewGroup).getChildAt(0)).performClick())
            until("Login with account, live code and notes") {
                "Note" in decor.labels() && decor.labels().any { it.matches(Regex("[0-9]{3} [0-9]{3}")) }
            }
            assertNotNull(button("Archive"))
            assertNull(button("Lock"))
            frames(6)
            captureMenu("login-live", false)
            tap("Back")
            tap("Back")
            tap("New item")
            choose("Barcode")
            assertEquals(listOf("Scan barcode","Read from images","Enter manually"),menu().labels())
            captureMenu("barcode-menu")
            choose("Enter manually")
            assertTrue("Add barcode" in decor.labels())
            assertEquals(2, fields().size)
            tap("Back")
            tap("Back")
            tap("New item")
            choose("Authenticator")
            choose("Enter manually")
            assertEquals(3, fields().size)
            listOf("Travel", "alex", "JBSWY3DPEHPK3PXP").zip(fields()).forEach { (value, input) ->
                input.setText(value)
            }
            tap("Save")
            until("Standalone authenticator in list") { "Travel" in decor.labels() && button("Group by") != null }
            val entry = decor.walk().single { it.contentDescription == "Travel, alex" }
            assertTrue(entry.performClick())
            until("Standalone authenticator details") { button("Edit authenticator") != null }
            assertNull(button("Lock"))
            tap("Edit authenticator")
            assertEquals(listOf("Travel","alex",""), fields().map { it.text.toString() })
            assertEquals("Unchanged", fields().last().hint.toString())
            fields()[1].setText("alex@example.org")
            frames(6)
            captureMenu("code-edit", false)
            tap("Save")
            until("Renamed account and live code") {
                "alex@example.org" in decor.labels() && decor.labels().any { it.matches(Regex("[0-9]{3} [0-9]{3}")) }
            }
            // Updating the paragraph schedules a fresh text layout for the next frame.
            frames(6)
            val digits = decor.walk().filterIsInstance<ParagraphView>().single {
                it.isShown && it.getText().matches(Regex("[0-9]{3} [0-9]{3}"))
            }
            val bitmap = android.graphics.Bitmap.createBitmap(digits.width, digits.height, android.graphics.Bitmap.Config.ARGB_8888)
            digits.draw(android.graphics.Canvas(bitmap))
            val pixels = IntArray(digits.width * digits.height)
            bitmap.getPixels(pixels, 0, digits.width, 0, 0, digits.width, digits.height)
            bitmap.recycle()
            assertTrue("The live code must paint its digits", pixels.count { it ushr 24 > 0 } > 60)
            captureMenu("code-updated", false)
            tap("Back")
            tap("Back")
            tap("New item")
            choose("Card")
            val card = fields()
            assertEquals(6, card.size)
            listOf("Synthetic card", "界".repeat(200), "12345678", "12", "2030", "012").zip(card).forEach { (value, field) ->
                field.setText(value)
            }
            tap("Save")
            assertTrue("A rejected save must retain the masked card values",
                card[2].text.toString() == "12345678" && card[5].text.toString() == "012")
            card[1].setText("Example")
            tap("Save")
            until("Card retry saved") { "Synthetic card" in decor.labels() && "Cards" in decor.labels() && button("Add item") != null }
            tap("Back")
            tap("Lock")
            until("Locked") { fields().size == 1 }
            frames(8)
            captureMenu("locked-add", false)
            val reopened = LoginSession(app)
            try {
                val login = reopened.unlock(password, false).single()
                assertTrue(login.hasTotp)
                assertEquals("Note", String(reopened.loginNotes(login)))
                assertEquals("fixture", String(reopened.reveal(login)))
                assertEquals(6, reopened.code(login.id).digits.size)
                assertEquals("alex@example.org", reopened.codes().single().account)
                val saved = reopened.localItems(LocalKind.Card).single()
                assertTrue(reopened.revealLocal(saved, LocalField.Number).contentEquals("12345678".toCharArray()))
                assertTrue(reopened.revealLocal(saved, LocalField.Cvv).contentEquals("012".toCharArray()))
            } finally { reopened.lock() }
        }
    }

    @Test fun tenRowsDisappearImmediatelyAndRollbackWithoutKeepingSelection() = withActor {
        withVaultUi(create = true) {
            val activity = a
            val cls = MainActivity::class.java
            fun field(name: String) = cls.getDeclaredField(name).apply { isAccessible = true }
            val ids = (1..10).map { it.toString(16).padStart(32, '0') + "a".repeat(32) }
            field("currentRows").set(activity, ids.map { LoginRow(it, "Example", "", "", false, false) })
            cls.getDeclaredMethod("localCategories", String::class.java, String::class.java)
                .apply { isAccessible = true }.invoke(activity, "Logins", "")
            val root = activity.window.decorView
            val list = root.walk().filterIsInstance<ListView>().single()
            until("Indexed ten synthetic rows") { list.adapter.count == 10 }
            val pending = field("pendingTrash").get(activity) as PendingTrash
            @Suppress("UNCHECKED_CAST")
            val repaint = field("repaintList").get(activity) as () -> Unit
            fun first() = (list.adapter.getView(0, null, list) as ViewGroup).getChildAt(0)
            assertEquals(10, list.adapter.count)
            first().performLongClick()
            root.walk().first { it.tooltipText == "Select all visible items" }.performClick()
            assertTrue(first().isSelected)
            assertTrue(pending.begin(ids))
            repaint()
            assertEquals(0, list.adapter.count)
            assertFalse(field("busy").getBoolean(activity))
            assertFalse(pending.begin(ids))
            pending.complete(ids, false)
            repaint()
            assertEquals(10, list.adapter.count)
            assertFalse(first().isSelected)
            assertTrue(pending.begin(ids))
            pending.complete(ids, true)
            pending.refreshed(ids.toSet())
            repaint()
            assertEquals(0, list.adapter.count)
            pending.refreshed(emptySet())
            assertFalse(ids.first() in pending)
        }
    }

    @Test @Config(qualifiers = "w320dp-h560dp-night-mdpi")
    fun longPressSelectsExactRowsWithoutOpeningThem() = withActor {
        withVaultUi(create = true) {
            val activity = a
            val cls = MainActivity::class.java
            cls.getDeclaredField("currentRows").apply { isAccessible = true }.set(activity, listOf(
                LoginRow("01", "First", "", "", false, false),
                LoginRow("02", "Second", "", "", false, false),
                LoginRow("03", "Conflict", "", "", false, true)
            ))
            cls.getDeclaredMethod("localCategories", String::class.java, String::class.java)
                .apply { isAccessible = true }.invoke(activity, "Logins", "")
            val root = activity.window.decorView
            val list = root.walk().filterIsInstance<ListView>().single()
            until("Indexed synthetic selection") { list.adapter.count == 3 }
            fun row(index: Int) = (list.adapter.getView(index, null, list) as ViewGroup).getChildAt(0)
            fun control(name: String) = root.walk().first { it.tooltipText == name }
            assertTrue(row(0).performLongClick())
            frames(2)
            val selection = root.walk().filterIsInstance<ToolbarLayout>().single { it.visibility == View.VISIBLE &&
                it.walk().any { child -> child.tooltipText == "Cancel selection" } }
            fun checkControls(width: Int, action: String, stacked: Boolean) {
                val exact = View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY)
                selection.measure(exact, View.MeasureSpec.makeMeasureSpec(600, View.MeasureSpec.AT_MOST))
                selection.layout(0, 0, width, selection.measuredHeight)
                val lead = selection.getChildAt(0) as ViewGroup
                assertTrue(lead.getChildAt(1).width > 0)
                val strip = selection.getChildAt(1)
                assertEquals(stacked, strip.top >= lead.bottom)
                val target = control(action)
                assertTrue(target.width > 0 && target.height > 0)
                assertTrue(strip.left >= 0 && strip.right <= width)
            }
            val unit = toolbarTarget(activity.resources.displayMetrics.density)
            checkControls(unit * 3, "Move selected to Trash", true)
            checkControls(unit * 8, "Move selected to Trash", false)
            assertTrue(row(0).isSelected)
            assertFalse(row(1).isSelected)
            assertFalse(row(2).isLongClickable)
            row(1).performClick()
            assertTrue(row(1).isSelected)
            control("Move selected to Trash").performClick()
            checkControls(unit * 3, "Confirm move to Trash", true)
            assertTrue(control("Confirm move to Trash").isClickable)
            control("Cancel selection").performClick()
            assertFalse(row(0).isSelected)
            assertFalse(row(1).isSelected)
            assertFalse(cls.getDeclaredField("busy").apply { isAccessible = true }.getBoolean(activity))
        }
    }
}
