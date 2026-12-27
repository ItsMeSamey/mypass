package dev.mypass

import android.app.Activity
import android.content.*
import android.os.*
import android.text.InputType
import android.view.*
import android.view.inputmethod.EditorInfo
import android.widget.*
import androidx.core.widget.doAfterTextChanged
import smallthingz.ui.components.NativeButtonTouchTarget
import smallthingz.ui.components.NativeMaterialButtonView
import smallthingz.ui.components.NativeThemeMode
import smallthingz.ui.components.NativeUiAppearance
import smallthingz.ui.text.font.createFontFamilyResolver
import smallthingz.ui.unit.Density
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val session by lazy { LoginSession(applicationContext) }
    private val worker = Executors.newSingleThreadExecutor()
    private val timer = Handler(Looper.getMainLooper())
    private val timeout = Runnable { lockNow() }
    @Volatile private var epoch = 0L
    private var busy = false
    private var unlocked = false
    private val appearance = NativeUiAppearance.Default
    private val dark by lazy { NativeThemeMode.SYSTEM.isDark(resources.configuration) }
    private val colors by lazy { appearance.resolveColorScheme(this, dark) }
    private val fonts by lazy { createFontFamilyResolver(this) }
    private val density by lazy { Density(this) }
    private lateinit var root: FrameLayout
    private lateinit var page: LinearLayout
    private lateinit var status: TextView
    private val buttons = mutableListOf<NativeMaterialButtonView>()
    private val secrets = mutableListOf<EditText>()
    private var display: CharArray? = null
    private var revealed: TextView? = null
    private var back: (() -> Unit)? = null
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setRecentsScreenshotEnabled(false)
        root = FrameLayout(this).apply {
            setBackgroundColor(colors.background)
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
            isSaveFromParentEnabled = false
            setOnApplyWindowInsetsListener { v, insets ->
                val p = insets.getInsets(WindowInsets.Type.systemBars() or
                    WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                v.setPadding(p.left, p.top, p.right, p.bottom)
                insets
            }
        }
        setContentView(root)
        if (!dark) window.insetsController?.setSystemBarsAppearance(
            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS,
            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS)
        onBackInvokedDispatcher.registerOnBackInvokedCallback(0) {
            if (!busy) back?.invoke() ?: finish()
        }
    }

    override fun onResume() {
        super.onResume()
        checkVault()
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        timer.removeCallbacks(timeout)
        timer.postDelayed(timeout, 90_000)
    }

    override fun onPause() {
        retire()
        super.onPause()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) hide()
    }

    override fun onDestroy() {
        worker.shutdown()
        super.onDestroy()
    }

    private fun retire() {
        ++epoch
        busy = false
        timer.removeCallbacks(timeout)
        clear()
        unlocked = false
        session.lock()
        worker.execute { session.lock() }
    }

    private fun lockNow() {
        retire()
        checkVault()
    }

    private fun hide() {
        revealed?.text = ""
        revealed = null
        display?.fill('\u0000')
        display = null
    }

    private fun clear() {
        PasswordsChanged.onChange = null
        hide()
        secrets.forEach { it.text.clear() }
        secrets.clear()
        buttons.forEach { it.close() }
        buttons.clear()
        if (::page.isInitialized) page.removeAllViews()
        root.removeAllViews()
        back = null
    }

    private fun <T> runTask(error: String, secret: CharArray? = null, job: () -> T, done: (T) -> Unit) {
        val token = epoch
        busy = true
        status.text = "Working…"
        worker.execute {
            val result = try {
                if (epoch != token) return@execute
                runCatching(job)
            } finally { secret?.fill('\u0000') }
            timer.post {
                if (epoch != token) {
                    (result.getOrNull() as? CharArray)?.fill('\u0000')
                    return@post
                }
                busy = false
                status.text = ""
                result.fold(done) {
                    if (unlocked) {
                        retire()
                        gate(false, "$error Unlock to check the vault.")
                    } else status.text = error
                }
            }
        }
    }

    private fun screen(center: Boolean = false, list: Boolean = false, previous: (() -> Unit)? = null) {
        clear()
        back = previous
        page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = if (center) Gravity.CENTER else Gravity.TOP
            setPadding(dp(14), dp(8), dp(14), dp(8))
        }
        val content = if (list) page else ScrollView(this).apply {
            isFillViewport = true
            addView(page)
        }
        val limit = if (center) 388 else 620
        val width = if (resources.configuration.screenWidthDp > limit) dp(limit) else -1
        root.addView(content, FrameLayout.LayoutParams(width, -1, Gravity.CENTER))
        status = label("").apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            setPadding(0, 0, 0, 0)
            visibility = View.GONE
            doAfterTextChanged { visibility = if (it.isNullOrEmpty()) View.GONE else View.VISIBLE }
        }
    }

    private fun label(value: String, size: Int = 15) = TextView(this).apply {
        text = value
        textSize = size.toFloat()
        setTextColor(if (size >= 20) colors.onSurface else colors.onSurfaceVariant)
        if (size >= 20) setTypeface(typeface, android.graphics.Typeface.BOLD)
        setPadding(0, dp(3), 0, dp(3))
        page.addView(this, -2, -2)
    }

    private fun action(value: String, primary: Boolean = false, group: LinearLayout = page, run: () -> Unit) {
        val recipe = if (primary) appearance.buttons.filled else appearance.buttons.text
        val button = NativeMaterialButtonView(this, recipe, density, fonts) {
            if (!busy) { hide(); run() }
        }.apply {
            filterTouchesWhenObscured = true
            bind(value, true, colors.buttonPalette)
        }
        buttons.add(button)
        val params = if (group === page) LinearLayout.LayoutParams(-1, -2)
            else LinearLayout.LayoutParams(0, -2, 1f)
        group.addView(NativeButtonTouchTarget(button), params)
    }

    private fun field(name: String, value: String = "", sensitive: Boolean = false) = EditText(this).apply {
        isSaveEnabled = false
        filterTouchesWhenObscured = true
        hint = name
        setTextColor(colors.onSurface)
        setHintTextColor(colors.onSurfaceVariant)
        backgroundTintList = android.content.res.ColorStateList.valueOf(colors.outline)
        minimumHeight = dp(48)
        isSingleLine = true
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
            (if (sensitive) InputType.TYPE_TEXT_VARIATION_PASSWORD else 0)
        imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        setText(value)
        if (sensitive) secrets.add(this)
        page.addView(this, -1, -2)
    }

    private fun EditText.takeChars() = CharArray(length()).also {
        android.text.TextUtils.getChars(text, 0, it.size, it, 0)
        text.clear()
    }

    private fun checkVault() {
        screen(center = true)
        runTask("Cannot open vault storage. Reopen MyPass.", job = { session.exists() }) { gate(!it) }
    }

    private fun gate(create: Boolean, message: String = "") {
        screen(center = true)
        label(if (create) "Create personal vault" else "Personal vault", 24)
        if (create) label("Keep your master password safe. It cannot be recovered.").gravity = Gravity.CENTER
        val password = field("Master password", sensitive = true)
        password.requestFocus()
        val confirm = if (create) field("Confirm master password", sensitive = true) else null
        if (create) syncPrefs.edit().clear().apply()
        val linked = syncPrefs.getString("account", null)
        status.text = message.ifEmpty {
            if (linked != null && syncPrefs.getBoolean("pending", false)) "Unlock to sync pending changes." else ""
        }
        if (linked != null) PasswordsChanged.onChange = {
            if (!busy) status.text = "Unlock to sync pending changes."
        }
        fun submit() {
            if (busy) return
            if (password.length() == 0) { password.error = "Enter a master password"; return }
            if (confirm != null && !android.text.TextUtils.equals(password.text, confirm.text)) {
                confirm.error = "Passwords do not match"
                return
            }
            confirm?.text?.clear()
            val pass = password.takeChars()
            runTask(if (create) "Could not create vault." else "Could not unlock vault.", pass,
                { session.unlock(pass, create, linked) }) { unlocked = true; afterChange(it) }
        }
        action(if (create) "Create vault" else "Unlock vault", true) { submit() }
        (confirm ?: password).apply {
            imeOptions = imeOptions or EditorInfo.IME_ACTION_DONE
            setOnEditorActionListener { _, id, _ ->
                (id == EditorInfo.IME_ACTION_DONE).also { if (it) submit() }
            }
        }
        if (create) return
        if (linked != null) {
            action("Turn off automatic sync") {
                syncPrefs.edit().clear().apply()
                gate(false, "Automatic sync off.")
            }
            return
        }
        val sync = LinearLayout(this).also { page.addView(it, -1, -2) }
        action("Sync passwords via Centeral", group = sync) {
            runTask("Check your Centeral account on this device.", job = { session.account() }) { account ->
                sync.visibility = View.GONE
                label("Sync login history and Trash with this Centeral account?")
                label(account, 13)
                label("Use one vault per device and the same master password on all devices.")
                label("Automatic sync runs on unlock, after edits and when Centeral reports changes.")
                fun confirmSync(automatic: Boolean) {
                    if (password.length() == 0) password.error = "Enter your master password"
                    else {
                        val pass = password.takeChars()
                        runTask("Sync incomplete. Check Centeral and your password. Local changes may remain.",
                            pass, { session.sync(account, pass) }) {
                            if (automatic) syncPrefs.edit().putString("account", account).apply()
                            gate(false, if (automatic) "Automatic sync on." else "Sync finished on this device.")
                        }
                    }
                }
                action("Enable automatic sync", true) { confirmSync(true) }
                action("Sync once") { confirmSync(false) }
                action("Cancel") { gate(false) }
                back = { gate(false) }
            }
        }
    }

    private fun afterChange(rows: List<LoginRow>, trash: Boolean = false, query: String = "") {
        val account = syncPrefs.getString("account", null) ?: return showRows(rows, trash, query)
        syncPrefs.edit().remove("pending").apply()
        runTask("Sync interrupted. Check Centeral or turn off automatic sync.", job = {
            try { session.exchange(account) }
            catch (e: Exception) {
                if (!session.active()) throw e
                null
            }
        }) { merged ->
            if (merged != null) showRows(merged, trash, query)
            else {
                showRows(rows, trash, query, retry = false)
                status.text = "Sync pending. Check Centeral and unlock again."
            }
        }
    }

    private fun showRows(rows: List<LoginRow>, trash: Boolean = false, query: String = "", retry: Boolean = true) {
        screen(list = true, previous = { if (trash) showRows(rows) else lockNow() })
        label(if (trash) "Trash" else "Personal vault", 22)
        val bar = LinearLayout(this).also { page.addView(it, -1, -2) }
        if (!trash) action("New login", true, bar) { edit(null) { showRows(rows) } }
        action(if (trash) "Logins" else "Trash", group = bar) { showRows(rows, !trash) }
        action("Lock", group = bar) { lockNow() }
        val search = field("Search logins", query)
        val available = rows.filter { it.deleted == trash }
        var visible = available
        val adapter = object : BaseAdapter() {
            override fun getCount() = visible.size
            override fun getItem(position: Int) = visible[position]
            override fun getItemId(position: Int) = position.toLong()
            override fun getView(position: Int, recycled: View?, parent: ViewGroup): View {
                val row = getItem(position)
                return (recycled as? TextView ?: TextView(this@MainActivity).apply {
                    setPadding(dp(8), dp(8), dp(8), dp(8))
                    setTextColor(colors.onSurface)
                    textSize = 16f
                    minHeight = dp(48)
                    gravity = Gravity.CENTER_VERTICAL
                    maxLines = 3
                    ellipsize = android.text.TextUtils.TruncateAt.END
                }).apply {
                    text = listOf(row.title, row.user, row.origin, if (row.conflict) "Conflict" else "")
                        .filter { it.isNotBlank() }.joinToString("\n")
                }
            }
        }
        val list = ListView(this).apply {
            filterTouchesWhenObscured = true
            this.adapter = adapter
            setOnItemClickListener { _, _, position, _ ->
                val current = search.text.toString()
                if (!busy) detail(visible[position]) { showRows(rows, trash, current) }
            }
        }
        page.addView(list, LinearLayout.LayoutParams(-1, 0, 1f))
        fun filter(q: String) {
            visible = available.filter { it.title.contains(q, true) || it.user.contains(q, true) || it.origin.contains(q, true) }
            adapter.notifyDataSetChanged()
            status.text = when {
                visible.isNotEmpty() -> ""
                q.isNotEmpty() -> "No matching logins"
                trash -> "Trash is empty"
                else -> "No logins yet"
            }
        }
        search.doAfterTextChanged { filter(it.toString()) }
        filter(query)
        if (!syncPrefs.contains("account")) return
        // Defer changes while editing, revealing, or viewing details.
        PasswordsChanged.onChange = {
            if (!busy) afterChange(rows, trash, search.text.toString())
        }
        if (retry && syncPrefs.getBoolean("pending", false)) PasswordsChanged.onChange?.invoke()
    }

    private fun detail(row: LoginRow, previous: () -> Unit) {
        screen(previous = previous)
        label(row.title, 22)
        if (row.user.isNotEmpty()) label(row.user)
        if (row.origin.isNotEmpty()) label(row.origin)
        when {
            row.conflict -> label("Conflicting versions. Editing is disabled.")
            row.deleted -> action("Restore", true) {
                runTask("Restore failed.", job = { session.restore(row) }) { afterChange(it) }
            }
            else -> {
                val value = label("", 18)
                fun read(copy: Boolean) {
                    runTask("Password unavailable.", job = { session.reveal(row) }) { chars ->
                        if (!hasWindowFocus() || copy) {
                            try {
                                if (hasWindowFocus()) {
                                    copySecret(chars)
                                    status.text = "Copied. Clipboard history may retain your password."
                                }
                            } finally { chars.fill('\u0000') }
                        } else {
                            display = chars
                            revealed = value
                            value.setText(chars, 0, chars.size)
                            timer.postDelayed({ if (display === chars) hide() }, 10_000)
                        }
                    }
                }
                action("Reveal for 10 seconds") { read(false) }
                action("Hide") {}
                action("Copy password") { read(true) }
                action("Edit login", true) { edit(row) { detail(row, previous) } }
                action("Move to Trash") {
                    runTask("Move failed.", job = { session.trash(row) }) { afterChange(it) }
                }
            }
        }
        action("Back", run = previous)
    }

    private fun edit(row: LoginRow?, previous: () -> Unit) {
        screen(previous = previous)
        label(if (row == null) "New login" else "Edit login", 22)
        val title = field("Title", row?.title.orEmpty())
        val origin = field("Website", row?.origin.orEmpty())
        val user = field("Username", row?.user.orEmpty())
        val password = field(if (row == null) "Password" else "New password (optional)", sensitive = true)
        action("Save", true) {
            when {
                title.text.isBlank() -> title.error = "Enter a title"
                password.length() == 0 && row == null -> password.error = "Enter a password"
                else -> {
                    val name = title.text.toString()
                    val site = origin.text.toString()
                    val username = user.text.toString()
                    val pass = password.takeChars()
                    runTask("Save not confirmed.", pass, {
                        val value = if (row != null && pass.isEmpty()) session.reveal(row) else pass
                        session.save(row, name, site, username, value)
                    }) { afterChange(it) }
                }
            }
        }
        action("Cancel", run = previous)
    }
    private fun copySecret(data: CharArray) {
        val clipboard = getSystemService(ClipboardManager::class.java)!!
        val tag = java.util.UUID.randomUUID().toString()
        val clip = ClipData.newPlainText("MyPass", String(data))
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            putString("dev.mypass.tag", tag)
        }
        clipboard.setPrimaryClip(clip)
        timer.postDelayed({
            try {
                if (hasWindowFocus() &&
                    clipboard.primaryClipDescription?.extras?.getString("dev.mypass.tag") == tag)
                    clipboard.clearPrimaryClip()
            } catch (_: SecurityException) { /* Focus may have changed. */ }
        }, 30_000)
    }
}
