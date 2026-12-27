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
import smallthingz.ui.reverb.ReverbDesign
import smallthingz.ui.components.setNativeContentView
import smallthingz.ui.components.nativePanel
import smallthingz.ui.components.NativeStandardIconButtonView
import smallthingz.ui.components.NativeCircularProgress
import smallthingz.ui.components.NativeScreenSpacing
import smallthingz.ui.icons.MaterialRoundedIcon
import smallthingz.ui.icons.MaterialRoundedIconDrawable
import smallthingz.ui.icons.NativeGlyphView
import smallthingz.ui.platform.AndroidUiDispatcher
import smallthingz.ui.runtime.MonotonicFrameClock
import smallthingz.ui.text.NativeTypographyRole
import smallthingz.ui.text.NativeTypographyRole.*
import smallthingz.ui.text.view.ParagraphView
import smallthingz.ui.components.NativeToggleRow
import smallthingz.ui.components.NativeMaterialSwitchView
import smallthingz.ui.text.style.TextOverflow
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.cancel
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val session by lazy { LoginSession(applicationContext) }
    private val worker = Executors.newSingleThreadExecutor()
    private val timer = Handler(Looper.getMainLooper())
    private val screenSession by lazy { ScreenSession(applicationContext, session) }
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF && (screenSession.enabled || stayUnlocked)) {
                retire()
                if (foreground) gate(false)
            }
        }
    }
    private var stayUnlocked = false
    private var syncing = false
    private var currentRows = emptyList<LoginRow>()
    private var updateList: ((List<LoginRow>) -> Unit)? = null
    private val biometrics by lazy { BiometricUnlock(this) }
    private var offerBiometric = true
    private val identityWorker = Executors.newSingleThreadExecutor()
    @Volatile private var discoveredAccount: String? = null
    private var foreground = false
    private var expires = 0L
    private val timeout = Runnable { if (foreground) lockNow() else retire() }
    @Volatile private var epoch = 0L
    private var busy = false
    private var unlocked = false
    private val appearance = ReverbDesign.appearance
    private val dark by lazy { NativeThemeMode.SYSTEM.isDark(resources.configuration) }
    private val design by lazy { ReverbDesign.theme(this, dark) }
    private val colors get() = design.palette
    private val fonts get() = design.fontResolver
    private val density get() = design.density
    private lateinit var root: FrameLayout
    private lateinit var page: LinearLayout
    private lateinit var status: ParagraphView
    private val motion by lazy { CoroutineScope(AndroidUiDispatcher.Main) }
    private lateinit var progress: NativeCircularProgress
    private var notice: String = ""
        set(value) {
            field = value
            status.setText(value)
            status.visibility = if (value.isEmpty()) View.GONE else View.VISIBLE
        }
    private val controls = mutableListOf<AutoCloseable>()
    private var sessionAccount: String? = null
    private val secrets = mutableListOf<EditText>()
    private var visibleEye: View? = null
    private var remask: (() -> Unit)? = null
    private val hideLater = Runnable { hide() }
    private var back: (() -> Unit)? = null
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        offerBiometric = savedInstanceState?.getBoolean("offer", true) ?: true
        if (!syncPrefs.getBoolean("off", false) && !syncPrefs.contains("account"))
            identityWorker.execute { discoveredAccount = runCatching { session.account() }.getOrNull() }
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setRecentsScreenshotEnabled(false)
        root = FrameLayout(this).apply {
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
        setNativeContentView(root, colors, appearance)
        registerReceiver(screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), RECEIVER_NOT_EXPORTED)
        if (!dark) window.insetsController?.setSystemBarsAppearance(
            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS,
            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS)
        onBackInvokedDispatcher.registerOnBackInvokedCallback(0) {
            if (!busy) back?.invoke() ?: finish()
        }
    }

    override fun onResume() {
        super.onResume()
        foreground = true
        if (!unlocked && busy) {
            root.visibility = View.VISIBLE
            return
        }
        if (unlocked && stayUnlocked) {
            val token = epoch
            worker.execute {
                val valid = runCatching { screenSession.restore().fill('\u0000') }.isSuccess
                timer.post {
                    if (token != epoch || !foreground) return@post
                    if (!valid || !screenSession.interactive) lockNow()
                    else if (syncPrefs.getBoolean("pending", false)) PasswordsChanged.onChange?.invoke()
                    root.visibility = View.VISIBLE
                }
            }
            return
        }
        if (unlocked && SystemClock.elapsedRealtime() >= expires) retire()
        if (unlocked) {
            resetTimeout()
            if (syncPrefs.getBoolean("pending", false)) PasswordsChanged.onChange?.invoke()
        } else checkVault()
        root.visibility = View.VISIBLE
    }

    private fun resetTimeout() {
        if (stayUnlocked) return
        val hour = 3_600_000L
        expires = SystemClock.elapsedRealtime() + hour
        timer.removeCallbacks(timeout)
        timer.postDelayed(timeout, hour)
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        if (foreground && unlocked && !stayUnlocked) {
            if (SystemClock.elapsedRealtime() >= expires) lockNow() else resetTimeout()
        }
    }

    override fun onPause() {
        foreground = false
        root.visibility = View.INVISIBLE
        hide()
        if (isFinishing || (!unlocked && !biometrics.prompting) || (unlocked && screenSession.enabled && !stayUnlocked))
            retire(preserve = screenSession.saved)
        super.onPause()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("offer", offerBiometric)
        super.onSaveInstanceState(outState)
    }

    override fun onStop() {
        if (!isChangingConfigurations && !biometrics.prompting) offerBiometric = true
        if (biometrics.prompting) {
            biometrics.cancel()
            busy = false
        }
        super.onStop()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) hide()
    }

    override fun onDestroy() {
        unregisterReceiver(screenOff)
        retire(preserve = true)
        motion.cancel()
        worker.shutdown()
        identityWorker.shutdownNow()
        super.onDestroy()
    }

    private fun retire(preserve: Boolean = false) {
        if (!preserve) screenSession.clear()
        stayUnlocked = false
        syncing = false
        currentRows = emptyList()
        biometrics.cancel()
        ++epoch
        busy = false
        timer.removeCallbacks(timeout)
        clear()
        unlocked = false
        sessionAccount = null
        session.lock()
        worker.execute { session.lock() }
    }

    private fun lockNow() {
        offerBiometric = false
        retire()
        checkVault()
    }

    private fun hide() {
        timer.removeCallbacks(hideLater)
        visibleEye = null
        remask?.invoke()
        remask = null
    }

    private fun icon(group: LinearLayout, name: String, mark: MaterialRoundedIcon?, drawable: Int = R.drawable.mypass_lock, run: () -> Unit) {
        val glyph = if (mark != null) NativeGlyphView(this, mark, colors.onSurface, ::MaterialRoundedIconDrawable)
        else NativeGlyphView(this, drawable, colors.onSurface) { id, _, color ->
            requireNotNull(getDrawable(id)).mutate().apply { setTint(color) }
        }
        val button = NativeStandardIconButtonView(this, density.density, colors.onSurface, glyph,
            { window, node -> glyph.bindDescriptionAccessibility(window, { node(glyph) }, { !node(glyph).hidden }) },
            { root })
        button.filterTouchesWhenObscured = true
        button.visual.contentDescription = name
        button.visual.tooltipText = name
        button.bindAction(density.density, name, true, colors.onSurface) {
            if (!busy) { hide(); run() }
        }
        group.addView(button, dp(48), dp(48))
    }

    private fun eye(group: LinearLayout, show: ((() -> Unit) -> Unit) -> Unit) {
        val glyph = NativeGlyphView(this, MaterialRoundedIcon.Visibility, colors.onSurface, ::MaterialRoundedIconDrawable)
        val button = NativeStandardIconButtonView(this, density.density, colors.onSurface, glyph,
            { window, node -> glyph.bindDescriptionAccessibility(window, { node(glyph) }, { !node(glyph).hidden }) },
            { root })
        button.filterTouchesWhenObscured = true
        button.visual.setOnFocusChangeListener { _, focused -> if (!focused && visibleEye === button) hide() }
        fun bind(shown: Boolean) {
            val name = if (shown) "Hide password" else "Show password"
            glyph.bindGlyph(if (shown) MaterialRoundedIcon.VisibilityOff else MaterialRoundedIcon.Visibility, colors.onSurface)
            button.visual.contentDescription = name
            button.bindAction(density.density, name, true, colors.onSurface) {
                if (!busy && hasWindowFocus()) {
                    val showing = visibleEye === button
                    hide()
                    if (!showing) show { reset ->
                        visibleEye = button
                        remask = { reset(); bind(false) }
                        bind(true)
                        timer.postDelayed(hideLater, 10_000)
                    }
                }
            }
        }
        bind(false)
        group.addView(button, dp(48), dp(48))
    }

    private fun clear() {
        PasswordsChanged.onChange = null
        updateList = null
        hide()
        secrets.forEach { it.text.clear() }
        secrets.clear()
        controls.forEach { it.close() }
        controls.clear()
        if (::page.isInitialized) page.removeAllViews()
        root.removeAllViews()
        back = null
    }

    private fun <T> runTask(error: String, secret: CharArray? = null, job: () -> T, done: (T) -> Unit) {
        val token = epoch
        busy = true
        hide()
        notice = ""
        progress.visibility = View.VISIBLE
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
                progress.visibility = View.GONE
                result.fold(done) {
                    if (unlocked) {
                        retire()
                        gate(false, error)
                    } else notice = error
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
            setEdgeEffectColor(colors.primary)
            isFillViewport = true
            addView(page)
        }
        val limit = if (center) 388 else 620
        val width = if (resources.configuration.screenWidthDp > limit) dp(limit) else -1
        root.addView(content, FrameLayout.LayoutParams(width, -1, Gravity.CENTER))
        progress = NativeCircularProgress(this, colors.primary,
            requireNotNull(motion.coroutineContext[MonotonicFrameClock]), motion,
            { android.animation.ValueAnimator.getDurationScale() }).apply { visibility = View.GONE }
        root.addView(progress, FrameLayout.LayoutParams(dp(24), dp(24), Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL)
            .apply { bottomMargin = dp(12) })
        status = label("").apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        notice = ""
    }

    private fun label(value: String, role: NativeTypographyRole = BODY_MEDIUM, group: LinearLayout = page): ParagraphView {
        val title = role == TITLE_LARGE
        val style = appearance.typography[role]
        val centered = (group.gravity and Gravity.HORIZONTAL_GRAVITY_MASK) == Gravity.CENTER_HORIZONTAL
        return ParagraphView(this, style,
            density, fonts, if (title) colors.onSurface else colors.onSurfaceVariant).apply {
            setText(value)
            isAccessibilityHeading = title
            val params = if (group === page) LinearLayout.LayoutParams(if (centered) -2 else -1, -2)
                else LinearLayout.LayoutParams(0, -2, 1f)
            if (group === page) params.bottomMargin = dp(if (title) NativeScreenSpacing.CONTROL_GAP_DP else 4)
            group.addView(this, params)
        }
    }

    private fun action(value: String, primary: Boolean = false, group: LinearLayout = page, run: () -> Unit): NativeMaterialButtonView {
        val recipe = if (primary) appearance.buttons.filled else appearance.buttons.text
        val button = NativeMaterialButtonView(this, recipe, density, fonts) {
            if (!busy) { hide(); run() }
        }.apply {
            filterTouchesWhenObscured = true
            bind(value, true, colors.buttonPalette)
        }
        controls.add(button)
        val params = if (group === page) LinearLayout.LayoutParams(-1, -2)
            else LinearLayout.LayoutParams(0, -2, 1f)
        group.addView(NativeButtonTouchTarget(button), params)
        return button
    }

    private fun fieldRow() = LinearLayout(this).apply {
        gravity = Gravity.CENTER_VERTICAL
        page.addView(this, LinearLayout.LayoutParams(-1, -2).apply {
            bottomMargin = dp(NativeScreenSpacing.CONTROL_GAP_DP)
        })
    }

    private fun field(name: String, value: String = "", sensitive: Boolean = false): EditText {
        val row = fieldRow()
        val editor = appearance.compactField.createField(this, colors).apply {
            isSaveEnabled = false
            filterTouchesWhenObscured = true
            hint = name
            setSingleLine()
            val fieldTypeface = typeface
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
                (if (sensitive) InputType.TYPE_TEXT_VARIATION_PASSWORD else 0)
            typeface = fieldTypeface
            appearance.compactField.bind(this, colors)
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            setText(value)
        }
        row.addView(editor, LinearLayout.LayoutParams(0, -2, 1f))
        if (sensitive) {
            secrets.add(editor)
            val mask = android.text.method.PasswordTransformationMethod.getInstance()
            fun masked(enabled: Boolean) {
                val cursor = editor.selectionEnd
                editor.transformationMethod = if (enabled) mask else null
                editor.setSelection(cursor.coerceIn(0, editor.length()))
            }
            masked(true)
            editor.setOnFocusChangeListener { _, focused -> if (!focused) hide() }
            eye(row) { shown ->
                if (editor.requestFocus()) {
                    masked(false)
                    shown { masked(true) }
                }
            }
        }
        return editor
    }

    private fun EditText.takeChars() = CharArray(length()).also {
        android.text.TextUtils.getChars(text, 0, it.size, it, 0)
        text.clear()
    }

    private fun checkVault() {
        screen(center = true)
        val account = pairedAccount()
        stayUnlocked = screenSession.saved
        runTask("Cannot open vault storage. Reopen MyPass.", job = {
            val exists = session.exists()
            val rows = if (exists && screenSession.saved) runCatching {
                session.unlock(screenSession.restore(), false, account)
            }.getOrNull() else null
            exists to rows
        }) { (exists, rows) ->
            if (rows == null || !screenSession.interactive) {
                if (stayUnlocked) { session.lock(); screenSession.clear() }
                stayUnlocked = false
                gate(!exists)
            } else {
                unlocked = true
                sessionAccount = account
                afterChange(rows)
            }
        }
    }

    private fun pairedAccount(): String? {
        if (syncPrefs.getBoolean("off", false)) return null
        return syncPrefs.getString("account", null) ?: discoveredAccount
    }

    private fun gate(create: Boolean, message: String = "") {
        screen(center = true)
        val password = field("Master password", sensitive = true)
        password.requestFocus()
        val confirm = if (create) field("Confirm master password", sensitive = true) else null
        if (create) {
            if (biometrics.enabled) biometrics.forget()
            if (screenSession.enabled || screenSession.pendingSetup) screenSession.clear(disable = true)
        }
        notice = message

        fun unlock(pass: CharArray, manual: Boolean) {
            val token = epoch
            confirm?.text?.clear()
            val untilLock = screenSession.enabled || (manual && screenSession.pendingSetup)
            stayUnlocked = untilLock
            runTask(if (create) "Check storage and try again." else "Check your master password.", pass, {
                val selected = pairedAccount()
                check(epoch == token)
                if (create && selected != null) {
                    session.unlock(pass.copyOf(), true)
                    session.lock()
                    check(epoch == token)
                }
                val enroll = manual && biometrics.automatic && !biometrics.enabled
                val rows = session.unlock(if (untilLock || enroll) pass.copyOf() else pass, create && selected == null, selected)
                if (enroll && token == epoch) biometrics.enroll(pass)
                val blob = if (untilLock) runCatching { screenSession.seal(pass) }.getOrNull() else null
                Triple(rows, selected, blob)
            }) { (rows, selected, blob) ->
                unlocked = true
                stayUnlocked = blob != null
                resetTimeout()
                if (blob != null) {
                    if (!screenSession.interactive) { lockNow(); return@runTask }
                    screenSession.save(blob)
                }
                sessionAccount = selected
                if (selected != null) syncPrefs.edit().putString("account", selected).apply()
                afterChange(rows)
                if (untilLock && blob == null) notice = "Open Centeral to keep MyPass unlocked."
            }
        }
        fun submit() {
            if (busy) return
            if (password.length() == 0) { notice = "Enter a master password"; return }
            if (confirm != null && !android.text.TextUtils.equals(password.text, confirm.text)) {
                notice = "Passwords do not match"
                return
            }
            unlock(password.takeChars(), true)
        }
        action(if (create) "Create" else "Unlock", true) { submit() }
        if (!create && biometrics.enabled) {
            fun prompt() {
                if (busy || !foreground) return
                offerBiometric = false
                hide()
                password.text.clear()
                busy = true
                biometrics.authenticate { pass ->
                    busy = false
                    if (pass != null) unlock(pass, false)
                    else if (!biometrics.enabled) gate(false, "Use your master password.")
                    else password.requestFocus()
                }
            }
            icon(password.parent as LinearLayout, "Use biometrics", null, R.drawable.mypass_biometric) { prompt() }
            if (offerBiometric && message.isEmpty() && foreground && biometrics.available) prompt()
        }
        (confirm ?: password).apply {
            imeOptions = imeOptions or EditorInfo.IME_ACTION_DONE
            setOnEditorActionListener { _, id, _ ->
                (id == EditorInfo.IME_ACTION_DONE).also { if (it) submit() }
            }
        }
    }

    private fun settings(previous: () -> Unit) {
        if (!unlocked) return
        screen(previous = previous)
        val heading = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        page.addView(heading, -1, -2)
        icon(heading, "Back", MaterialRoundedIcon.ArrowBack, run = previous)
        label("Settings", TITLE_LARGE, heading)
        icon(heading, "Lock", null) { lockNow() }
        val options = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            nativePanel(colors)
        }
        page.addView(options, -1, -2)
        fun setting(title: String, checked: Boolean, available: Boolean, change: (Boolean) -> Unit) {
            lateinit var row: NativeToggleRow
            row = NativeToggleRow(this, design.paragraph(this, title, BODY_LARGE),
                null, NativeMaterialSwitchView(this, colors)) { on ->
                if (!busy && unlocked && available) {
                    row.bindToggle(on, true, colors)
                    change(on)
                }
            }
            row.filterTouchesWhenObscured = true
            controls.add(row)
            options.addView(row, -1, -2)
            row.bindToggle(checked, available, colors)
        }
        val capable = biometrics.enabled || biometrics.available
        setting("Biometric unlock", capable && biometrics.automatic, capable) { on ->
            biometrics.automatic = on
            notice = if (on) "Applies after the next password unlock." else ""
        }
        val token = epoch
        val current = page
        worker.execute {
            if (token != epoch) return@execute
            val verified = runCatching { session.account() }.getOrNull()
            val available = runCatching { screenSession.available() }.getOrDefault(false)
            timer.post {
                if (token != epoch || current !== page || !unlocked) return@post
                val keep = screenSession.enabled || screenSession.pendingSetup
                setting("Until screen lock", keep, available || keep) { on ->
                    if (on) screenSession.arm() else {
                        screenSession.clear(disable = true)
                        stayUnlocked = false
                        resetTimeout()
                    }
                    notice = if (on) "Enter your master password next time to finish setup." else ""
                }
                val linked = syncPrefs.getString("account", null)
                val sync = !syncPrefs.getBoolean("off", false) &&
                    (if (verified == null) linked != null else linked == null || verified == linked)
                setting("Sync with Centeral", sync, verified != null || sync) { on ->
                    if (on) syncPrefs.edit().remove("off").putString("account", verified).apply()
                    else {
                        syncPrefs.edit().clear().putBoolean("off", true).apply()
                        sessionAccount = null
                    }
                    notice = if (on) "Applies on next unlock." else ""
                }
            }
        }
    }

    private fun afterChange(rows: List<LoginRow>, account: String? = sessionAccount) {
        currentRows = rows
        showRows(rows, retry = false)
        if (account != null) exchange(account)
    }

    private fun exchange(account: String) {
        if (syncing || busy) return
        val token = epoch
        syncing = true
        syncPrefs.edit().remove("pending").apply()
        worker.execute {
            if (token != epoch) return@execute
            val merged = runCatching { session.exchange(account) }.getOrNull()
            timer.post {
                if (token != epoch) return@post
                syncing = false
                if (merged != null) {
                    currentRows = merged
                    updateList?.invoke(merged)
                    if (foreground && syncPrefs.getBoolean("pending", false)) PasswordsChanged.onChange?.invoke()
                } else if (!session.active()) {
                    retire()
                    gate(false, "Unlock to retry.")
                } else notice = "Open Centeral to sync."
            }
        }
    }

    private fun showRows(rows: List<LoginRow>, trash: Boolean = false, query: String = "", retry: Boolean = true) {
        screen(list = true, previous = { if (trash) showRows(currentRows) else lockNow() })
        val heading = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        page.addView(heading, -1, -2)
        if (trash) icon(heading, "Logins", MaterialRoundedIcon.ArrowBack) { showRows(currentRows) }
        label(if (trash) "Trash" else "Personal", TITLE_LARGE, heading)
        val linked = sessionAccount
        val search = field("Search logins", query)
        if (linked != null && !trash) icon(heading, "Sync now", MaterialRoundedIcon.Loop) { exchange(linked) }
        icon(heading, "Settings", MaterialRoundedIcon.Settings) {
            val text = search.text.toString()
            settings { showRows(currentRows, trash, text) }
        }
        if (!trash) icon(heading, "Trash", MaterialRoundedIcon.Delete) { showRows(currentRows, true) }
        icon(heading, "Lock", null) { lockNow() }
        val searchRow = search.parent as LinearLayout
        val center = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, dp(48))
        }
        page.addView(center, LinearLayout.LayoutParams(-1, 0, 1f))
        if (!trash) {
            val add = { edit(null) { showRows(currentRows) } }
            val button = LinearLayout(this)
            center.addView(button, dp(176), -2)
            action("New login", true, button, add)
            icon(searchRow, "New login", MaterialRoundedIcon.Add, run = add)
        }
        var available = rows.filter { it.deleted == trash }
        var visible = available
        val adapter = object : BaseAdapter() {
            override fun getCount() = visible.size
            override fun getItem(position: Int) = visible[position]
            override fun getItemId(position: Int) = position.toLong()
            override fun getView(position: Int, recycled: View?, parent: ViewGroup): View {
                val row = getItem(position)
                return (recycled as? ParagraphView ?: ParagraphView(this@MainActivity,
                    appearance.typography[BODY_LARGE], density, fonts, colors.onSurface).apply {
                    setPadding(dp(8), dp(6), dp(8), dp(6))
                    minimumHeight = dp(48)
                    setTextLayout(maxLines = 3, overflow = TextOverflow.Ellipsis)
                }).apply {
                    setText(listOf(row.title, row.user, row.origin, if (row.conflict) "Conflict" else "")
                        .filter { it.isNotBlank() }.joinToString("\n"))
                }
            }
        }
        val list = ListView(this).apply {
            filterTouchesWhenObscured = true
            nativePanel(colors)
            setEdgeEffectColor(colors.primary)
            divider = null
            selector = android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT)
            this.adapter = adapter
            setOnItemClickListener { _, _, position, _ ->
                val current = search.text.toString()
                if (!busy) detail(visible[position]) { showRows(currentRows, trash, current) }
            }
        }
        page.addView(list, LinearLayout.LayoutParams(-1, -2))
        fun filter(q: String) {
            visible = available.filter { it.title.contains(q, true) || it.user.contains(q, true) || it.origin.contains(q, true) }
            adapter.notifyDataSetChanged()
        }
        search.doAfterTextChanged { filter(it.toString()) }
        updateList = { latest ->
            available = latest.filter { it.deleted == trash }
            val empty = available.isEmpty() && search.text.isEmpty()
            center.visibility = if (empty && !trash) View.VISIBLE else View.GONE
            searchRow.visibility = if (empty) View.GONE else View.VISIBLE
            list.visibility = searchRow.visibility
            filter(search.text.toString())
        }
        updateList?.invoke(rows)
        if (linked == null) return
        PasswordsChanged.onChange = { if (foreground) exchange(linked) }
        if (retry && syncPrefs.getBoolean("pending", false)) PasswordsChanged.onChange?.invoke()
    }

    private fun detail(row: LoginRow, previous: () -> Unit) {
        screen(previous = previous)
        val heading = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        page.addView(heading, -1, -2)
        icon(heading, "Back", MaterialRoundedIcon.ArrowBack, run = previous)
        label(row.title, TITLE_LARGE, heading)
        if (!row.deleted && !row.conflict) {
            icon(heading, "Edit login", MaterialRoundedIcon.Edit) { edit(row) { detail(row, previous) } }
            icon(heading, "Move to Trash", MaterialRoundedIcon.Delete) {
                runTask("Unlock to check Trash.", job = { session.trash(row) }) { afterChange(it) }
            }
        }
        if (row.user.isNotEmpty() || row.origin.isNotEmpty()) {
            val details = LinearLayout(this).apply {
                nativePanel(colors)
                orientation = LinearLayout.VERTICAL
                setPadding(dp(12), dp(8), dp(12), dp(8))
            }
            page.addView(details, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
            if (row.user.isNotEmpty()) details.addView(design.paragraph(this, row.user, BODY_LARGE), -1, -2)
            if (row.origin.isNotEmpty()) details.addView(design.paragraph(this, row.origin, BODY_MEDIUM), -1, -2)
        }
        when {
            row.conflict -> label("Conflicting versions. Editing is disabled.")
            row.deleted -> action("Restore", true) {
                runTask("Unlock to check Restore.", job = { session.restore(row) }) { afterChange(it) }
            }
            else -> {
                val line = fieldRow()
                val value = appearance.compactField.createField(this, colors).apply {
                    hint = "••••••••"
                    isSaveEnabled = false
                    isSingleLine = true
                    keyListener = null
                    isFocusable = false
                    isLongClickable = false
                    isCursorVisible = false
                }
                line.addView(value, LinearLayout.LayoutParams(0, -2, 1f))
                eye(line) { shown ->
                    runTask("Unlock to retry.", job = { session.reveal(row) }) { chars ->
                        try {
                            if (hasWindowFocus()) {
                                value.setText(chars, 0, chars.size)
                                shown { value.text.clear() }
                            }
                        } finally { chars.fill('\u0000') }
                    }
                }
                icon(line, "Copy password", MaterialRoundedIcon.ContentCopy) {
                    runTask("Unlock to retry.", job = { session.reveal(row) }) { chars ->
                        try {
                            if (hasWindowFocus()) {
                                copySecret(chars)
                            }
                        } finally { chars.fill('\u0000') }
                    }
                }
            }
        }
    }

    private fun edit(row: LoginRow?, previous: () -> Unit) {
        screen(previous = previous)
        label(if (row == null) "New login" else "Edit login", TITLE_LARGE)
        val title = field("Title", row?.title.orEmpty())
        val origin = field("Website", row?.origin.orEmpty())
        val user = field("Username", row?.user.orEmpty())
        val password = field(if (row == null) "Password" else "New password (optional)", sensitive = true)
        action("Save", true) {
            when {
                title.text.isBlank() -> notice = "Enter a title"
                password.length() == 0 && row == null -> notice = "Enter a password"
                else -> {
                    val name = title.text.toString()
                    val site = origin.text.toString()
                    val username = user.text.toString()
                    val pass = password.takeChars()
                    runTask("Unlock to check the saved login.", pass, {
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
