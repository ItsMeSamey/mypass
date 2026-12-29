package dev.mypass
import smallthingz.ui.components.sharpControls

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
import smallthingz.ui.common.ToggleRow
import smallthingz.ui.common.ToggleState
import smallthingz.ui.components.NativeDecorativeIconView
import smallthingz.ui.components.NativeDetailCardMarker
import smallthingz.ui.components.NativeGroupLayout
import smallthingz.ui.components.NativeChoice
import smallthingz.ui.components.NativeChoiceSemantics
import smallthingz.ui.components.NativeSegmentedChoice
import smallthingz.ui.components.NativeToolbarActionTone
import smallthingz.ui.components.NativeTopBarLayout.Slot
import smallthingz.ui.reverb.ReverbTopBarLayout
import smallthingz.ui.reverb.ReverbToolbarActionView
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
            if (intent.action == Intent.ACTION_SCREEN_OFF && (unlocked || busy || screenSession.saved)) {
                retire(global = true)
                if (foreground) gate(false)
            }
        }
    }
    private var stayUnlocked = false
    private var resumeAdmitted = false
    private var admittedEnvelope: ScreenSessionEnvelope? = null
    private var restoringEnvelope: ScreenSessionEnvelope? = null
    private var suppressResume = false
    private var retirementWarning = ""
    private var syncing = false
    private var currentRows = emptyList<LoginRow>()
    private var updateList: ((List<LoginRow>) -> Unit)? = null
    // Exact view owner independent of the longer unlocked-session epoch.
    private var localScreenOwner: Any? = null
    private val localDisclosure = LocalDisclosureGate()
    private val biometrics by lazy { BiometricUnlock(this) }
    private var offerBiometric = true
    private var foreground = false
    private val wakeOwner = Any()
    private val syncVisit = SyncWakeVisit()
    private var listWake: (() -> Unit)? = null
    private var expires = 0L
    private val timeout = Runnable { if (foreground) lockOwnSession() else retire() }
    @Volatile private var epoch = 0L
    private var busy = false
    private var unlocked = false
    private val appearance = ReverbDesign.appearance.sharpControls()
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
    private val clipboardTimeout = Runnable { scheduleClipboardExpiry() }
    private var back: (() -> Unit)? = null
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        offerBiometric = savedInstanceState?.getBoolean("offer", true) ?: true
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
        scheduleClipboardExpiry()
        val visit = syncVisit.begin()
        PasswordsChanged.wakes.retire(wakeOwner)
        if (!unlocked && busy) {
            root.visibility = View.VISIBLE
            return
        }
        if (unlocked && resumeAdmitted) {
            val token = epoch
            val expected = admittedEnvelope
            worker.execute {
                val valid = expected != null && runCatching { screenSession.restore(expected).fill('\u0000') }.isSuccess
                timer.post {
                    if (token != epoch || !foreground || !syncVisit.isCurrent(visit) || admittedEnvelope != expected) return@post
                    if (!valid || expected == null || !screenSession.owns(expected) ||
                        !screenSession.interactive || SystemClock.elapsedRealtime() >= expires) lockOwnSession(expected)
                    else {
                        admitSyncWake(visit)
                        if (syncPrefs.getBoolean("pending", false)) wakeOwnSync()
                    }
                    root.visibility = View.VISIBLE
                }
            }
            return
        }
        if (unlocked && SystemClock.elapsedRealtime() >= expires) retire()
        if (unlocked) {
            resetTimeout()
            admitSyncWake(visit)
            if (syncPrefs.getBoolean("pending", false)) wakeOwnSync()
        } else checkVault()
        root.visibility = View.VISIBLE
    }

    private fun syncWakeReady(): Boolean = foreground && unlocked && syncVisit.ready() != null

    private fun activateSyncWake() {
        if (syncWakeReady()) listWake?.let { PasswordsChanged.wakes.register(wakeOwner,it) }
    }

    private fun admitSyncWake(visit: Any?) {
        if (!foreground || !unlocked || !syncVisit.admit(visit)) return
        activateSyncWake()
    }

    private fun suspendSyncWake() {
        syncVisit.retireAdmission()
        PasswordsChanged.wakes.retire(wakeOwner)
    }

    private fun wakeOwnSync() {
        if (syncWakeReady()) PasswordsChanged.wakes.notifyOwner(wakeOwner)
    }

    private fun resetTimeout() {
        val now = SystemClock.elapsedRealtime()
        val expected = admittedEnvelope
        val admitted = resumeAdmitted && expected != null && screenSession.owns(expected)
        if (!admitted || expected?.deadline != Long.MAX_VALUE) stayUnlocked = false
        // Never extend a previously admitted but now replaced envelope.
        expires = if (resumeAdmitted && !admitted) now
            else SessionWindow.activeDeadline(now, admitted, stayUnlocked, expected?.deadline ?: 0L)
        timer.removeCallbacks(timeout)
        if (!stayUnlocked) timer.postDelayed(timeout, (expires - now).coerceAtLeast(0L))
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        if (foreground && unlocked && !stayUnlocked) {
            if (SystemClock.elapsedRealtime() >= expires) lockOwnSession() else if (!resumeAdmitted) resetTimeout()
        }
    }

    override fun onPause() {
        localDisclosure.retire()
        foreground = false
        timer.removeCallbacks(clipboardTimeout)
        syncVisit.pause()
        PasswordsChanged.wakes.retire(wakeOwner)
        root.visibility = View.INVISIBLE
        hide()
        if (isFinishing || (!unlocked && !biometrics.prompting) || (unlocked && screenSession.enabled && !stayUnlocked))
            retire(preserve = preserveSavedSession())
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
        if (!hasFocus) {
            localDisclosure.retire()
            timer.removeCallbacks(clipboardTimeout)
            hide()
        } else scheduleClipboardExpiry()
    }

    override fun onDestroy() {
        unregisterReceiver(screenOff)
        timer.removeCallbacks(clipboardTimeout)
        retire(preserve = preserveSavedSession())
        motion.cancel()
        worker.shutdown()
        super.onDestroy()
    }

    private fun preserveSavedSession() = screenSession.saved && !suppressResume &&
        (!unlocked || resumeAdmitted)

    private fun retireSaved(disable: Boolean = false, force: Boolean = false) {
        suppressResume = true
        resumeAdmitted = false
        admittedEnvelope = null
        restoringEnvelope = null
        retirementWarning = screenSession.clear(disable,force).warning()
    }

    private fun retireCapturedSaved(expected: ScreenSessionEnvelope?) {
        suppressResume = true
        resumeAdmitted = false
        admittedEnvelope = null
        restoringEnvelope = null
        // An old asynchronous failure is not permission to clear a newer
        // saved reference (even if both have the same until-lock deadline).
        expected?.let { screenSession.clearCaptured(it) }?.let { retirementWarning = it.warning() }
    }

    private fun retire(preserve: Boolean = false, global: Boolean = false) {
        // A retired in-flight exchange has an unknown outcome. The next
        // authenticated session may catch up, but a disconnected account may not.
        if (syncing) sessionAccount?.let(::recordSyncPending)
        suspendSyncWake()
        if (!preserve) {
            if (global) retireSaved() else retireCapturedSaved(admittedEnvelope ?: restoringEnvelope)
        }
        resumeAdmitted = false
        admittedEnvelope = null
        restoringEnvelope = null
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
        retire(global = true)
        checkVault()
    }

    private fun lockOwnSession(expected: ScreenSessionEnvelope? = admittedEnvelope ?: restoringEnvelope) {
        offerBiometric = false
        retireCapturedSaved(expected)
        retire(preserve = true)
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

    private fun eye(group: LinearLayout, subject: String = "password", show: ((() -> Unit) -> Unit) -> Unit) {
        val glyph = NativeGlyphView(this, MaterialRoundedIcon.Visibility, colors.onSurface, ::MaterialRoundedIconDrawable)
        val button = NativeStandardIconButtonView(this, density.density, colors.onSurface, glyph,
            { window, node -> glyph.bindDescriptionAccessibility(window, { node(glyph) }, { !node(glyph).hidden }) },
            { root })
        button.filterTouchesWhenObscured = true
        button.visual.setOnFocusChangeListener { _, focused -> if (!focused && visibleEye === button) hide() }
        fun bind(shown: Boolean) {
            val name = if (shown) "Hide $subject" else "Show $subject"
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
        localDisclosure.retire()
        localScreenOwner = null
        listWake = null
        PasswordsChanged.wakes.retire(wakeOwner)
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

    private fun <T> runTask(error: String, secret: CharArray? = null, job: () -> T,
                           failed: (() -> Unit)? = null, done: (T) -> Unit) {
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
                    when (val discarded = result.getOrNull()) {
                        is CharArray -> discarded.fill('\u0000')
                        is VerificationCode -> discarded.clear()
                        is LocalTaskResult<*> -> discarded.clear()
                    }
                    return@post
                }
                busy = false
                progress.visibility = View.GONE
                result.fold(done) { failure ->
                    if (unlocked && failure is StaleLoginRows && session.active()) {
                        // A normal stale selection after a same-actor sync
                        // is not a vault failure or a new sync mutation.
                        currentRows = failure.rows
                        showRows(currentRows, failure.trash)
                        notice = "Entry changed. Open it again."
                    } else if (unlocked && failure is StaleCodeRows && session.active()) {
                        showCodes(failure.rows, failure.trash)
                        notice = "Code changed. Open it again."
                    } else if (unlocked) {
                        retire()
                        gate(false, error)
                    } else if (failed != null) failed() else notice = error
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
            val palette = colors.buttonPalette
            bind(value, true, if (primary) palette.copy(accent = colors.onSurface, onAccent = colors.surface) else palette)
        }
        controls.add(button)
        val params = if (group === page) LinearLayout.LayoutParams(-1, -2)
            else LinearLayout.LayoutParams(0, -2, 1f)
        if (primary && group === page) {
            button.minimumHeight = dp(48)
            group.addView(button, params.apply { height = dp(48) })
        } else group.addView(NativeButtonTouchTarget(button), params)
        return button
    }

    private fun group() = appearance.groupSurfaces.settingsGroup.run {
        create(this@MainActivity).also { bindImmediately(it, colors) }
    }

    private fun NativeGroupLayout.append(view: View, divided: Boolean = false) =
        addRow(view, NativeGroupLayout.LayoutParams(-1, -2).apply { dividerTop = divided })

    private fun mark(icon: MaterialRoundedIcon) = MaterialRoundedIconDrawable(icon, density.density, colors.muted)

    private fun section(title: String) {
        label(title, LABEL_LARGE).apply {
            isAccessibilityHeading = true
            setPaddingRelative(dp(12), dp(12), 0, dp(4))
        }
    }

    private fun form() = group().also {
        page.addView(it, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(12) })
    }

    private fun fieldRow(panel: NativeGroupLayout? = null) = LinearLayout(this).apply {
        gravity = Gravity.CENTER_VERTICAL
        if (panel != null) panel.append(this, panel.childCount > 0)
        else page.addView(this, LinearLayout.LayoutParams(-1, -2).apply {
            bottomMargin = dp(NativeScreenSpacing.CONTROL_GAP_DP)
        })
    }

    private fun field(name: String, value: String = "", sensitive: Boolean = false, panel: NativeGroupLayout? = null,
                      leadingLabel: String? = null): EditText {
        val row = fieldRow(panel)
        leadingLabel?.let { label(it, LABEL_LARGE, row) }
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

    private fun storageUnavailable() {
        // Do not leave a stale Create or Unlock form active after a
        // failed storage observation. Retry must recheck the original path.
        screen(center = true)
        notice = "Cannot open vault storage."
        action("Retry", true) { checkVault() }
    }

    private fun checkVault() {
        screen(center = true)
        // A resumed local session may reuse its configured account, but
        // newly discovered providers are linked only by the regular unlock.
        val restoring = !suppressResume && screenSession.saved
        val expected = if (restoring) screenSession.capture() else null
        restoringEnvelope = expected
        val token = epoch
        runTask("Cannot open vault storage. Reopen MyPass.", job = {
            val exists = session.exists()
            val account = if (exists) pairedAccount() else null
            val rows = if (exists && expected != null) runCatching {
                useCurrentSecret(screenSession.restore(expected),token,{ epoch }) { pass ->
                    check(screenSession.owns(expected))
                    session.unlock(pass, false, account)
                }
            }.getOrNull() else null
            Triple(exists, rows, account)
        }, failed = ::storageUnavailable) { (exists, rows, account) ->
            if (!exists) {
                // Observing an absent file cannot revoke an old enrollment
                // or create a new linked identity. No decrypt was attempted.
                restoringEnvelope = null
                resumeAdmitted = false
                stayUnlocked = false
                gate(true)
                return@runTask
            }
            if (rows == null || expected == null || !screenSession.owns(expected) ||
                !screenSession.interactive || expected.deadline <= SystemClock.elapsedRealtime()) {
                if (restoring || rows != null) { session.lock(); retireCapturedSaved(expected) }
                restoringEnvelope = null
                resumeAdmitted = false
                stayUnlocked = false
                gate(false)
            } else {
                unlocked = true
                resumeAdmitted = true
                admittedEnvelope = expected
                restoringEnvelope = null
                suppressResume = false
                retirementWarning = ""
                stayUnlocked = expected.untilLock
                resetTimeout()
                sessionAccount = account
                admitSyncWake(syncVisit.current())
                afterChange(rows)
            }
        }
    }

    private fun pairedAccount(): String? = configuredSyncAccount(
        syncPrefs.getString("account", null), syncPrefs.getBoolean("off", false))

    private fun syncPolicyKnown() = syncPrefs.run {
        contains("account") || contains("off") || contains("pending") || contains("pendingGeneration")
    }

    private fun entryPolicy(exists: Boolean): VaultEntry = vaultEntry(exists, !exists && runCatching {
        PersonalVaultReceipt.known(applicationContext) || biometrics.knownVaultPolicy ||
            screenSession.knownVaultPolicy || syncPolicyKnown() || NativePins(applicationContext).knownVaultPolicy
    }.getOrDefault(true))

    private fun recoveryRequired() {
        screen(center = true)
        label("Vault missing", TITLE_MEDIUM)
        notice = if (syncPrefs.contains("account"))
            "Keep the Centeral link and restore the existing vault. New vault setup is separate."
        else "Restore the existing vault before continuing. New vault setup is separate."
        action("Retry", true) { checkVault() }
    }

    private fun gate(create: Boolean, message: String = "") {
        if (create && entryPolicy(false) == VaultEntry.Recovery) {
            recoveryRequired()
            return
        }
        screen(center = true)
        page.addView(ImageView(this).apply {
            setImageResource(R.mipmap.mypass)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }, dp(64), dp(64))
        page.addView(design.paragraph(this, "MyPass", HEADLINE_MEDIUM).apply {
            isAccessibilityHeading = true
        }, LinearLayout.LayoutParams(-2, -2).apply { setMargins(0, dp(8), 0, dp(20)) })
        label("Personal vault", TITLE_MEDIUM)
        val panel = form()
        val password = field("Master password", sensitive = true, panel = panel)
        password.requestFocus()
        val confirm = if (create) field("Confirm master password", sensitive = true, panel = panel) else null
        notice = listOf(message,retirementWarning).filter { it.isNotEmpty() }.joinToString("\n")

        fun unlock(pass: CharArray, manual: Boolean) {
            val token = epoch
            confirm?.text?.clear()
            val untilLock = screenSession.enabled || (manual && screenSession.pendingSetup)
            runTask(if (create) "Check storage and try again." else "Check your master password.", pass, {
                // Re-admit fresh first use on the actual worker. A previously
                // displayed Create form is not authority for a new linked vault.
                val selected = if (create) null else pairedAccount()
                val enroll = manual && biometrics.automatic && !biometrics.enabled
                check(epoch == token && (!create || entryPolicy(false) == VaultEntry.Create))
                val rows = session.unlock(pass.copyOf(), create, selected)
                // Retirement may race with the blocking authentication call.
                // Do not enroll or seal anything for a retired generation.
                check(epoch == token)
                if (enroll) biometrics.enroll(pass)
                check(epoch == token)
                val deadline = SessionWindow.deadline(SystemClock.elapsedRealtime(),untilLock)
                val blob = runCatching {
                    check(epoch == token)
                    screenSession.seal(pass,deadline)
                }.getOrNull()
                Triple(rows, selected, blob to deadline)
            }, failed = if (create) ({ recoverCreate() }) else null) { (rows, selected, envelope) ->
                val (blob, deadline) = envelope
                if (blob != null && !screenSession.interactive) { lockNow(); return@runTask }
                val saved = blob != null && screenSession.save(blob,deadline)
                val accepted = if (saved && blob != null) screenSession.capture()?.takeIf {
                    it.encoded == android.util.Base64.encodeToString(blob,android.util.Base64.NO_WRAP) &&
                        it.deadline == deadline && it.untilLock == untilLock
                } else null
                if (accepted != null) {
                    resumeAdmitted = true
                    admittedEnvelope = accepted
                    suppressResume = false
                    retirementWarning = ""
                } else if (saved) retireCapturedSaved(null)
                else retireSaved(force = blob == null)
                unlocked = true
                stayUnlocked = accepted != null && untilLock
                resetTimeout()
                sessionAccount = selected
                admitSyncWake(syncVisit.current())
                afterChange(rows)
                if (retirementWarning.isNotEmpty()) notice = retirementWarning
                else if (untilLock && accepted == null) notice = "Open Centeral to keep MyPass unlocked."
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
        action(if (create) "Create vault" else "Unlock", true) { submit() }
        if (!create && biometrics.enabled) {
            fun prompt() {
                if (busy || !foreground) return
                offerBiometric = false
                hide()
                password.text.clear()
                busy = true
                val ownerEpoch = epoch
                val ownerPage = page
                // A system biometric prompt may temporarily pause this Activity.
                // Stop/retirement cancels the prompt; a different form or epoch
                // must never receive its result.
                fun ownerCurrent() = epoch == ownerEpoch && page === ownerPage && !isFinishing && !isDestroyed
                biometrics.authenticate(::ownerCurrent) { pass ->
                    if (!ownerCurrent()) { pass?.fill('\u0000'); return@authenticate }
                    busy = false
                    if (pass != null) unlock(pass, false)
                    else if (!biometrics.enabled) gate(false, "Use your master password.")
                    else {
                        if (biometrics.failed) notice = "Use your master password."
                        password.requestFocus()
                    }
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

    // A local create may commit before the helper returns success. Never
    // retain a Create action on an existing vault or known former vault;
    // recheck storage and the same entry policy without deleting data.
    private fun recoverCreate() {
        offerBiometric = false
        runTask("Check vault storage and reopen MyPass.", job = {
            session.lock()
            session.exists()
        }, failed = ::storageUnavailable) { exists ->
            val recovery = creationRecovery(exists)
            gate(recovery.create, recovery.message)
        }
    }

    private fun settings(previous: () -> Unit) {
        if (!unlocked) return
        screen(previous = previous)
        val heading = heading("Settings", previous)
        icon(heading, "Lock", null) { lockNow() }
        section("Security")
        val options = form()
        fun setting(title: String, checked: Boolean, available: Boolean, glyph: android.graphics.drawable.Drawable,
                    panel: NativeGroupLayout = options, deferEnable: Boolean = false,
                    change: (Boolean) -> Unit) {
            val state = ToggleState(title, checked, available)
            lateinit var row: ToggleRow
            row = ToggleRow(this, state, design.controls, { root }) { on ->
                if (!busy && unlocked && available) {
                    val waiting = deferEnable && on
                    row.bind(state.copy(checked = if (waiting) false else on,
                        enabled = if (waiting) false else available), design.controls)
                    change(on)
                }
            }
            row.setLeadingIcon(NativeDecorativeIconView(this, glyph, colors.muted))
            row.view.filterTouchesWhenObscured = true
            controls.add(row)
            panel.append(row.view, panel.childCount > 0)
        }
        action("Set up autofill") {
            runCatching {
                startActivity(Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                    android.net.Uri.parse("package:$packageName")))
            }.onFailure { notice = "Select MyPass in Android autofill settings." }
        }
        action("Set up passkeys") {
            if (unlocked) runCatching {
                startActivity(Intent(android.provider.Settings.ACTION_CREDENTIAL_PROVIDER,
                    android.net.Uri.parse("package:$packageName")))
            }.onFailure { notice = "Select MyPass in Android Credential Manager." }
        }
        val capable = biometrics.enabled || biometrics.available
        setting("Biometric unlock", capable && biometrics.automatic, capable, requireNotNull(getDrawable(R.drawable.mypass_biometric))) { on ->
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
                setting("Until screen lock", keep, available || keep, requireNotNull(getDrawable(R.drawable.mypass_lock))) { on ->
                    if (on) screenSession.arm() else {
                        retireSaved(disable = true)
                        stayUnlocked = false
                        resetTimeout()
                    }
                    notice = if (retirementWarning.isNotEmpty()) retirementWarning
                        else if (on) "Enter your master password next time to finish setup." else ""
                }
                val linked = syncPrefs.getString("account", null)
                val disabled = syncPrefs.getBoolean("off", false)
                val sync = syncToggleState(linked, verified, disabled)
                section("Sync")
                setting("Sync with Centeral", sync.checked, sync.available, mark(MaterialRoundedIcon.Devices), form(),
                    deferEnable = true) { on ->
                    if (on) {
                        // The displayed account is not an authorization to
                        // link whichever account happens to be active later.
                        busy = true
                        progress.visibility = View.VISIBLE
                        worker.execute {
                            val observed = if (token == epoch) runCatching { session.account() }.getOrNull() else null
                            timer.post applyOptIn@{
                                if (token != epoch) return@applyOptIn
                                busy = false
                                if (current !== page || !unlocked) return@applyOptIn
                                progress.visibility = View.GONE
                                val selected = confirmedSyncOptIn(verified, observed)
                                val unchanged = syncPrefs.getString("account", null) == linked &&
                                    syncPrefs.getBoolean("off", false) == disabled
                                if (selected != null && unchanged) {
                                    syncPrefs.edit().remove("off").putString("account", selected).apply {
                                        if (linked != selected) remove("pending")
                                    }.apply()
                                }
                                settings(previous)
                                notice = if (selected != null && unchanged) "Applies on next unlock."
                                    else "Centeral account changed. Try again."
                            }
                        }
                    } else {
                        syncPrefs.edit().clear().putBoolean("off", true).apply()
                        sessionAccount = null
                        notice = ""
                    }
                }
            }
        }
    }

    private fun afterChange(rows: List<LoginRow>, account: String? = sessionAccount) {
        currentRows = rows
        showRows(rows, retry = false)
        if (account != null) exchange(account, newDemand = true)
    }

    private fun syncLink() = SyncLink(unlocked, sessionAccount,
        syncPrefs.getString("account", null), syncPrefs.getBoolean("off", false))

    private fun recordSyncPending(account: String) {
        if (syncLink().permits(account)) syncPrefs.ensureDemand()
    }

    private fun exchange(account: String, newDemand: Boolean = false) {
        val link = syncLink()
        if (newDemand && link.permits(account)) syncPrefs.signalDemand()
        if (link.permits(account) && !syncWakeReady()) {
            recordSyncPending(account)
            return
        }
        when (syncAdmission(link, account, busy, syncing)) {
            SyncAdmission.IGNORE -> return
            SyncAdmission.DEFER -> { recordSyncPending(account); return }
            SyncAdmission.START -> Unit
        }
        val token = epoch
        val visit = checkNotNull(syncVisit.ready())
        syncing = true
        val demand = syncPrefs.ensureDemand()
        worker.execute {
            if (token != epoch) return@execute
            // Recheck persisted ownership before touching the provider. A
            // settings disconnect may race with queued (not yet admitted) work.
            val admitted = syncVisit.permits(visit) && !syncPrefs.getBoolean("off", false) &&
                syncPrefs.getString("account", null) == account
            val merged = if (admitted) runCatching { session.exchange(account) }.getOrNull() else null
            timer.post {
                if (token != epoch) return@post
                syncing = false
                if (merged != null) {
                    // An already-admitted transaction may have committed
                    // locally even if sync was disconnected in the meantime.
                    currentRows = merged
                    updateList?.invoke(merged)
                    if (syncLink().permits(account)) {
                        syncPrefs.completeDemand(demand)
                        if (notice == SYNC_RETRY_MESSAGE) notice = ""
                        if (syncPrefs.getBoolean("pending", false)) wakeOwnSync()
                    }
                } else when (syncFailure(syncLink(), account, admitted, session.active())) {
                    SyncFailure.LOCK -> {
                        recordSyncPending(account)
                        retire()
                        gate(false, "Unlock to retry.")
                    }
                    SyncFailure.RETRY -> {
                        recordSyncPending(account)
                        notice = SYNC_RETRY_MESSAGE
                    }
                    SyncFailure.IGNORE -> {
                        // This Activity may have revalidated a new foreground
                        // visit while the old queued transaction was retiring.
                        // Retry only our own current registered list, never a
                        // different Activity, and retain the durable demand.
                        if (!admitted && !syncVisit.permits(visit) && syncPrefs.getBoolean("pending", false))
                            wakeOwnSync()
                    }
                }
            }
        }
    }

    private fun vaultBar(openSettings: () -> Unit) {
        val bar = ReverbTopBarLayout(this, density.density, colors)
        fun tool(slot: Slot, name: String, glyph: android.graphics.drawable.Drawable, run: () -> Unit) {
            val button = ReverbToolbarActionView(this, density.density, colors, { root }, name, rolePresent = true)
            button.setGlyph(glyph.mutate().apply { setTint(colors.muted) }, colors.muted)
            button.accessibilityAction.tooltipText = name
            button.accessibilityAction.filterTouchesWhenObscured = true
            button.bindToolbarAction(density.density, colors, true, NativeToolbarActionTone.MUTED) {
                if (!busy) { hide(); run() }
            }
            bar.addToolbarSlot(button, slot)
        }
        tool(Slot.START, "Settings", mark(MaterialRoundedIcon.Settings), openSettings)
        bar.addToolbarSlot(ImageView(this).apply {
            setImageResource(R.mipmap.mypass)
            contentDescription = "MyPass"
        }, Slot.CENTER)
        tool(Slot.END, "Lock", requireNotNull(getDrawable(R.drawable.mypass_lock))) { lockNow() }
        page.addView(bar, LinearLayout.LayoutParams(-1, -2).apply {
            setMargins(-dp(14), -dp(8), -dp(14), dp(8))
        })
    }

    private fun heading(name: String, previous: () -> Unit) = LinearLayout(this).apply {
        gravity = Gravity.CENTER_VERTICAL
        page.addView(this, -1, -2)
        icon(this, "Back", MaterialRoundedIcon.ArrowBack, run = previous)
        label(name, TITLE_LARGE, this)
    }

    private inner class VaultRow(copy: Boolean = false) : LinearLayout(this@MainActivity) {
        private val item = LinearLayout(context)
        private val marker = FrameLayout(context)
        private val title = design.paragraph(context, "", TITLE_MEDIUM)
        private val subtitle = ParagraphView(context, appearance.typography[BODY_MEDIUM], density, fonts, colors.muted)
        private var initial = ""
        var login: LoginRow? = null

        init {
            gravity = Gravity.CENTER_VERTICAL
            item.gravity = Gravity.CENTER_VERTICAL
            item.minimumHeight = dp(56)
            item.setPaddingRelative(dp(12), dp(8), dp(4), dp(8))
            item.filterTouchesWhenObscured = true
            item.addView(marker, dp(36), dp(36))
            val stack = LinearLayout(context).apply {
                orientation = VERTICAL
                setPaddingRelative(dp(12), 0, dp(4), 0)
            }
            for (text in listOf(title, subtitle)) {
                text.setTextLayout(maxLines = 1, overflow = TextOverflow.Ellipsis)
                stack.addView(text, -1, -2)
            }
            item.addView(stack, LayoutParams(0, -2, 1f))
            addView(item, LayoutParams(0, -2, 1f))
            if (copy) icon(this, "Copy password", MaterialRoundedIcon.ContentCopy) { login?.let(::copyLoginPassword) }
        }

        fun bind(name: String, summary: String, open: () -> Unit) {
            title.setText(name)
            subtitle.setText(summary)
            subtitle.visibility = if (summary.isBlank()) GONE else VISIBLE
            val letter = name.trim().take(1).uppercase()
            if (initial != letter) {
                initial = letter
                marker.removeAllViews()
                NativeDetailCardMarker(context, appearance.typography[TITLE_MEDIUM], density, fonts,
                    appearance.detailCards.copy(markerRadiusDp = 0f), markerText = letter).also {
                    it.bind(colors)
                    marker.addView(it.view, -1, -1)
                }
            }
            item.contentDescription = listOf(name, summary).filter{it.isNotBlank()}.joinToString(", ")
            item.setOnClickListener { if (!busy) open() }
            if (childCount > 1) getChildAt(1).visibility = if (login == null) GONE else VISIBLE
        }
    }

    private fun showRows(rows: List<LoginRow>, trash: Boolean = false, query: String = "", retry: Boolean = true) {
        screen(list = true, previous = { if (trash) showRows(currentRows) else lockNow() })
        val linked = sessionAccount
        lateinit var search: EditText
        if (trash) {
            val bar = heading("Trash") { showRows(currentRows) }
            icon(bar, "Lock", null) { lockNow() }
        } else vaultBar {
            val text = search.text.toString()
            settings { showRows(currentRows, false, text) }
        }
        search = field(if (trash) "Search trash" else "Search logins", query)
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
            action("New login", true, button, add).setLeadingIcon(mark(MaterialRoundedIcon.Add))
            icon(searchRow, "New login", MaterialRoundedIcon.Add, run = add)
        }
        var available = rows.filter { it.deleted == trash }
        fun originFirst(items: List<LoginRow>) = originFirstLoginKeys(items.asSequence()
            .filterNot { it.conflict }.map { Triple(it.title, it.user, it.origin) })
        var originFirstKeys = originFirst(available)
        var visible = available
        val adapter = object : BaseAdapter() {
            override fun getCount() = visible.size
            override fun getItem(position: Int) = visible[position]
            override fun getItemId(position: Int) = position.toLong()
            override fun getView(position: Int, recycled: View?, parent: ViewGroup): View {
                val row = getItem(position)
                return (recycled as? VaultRow ?: VaultRow(true)).apply {
                    login = row.takeUnless { it.deleted || it.conflict }
                    val summary = if (row.conflict) "Conflict" else loginIdentitySummary(
                        row.user, row.origin, (row.title to row.user) in originFirstKeys)
                    bind(row.title, summary) {
                        val current = search.text.toString()
                        detail(row) { showRows(currentRows, trash, current) }
                    }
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
        }
        val space = FrameLayout(this)
        space.addView(list, -1, -2)
        page.addView(space, LinearLayout.LayoutParams(-1, 0, 1f))
        if (!trash) {
            val tools = LinearLayout(this)
            page.addView(tools, -1, -2)
            action("Authenticator", group = tools) { openCodes() }
            icon(tools,"Cards and identities",MaterialRoundedIcon.Folder) { localCategories() }
            action("Trash", group = tools) { showRows(currentRows, true) }.setLeadingIcon(mark(MaterialRoundedIcon.Delete))
            if (linked != null) icon(tools, "Sync now", MaterialRoundedIcon.Loop) { exchange(linked, newDemand = true) }
        }
        fun filter(q: String) {
            visible = available.filter { it.title.contains(q, true) || it.user.contains(q, true) || it.origin.contains(q, true) }
            adapter.notifyDataSetChanged()
        }
        search.doAfterTextChanged { filter(it.toString()) }
        updateList = { latest ->
            available = latest.filter { it.deleted == trash }
            originFirstKeys = originFirst(available)
            val empty = available.isEmpty() && search.text.isEmpty()
            center.visibility = if (empty && !trash) View.VISIBLE else View.GONE
            searchRow.visibility = if (empty) View.GONE else View.VISIBLE
            space.visibility = if (empty && !trash) View.GONE else View.VISIBLE
            filter(search.text.toString())
        }
        updateList?.invoke(rows)
        if (linked == null) return
        val token = epoch
        listWake = { if (epoch == token && syncWakeReady() && syncLink().permits(linked)) exchange(linked) }
        activateSyncWake()
        if (retry && syncPrefs.getBoolean("pending", false)) wakeOwnSync()
    }

    private fun detail(row: LoginRow, previous: () -> Unit) {
        screen(previous = previous)
        val heading = heading(row.title, previous)
        if (!row.deleted && !row.conflict) {
            icon(heading, "Edit login", MaterialRoundedIcon.Edit) { edit(row) { detail(row, previous) } }
            icon(heading, "Move to Trash", MaterialRoundedIcon.Delete) {
                runTask("Unlock to check Trash.", job = { session.trash(row) }) { afterChange(it) }
            }
        }
        fun property(name: String, text: String) {
            section(name)
            val line = fieldRow(form())
            label(text, BODY_LARGE, line).setPaddingRelative(dp(12), dp(8), 0, dp(8))
            icon(line, "Copy $name", MaterialRoundedIcon.ContentCopy) {
                val data = text.toCharArray()
                try { copySecret(data) } finally { data.fill('\u0000') }
            }
        }
        if (row.user.isNotEmpty()) property("Username", row.user)
        when {
            row.conflict -> label("Conflicting versions. Editing is disabled.")
            row.deleted -> action("Restore", true) {
                runTask("Unlock to check Restore.", job = { session.restore(row) }) { afterChange(it) }
            }
            else -> {
                section("Password")
                val line = fieldRow(form())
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
                icon(line, "Copy password", MaterialRoundedIcon.ContentCopy) { copyLoginPassword(row) }
            }
        }
        if (row.origin.isNotEmpty()) property("Website", row.origin)
    }

    private fun copyLoginPassword(row: LoginRow) {
        runTask("Unlock to retry.", job = { session.reveal(row) }) { chars ->
            try {
                if (hasWindowFocus()) copySecret(chars)
            } finally { chars.fill('\u0000') }
        }
    }

    private sealed class LocalTaskResult<out T> {
        class Value<T>(val value:T):LocalTaskResult<T>()
        class Stale(val failure:StaleLocalRows):LocalTaskResult<Nothing>()
        class PageChanged(val failure:LocalPageChanged):LocalTaskResult<Nothing>()
        object Retired:LocalTaskResult<Nothing>()
        fun clear() {
            if(this is Value<*>) when(val discarded=value) {
                is CharArray -> discarded.fill('\u0000')
                is LocalEditFields -> discarded.clear()
                else -> Unit
            }
        }
    }

    private fun localOwner()=Any().also {localScreenOwner=it}
    private fun localFocused(owner:Any):Boolean = localScreenOwner===owner && unlocked && session.active() &&
        foreground && hasWindowFocus() && !isFinishing && !isDestroyed

    /** A prior view may never publish details or refresh a replacement view;
     * the ordinary session epoch also still fences every actual worker. */
    private fun <T> runLocalTask(owner:Any,error:String="Unlock to retry.",secret:CharArray?=null,
                                 sensitive:Boolean=false,restartPages:Boolean=true,job:()->T,done:(T)->Unit):Unit {
        if(localScreenOwner!==owner || !unlocked || !session.active() || (sensitive&&!localFocused(owner))) {
            secret?.fill('\u0000');return
        }
        val ticket=if(sensitive)localDisclosure.begin() else null
        try {
            runTask<LocalTaskResult<T>>(error,secret,job={
                if(ticket!=null&&!localDisclosure.permits(ticket)) LocalTaskResult.Retired
                else try {LocalTaskResult.Value(job())}
                catch(e:StaleLocalRows){LocalTaskResult.Stale(e)}
                catch(e:LocalPageChanged){LocalTaskResult.PageChanged(e)}
            }) { result ->
                val admitted=ticket==null || (localDisclosure.claim(ticket)&&localFocused(owner))
                if(!admitted || localScreenOwner!==owner || !unlocked || !session.active()) {
                    result.clear();return@runTask
                }
                when(result) {
                    is LocalTaskResult.Value -> done(result.value)
                    is LocalTaskResult.Stale -> {
                        val stale=result.failure
                        showLocalItems(stale.kind,stale.rows,stale.trash)
                        notice="Entry changed. Open it again."
                    }
                    is LocalTaskResult.PageChanged -> {
                        val changed=result.failure
                        // Never retry a possibly committed mutation. Restart
                        // only the metadata list once, using the current owner.
                        if(restartPages) runLocalTask(owner,restartPages=false,
                            job={session.localItems(changed.kind,changed.trash)}) {
                            showLocalItems(changed.kind,it,changed.trash)
                            notice="List changed. Refreshed."
                        } else {
                            localCategories()
                            notice="List changed. Open the category again."
                        }
                    }
                    LocalTaskResult.Retired -> result.clear()
                }
            }
        } catch(e:RuntimeException) {
            secret?.fill('\u0000')
            if(ticket!=null)localDisclosure.claim(ticket)
            throw e
        }
    }

    private fun localCategories() {
        screen(previous={showRows(currentRows)})
        val owner=localOwner()
        heading("Vault items"){showRows(currentRows)}
        section("On this device")
        for(kind in LocalKind.entries) action(kind.plural) { openLocalItems(owner,kind) }
    }

    private fun openLocalItems(owner:Any,kind:LocalKind,trash:Boolean=false) {
        runLocalTask(owner,job={session.localItems(kind,trash)}){showLocalItems(kind,it,trash)}
    }

    private fun showLocalItems(kind:LocalKind,items:List<LocalRow>,trash:Boolean=false,query:String="") {
        val previous={if(trash) showLocalItems(kind,items,false) else localCategories()}
        screen(list=true,previous=previous)
        val owner=localOwner()
        val rows=items.filter{it.deleted==trash}
        val bar=heading(if(trash) "${kind.singular} trash" else kind.plural,previous)
        val add = {if(localFocused(owner)) editLocalItem(kind,null,null){showLocalItems(kind,items)}}
        if(!trash) {
            icon(bar,"${kind.singular} trash",MaterialRoundedIcon.Delete){
                if(localScreenOwner===owner && unlocked) showLocalItems(kind,items,true)
            }
            if(rows.isNotEmpty()) icon(bar,"New ${kind.singular.lowercase()}",MaterialRoundedIcon.Add,run=add)
        }
        section("On this device")
        if(rows.isEmpty()) {
            if(!trash) action("New ${kind.singular.lowercase()}",true,run=add)
            return
        }
        val search=field(if(trash)"Search trash" else "Search ${kind.plural.lowercase()}",query)
        var visible=rows
        val adapter=object:BaseAdapter(){
            override fun getCount()=visible.size
            override fun getItem(position:Int)=visible[position]
            override fun getItemId(position:Int)=position.toLong()
            override fun getView(position:Int,recycled:View?,parent:ViewGroup):View {
                val row=getItem(position)
                return (recycled as? VaultRow?:VaultRow()).apply {
                    bind(row.title,if(row.conflict)"Conflict" else ""){
                        if(localScreenOwner===owner && unlocked)
                            localDetail(row){showLocalItems(kind,items,trash,search.text.toString())}
                    }
                }
            }
        }
        val list=ListView(this).apply{
            filterTouchesWhenObscured=true
            nativePanel(colors);setEdgeEffectColor(colors.primary)
            divider=null;selector=android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT)
            this.adapter=adapter
        }
        page.addView(list,LinearLayout.LayoutParams(-1,0,1f))
        fun filter(text:String){
            val needle=text.trim()
            visible=if(needle.isEmpty())rows else rows.filter{it.title.contains(needle,ignoreCase=true)}
            adapter.notifyDataSetChanged()
        }
        search.doAfterTextChanged{filter(it?.toString().orEmpty())}
        filter(query)
    }

    private fun localDetail(row:LocalRow,previous:()->Unit) {
        screen(previous=previous)
        val owner=localOwner()
        val bar=heading(row.title,previous)
        when {
            row.conflict -> label("Conflicting versions. Editing is disabled.")
            row.deleted -> action("Restore",true){
                if(localFocused(owner)) runLocalTask(owner,job={session.moveLocal(row)}){
                    showLocalItems(row.kind,it,true)
                }
            }
            else -> {
                icon(bar,"Edit ${row.kind.singular.lowercase()}",MaterialRoundedIcon.Edit) {
                    if(localFocused(owner)) runLocalTask(owner,sensitive=true,job={session.localEditFields(row)}){fields ->
                        try {
                            if(localFocused(owner)) editLocalItem(row.kind,row,fields){localDetail(row,previous)}
                        } finally {fields.clear()}
                    }
                }
                icon(bar,"Move to Trash",MaterialRoundedIcon.Delete){
                    if(localFocused(owner)) runLocalTask(owner,job={session.moveLocal(row)}){
                        showLocalItems(row.kind,it)
                    }
                }
                for(field in row.kind.fields) {
                    section(field.label)
                    val line=fieldRow(form())
                    val value=appearance.compactField.createField(this,colors).apply {
                        hint="••••••••"
                        isSaveEnabled=false;isSingleLine=true
                        keyListener=null;isFocusable=false;isLongClickable=false;isCursorVisible=false
                    }
                    line.addView(value,LinearLayout.LayoutParams(0,-2,1f))
                    eye(line,field.label.lowercase()){shown ->
                        if(localFocused(owner)) runLocalTask(owner,sensitive=true,job={session.revealLocal(row,field)}){chars ->
                            try {
                                if(localFocused(owner)) {
                                    if(chars.isEmpty()) notice="Not set"
                                    else {
                                        value.setText(chars,0,chars.size)
                                        shown{value.text.clear()}
                                        timer.postDelayed(hideLater,30_000L)
                                    }
                                }
                            } finally {chars.fill('\u0000')}
                        }
                    }
                    icon(line,"Copy ${field.label.lowercase()}",MaterialRoundedIcon.ContentCopy){
                        if(localFocused(owner)) runLocalTask(owner,sensitive=true,job={session.revealLocal(row,field)}){chars ->
                            try {
                                if(localFocused(owner)) {
                                    if(chars.isEmpty()) notice="Not set" else copySecret(chars)
                                }
                            } finally {chars.fill('\u0000')}
                        }
                    }
                }
            }
        }
    }

    private class LocalSecretField(val editor:EditText,val mode:()->LocalSecretMode)

    /** Reuse the shared segmented choice and compact field; explicit Keep,
     * Replace and Clear changes only the selected secret field. */
    private fun localSecretField(title:String,hint:String,fresh:Boolean,allowClear:Boolean):LocalSecretField {
        section(title)
        var mode=if(fresh)LocalSecretMode.Set else LocalSecretMode.Keep
        val values=if(allowClear) listOf(LocalSecretMode.Keep,LocalSecretMode.Set,LocalSecretMode.Clear)
            else listOf(LocalSecretMode.Keep,LocalSecretMode.Set)
        val choices=values.map{item -> NativeChoice(item.wire,
            if(item==LocalSecretMode.Set)"Replace" else item.name,semantics=NativeChoiceSemantics.RADIO)}
        val choice=if(fresh)null else NativeSegmentedChoice(this,colors.settingsControls,
            appearance.settingsSelectors.segmented.choiceStyle,activateOnFocusNavigation=false).also {
            it.bind(choices,mode.wire);form().append(it,false);controls.add(it)
        }
        val inputPanel=form()
        val editor=field(hint,sensitive=true,panel=inputPanel)
        val face=editor.typeface
        editor.inputType=InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        editor.typeface=face
        editor.transformationMethod=android.text.method.PasswordTransformationMethod.getInstance()
        if(!fresh) {
            inputPanel.visibility=View.GONE
            val selector=checkNotNull(choice)
            selector.onSelectionRequest={id ->
                val selected=values.firstOrNull{it.wire==id}
                if(busy||selected==null) false
                else {
                    if(mode!=selected) {hide();editor.text.clear();mode=selected}
                    inputPanel.visibility=if(mode==LocalSecretMode.Set) View.VISIBLE else View.GONE
                    selector.bind(choices,mode.wire)
                    true
                }
            }
        }
        return LocalSecretField(editor){if(fresh && allowClear && editor.text.isEmpty())LocalSecretMode.Clear else mode}
    }

    private fun editLocalItem(kind:LocalKind,row:LocalRow?,details:LocalEditFields?,previous:()->Unit) {
        if(row!=null && (row.kind!=kind ||
            (if(kind==LocalKind.Card)details !is LocalEditFields.Card else details !is LocalEditFields.Identity))){
            details?.clear();return
        }
        screen(previous=previous)
        val owner=localOwner()
        heading(if(row==null)"New ${kind.singular.lowercase()}" else "Edit ${kind.singular.lowercase()}",previous)
        section("Details")
        val panel=form()
        val title=field("Title",row?.title.orEmpty(),panel=panel)
        if(kind==LocalKind.Card) {
            val old=details as? LocalEditFields.Card
            val holder=field("Cardholder",sensitive=true,panel=panel)
            val month=field("Month",old?.month?.toString().orEmpty(),panel=panel).apply{inputType=InputType.TYPE_CLASS_NUMBER}
            val year=field("Year",old?.year?.toString().orEmpty(),panel=panel).apply{inputType=InputType.TYPE_CLASS_NUMBER}
            try {old?.holder?.let{holder.setText(it,0,it.size)}} finally {details?.clear()}
            val number=localSecretField(old?.lastFour?.let{"Card number •••• $it"}?:"Card number",
                if(row==null)"Card number" else "New card number",row==null,false)
            val cvv=localSecretField("Security code","Security code",row==null,true)
            action("Save",true) {
                if(!localFocused(owner)) return@action
                val mm=month.text.toString().toIntOrNull()
                val yy=year.text.toString().toIntOrNull()
                val nm=number.mode();val cm=cvv.mode()
                val n=number.editor.text;val c=cvv.editor.text
                if(title.text.isBlank()||title.length()>512||holder.length()>512||mm==null||mm !in 1..12||
                    yy==null||yy !in 1000..9999||
                    (nm==LocalSecretMode.Set&&(n.length !in 8..19||n.any{it !in '0'..'9'}))||
                    (cm==LocalSecretMode.Set&&(c.length !in setOf(3,4)||c.any{it !in '0'..'9'}))) {
                    notice="Check the card fields.";return@action
                }
                val draft=LocalDraft.card(title.text,holder.text,if(nm==LocalSecretMode.Set)n else "",mm,yy,
                    if(cm==LocalSecretMode.Set)c else "",nm,cm)
                number.editor.text.clear();cvv.editor.text.clear()
                runLocalTask(owner,secret=draft.input,job={session.saveLocal(row,draft)}){result ->
                    if(result==null) notice="Check the card fields." else showLocalItems(kind,result)
                }
            }
        } else {
            val old=details as? LocalEditFields.Identity
            val name=field("Full name",sensitive=true,panel=panel)
            val email=field("Email",sensitive=true,panel=panel)
            val phone=field("Phone",sensitive=true,panel=panel)
            val address=field("Address",sensitive=true,panel=panel).apply {
                val face=typeface
                inputType=InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                    InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                typeface=face
                setSingleLine(false);maxLines=4
                transformationMethod=android.text.method.PasswordTransformationMethod.getInstance()
            }
            try {
                if(old!=null) for((view,chars) in listOf(name to old.name,email to old.email,phone to old.phone,address to old.address))
                    view.setText(chars,0,chars.size)
            } finally {details?.clear()}
            action("Save",true) {
                if(!localFocused(owner)) return@action
                if(title.text.isBlank()||title.length()>512||name.length()>512||email.length()>512||
                    phone.length()>128||address.length()>4096){notice="Check the identity fields.";return@action}
                val draft=LocalDraft.identity(title.text,name.text,email.text,phone.text,address.text)
                runLocalTask(owner,secret=draft.input,job={session.saveLocal(row,draft)}){result ->
                    if(result==null) notice="Check the identity fields." else showLocalItems(kind,result)
                }
            }
        }
        title.requestFocus()
    }

    private fun openCodes() {
        runTask("Unlock to retry.", job = session::codes) { showCodes(it) }
    }

    private fun showCodes(items: List<Authenticator>, trash: Boolean = false) {
        val previous = { if (trash) openCodes() else showRows(currentRows) }
        screen(previous = previous)
        val bar = heading(if (trash) "Code trash" else "Authenticator", previous)
        if (!trash) {
            icon(bar, "Code trash", MaterialRoundedIcon.Delete) { showCodes(items, true) }
            icon(bar, "Add code", MaterialRoundedIcon.Add) { enrollCode() }
        }
        val rows = items.filter { it.deleted == trash }
        if (rows.isEmpty()) {
            if (!trash) action("Add code", true) { enrollCode() }
            return
        }
        section("On this device")
        val panel = form()
        rows.forEachIndexed { index, item ->
            val row = VaultRow()
            row.bind(item.title, if (item.conflict) "Conflict" else item.account) {
                codeDetail(item) { showCodes(items, trash) }
            }
            panel.append(row, index > 0)
        }
    }

    private fun enrollCode() {
        screen(previous = ::openCodes)
        heading("Add code", ::openCodes)
        section("On this device")
        val panel = form()
        val issuer = field("Service", panel = panel)
        val user = field("Account", panel = panel)
        val key = field("Setup key", sensitive = true, panel = panel)
        issuer.requestFocus()
        var algorithm = TotpEnrollment.DEFAULT.algorithm
        var digits = TotpEnrollment.DEFAULT.digits.toString()
        lateinit var options: NativeGroupLayout
        lateinit var advanced: NativeMaterialButtonView
        lateinit var period: EditText
        advanced = action("Advanced options") {
            val expanded = options.visibility != View.VISIBLE
            options.visibility = if (expanded) View.VISIBLE else View.GONE
            val configured = TotpEnrollment.parse(algorithm, digits, period.text.toString())
            val collapsedLabel = if (configured != null && (configured.algorithm != TotpEnrollment.DEFAULT.algorithm ||
                configured.digits != TotpEnrollment.DEFAULT.digits || configured.period != TotpEnrollment.DEFAULT.period))
                "Advanced · ${configured.algorithm.replace("SHA", "SHA-")} · ${configured.digits} · ${configured.period}s"
                else "Advanced options"
            advanced.bind(if (expanded) "Hide advanced options" else collapsedLabel, true, colors.buttonPalette)
            advanced.stateDescription = if (expanded) "Expanded" else "Collapsed"
        }
        advanced.stateDescription = "Collapsed"
        options = form().apply { visibility = View.GONE }
        fun choose(title: String, values: List<Pair<String, String>>, selected: String, change: (String) -> Unit) {
            val column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            val heading = LinearLayout(this)
            label(title, LABEL_LARGE, heading)
            column.addView(heading, LinearLayout.LayoutParams(-1, -2))
            val choice = NativeSegmentedChoice(this, colors.settingsControls,
                appearance.settingsSelectors.segmented.choiceStyle, activateOnFocusNavigation = false)
            val choices = values.map { (id, text) -> NativeChoice(id, text, semantics = NativeChoiceSemantics.RADIO) }
            choice.bind(choices, selected)
            choice.onSelectionRequest = { id ->
                if (busy || options.visibility != View.VISIBLE) false
                else { change(id); choice.bind(choices, id); true }
            }
            controls.add(choice)
            column.addView(choice, LinearLayout.LayoutParams(-1, -2))
            options.append(column, options.childCount > 0)
        }
        choose("Algorithm", listOf("SHA1" to "SHA-1", "SHA256" to "SHA-256", "SHA512" to "SHA-512"), algorithm) {
            algorithm = it
        }
        choose("Digits", listOf("6" to "6", "8" to "8"), digits) { digits = it }
        period = field("Seconds", TotpEnrollment.DEFAULT.period.toString(), panel = options,
            leadingLabel = "Period (seconds)").apply {
            val fieldTypeface = typeface
            inputType = InputType.TYPE_CLASS_NUMBER
            typeface = fieldTypeface
        }
        action("Add code", true) {
            val name = issuer.text.toString().trim()
            val account = user.text.toString().trim()
            if (name.isEmpty() || account.isEmpty() || key.text.isBlank()) {
                notice = "Enter the service, account and setup key."
                return@action
            }
            if (name.toByteArray().size > 512 || account.toByteArray().size > 512 || key.length() > 512) {
                notice = "Shorten the service, account or setup key."
                return@action
            }
            val settings = TotpEnrollment.parse(algorithm, digits, period.text.toString())
            if (settings == null) {
                options.visibility = View.VISIBLE
                advanced.bind("Hide advanced options", true, colors.buttonPalette)
                advanced.stateDescription = "Expanded"
                notice = "Enter a period from 1 to 300 seconds."
                return@action
            }
            val seed = key.takeChars()
            runTask("Unlock to retry.", seed, { session.enroll(name, account, seed, settings) }) { rows ->
                if (rows == null) notice = "Check the service, account and Base32 key."
                else showCodes(rows)
            }
        }
    }

    private fun codeDetail(item: Authenticator, previous: () -> Unit) {
        screen(previous = previous)
        val bar = heading(item.title, previous)
        label(item.account, BODY_LARGE)
        when {
            item.conflict -> label("Conflicting versions. Editing is disabled.")
            item.deleted -> action("Restore", true) {
                runTask("Unlock to check Restore.", job = { session.moveCode(item) }) { showCodes(it) }
            }
            else -> {
                icon(bar, "Move to Trash", MaterialRoundedIcon.Delete) {
                    runTask("Unlock to check Trash.", job = { session.moveCode(item) }) { showCodes(it) }
                }
                section("Verification code")
                val line = fieldRow(form())
                val value = label("••• •••", TITLE_LARGE, line).apply {
                    setPaddingRelative(dp(12), 0, 0, 0)
                }
                eye(line, "code") { shown ->
                    runTask("Check your clock and unlock again.", job = { session.code(item) }) { code ->
                        try {
                            if (hasWindowFocus()) {
                                val remaining = code.window.remaining(System.currentTimeMillis(), SystemClock.elapsedRealtime())
                                if (remaining == null) notice = "Code changed. Try again."
                                else {
                                    value.setText(String(code.digits).chunked(3).joinToString(" "))
                                    shown { value.setText("••• •••") }
                                    timer.postDelayed(hideLater, remaining)
                                }
                            }
                        } finally { code.clear() }
                    }
                }
                icon(line, "Copy code", MaterialRoundedIcon.ContentCopy) {
                    runTask("Check your clock and unlock again.", job = { session.code(item) }) { code ->
                        try {
                            if (hasWindowFocus()) copySecret(code.digits, code.window)
                        } finally { code.clear() }
                    }
                }
            }
        }
    }

    private fun edit(row: LoginRow?, previous: () -> Unit) {
        screen(previous = previous)
        heading(if (row == null) "New login" else "Edit login", previous)
        section("Login")
        val panel = form()
        val title = field("Title", row?.title.orEmpty(), panel = panel)
        val origin = field("Website", row?.origin.orEmpty(), panel = panel)
        section("Credentials")
        val credentials = form()
        val user = field("Username", row?.user.orEmpty(), panel = credentials)
        val password = field(if (row == null) "Password" else "New password (optional)", sensitive = true, panel = credentials)
        title.requestFocus()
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
    }
    private fun scheduleClipboardExpiry() {
        timer.removeCallbacks(clipboardTimeout)
        val delay = ClipboardExpiry.process.tick(foreground && hasWindowFocus() && !isFinishing && !isDestroyed,
            System.currentTimeMillis(), SystemClock.elapsedRealtime()) {
            getSystemService(ClipboardManager::class.java)!!
        }
        if (delay != null) timer.postDelayed(clipboardTimeout, delay)
    }

    private fun copySecret(data: CharArray, codeWindow: VerificationWindow? = null) {
        val clipboard = getSystemService(ClipboardManager::class.java)!!
        val tag = java.util.UUID.randomUUID().toString()
        val elapsed = SystemClock.elapsedRealtime()
        val lifetime = if (codeWindow == null) 30_000L
        else codeWindow.remaining(System.currentTimeMillis(), elapsed)?.coerceAtMost(30_000L)
            ?: run { notice = "Code changed. Try again."; return }
        val clip = ClipData.newPlainText("MyPass", String(data))
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            putString(ClipboardExpiry.TAG, tag)
        }
        clipboard.setPrimaryClip(clip)
        ClipboardExpiry.process.record(tag, elapsed, lifetime, codeWindow)
        scheduleClipboardExpiry()
    }
}
