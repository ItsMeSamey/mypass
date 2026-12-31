package dev.mypass

import org.json.JSONObject
import dev.mypass.passkeys.VaultPasskeyChanges
import smallthingz.ui.dsl.UndoNoticeView

import android.app.Activity
import android.content.*
import android.os.*
import android.text.InputType
import android.view.*
import android.view.inputmethod.EditorInfo
import android.widget.*
import androidx.core.widget.doAfterTextChanged
import smallthingz.ui.components.NativeMenuAction
import smallthingz.ui.components.NativeMenuIcons
import smallthingz.ui.components.NativePopupMenu
import smallthingz.ui.scroll.NativeVerticalScrollState
import smallthingz.ui.components.NativeMaterialButtonView
import smallthingz.ui.components.NativeThemeMode
import smallthingz.ui.reverb.ReverbDesign
import smallthingz.ui.components.setNativeContentView
import smallthingz.ui.components.nativePanel
import smallthingz.ui.components.NativeStandardIconButtonView
import smallthingz.ui.components.NativeCircularProgress
import smallthingz.ui.components.NativeSettingsRow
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
import smallthingz.ui.components.NativeFloatingActionRecipe
import smallthingz.ui.components.NativeMergedActionLayout
import smallthingz.ui.reverb.ReverbTopBarLayout
import smallthingz.ui.text.style.TextOverflow
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.cancel
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

class MainActivity : Activity() {
    private val session by lazy { LoginSession(applicationContext) }
    private val worker = Executors.newSingleThreadExecutor()
    // Only immutable login metadata crosses to this worker. It must never
    // queue behind a provider exchange or issue a vault command.
    private val indexer = ThreadPoolExecutor(1, 1, 30, TimeUnit.SECONDS, LinkedBlockingQueue()).apply {
        allowCoreThreadTimeOut(true)
    }
    // Only the UI thread submits work here. Drop queued screen closures and
    // their metadata immediately. The active task observes the ticket change.
    private fun replaceIndex(ticket: Any?) {
        indexing = ticket
        indexer.queue.clear()
    }
    @Volatile private var indexing: Any? = null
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
    private var categoryLoading = false
    private var updateList: ((List<LoginRow>) -> Unit)? = null
    // Exact view owner independent of the longer unlocked-session epoch.
    @Volatile private var localScreenOwner: Any? = null
    private val localDisclosure = LocalDisclosureGate()
    private val displayDisclosure = LocalDisclosureGate()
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
    private val appearance = ReverbDesign.appearance
    private val dark by lazy { NativeThemeMode.SYSTEM.isDark(resources.configuration) }
    private val design by lazy { ReverbDesign.theme(this, dark) }
    private val colors get() = design.palette
    private val fonts get() = design.fontResolver
    private val density get() = design.density
    private lateinit var root: FrameLayout
    private lateinit var page: LinearLayout
    private lateinit var status: UndoNoticeView
    private val dismissNotice = Runnable { notice = "" }
    private val motion by lazy { CoroutineScope(AndroidUiDispatcher.Main) }
    private lateinit var progress: NativeCircularProgress
    private var notice: String = ""
        set(value) {
            field = value
            timer.removeCallbacks(dismissNotice)
            status.clear()
            if (value.isNotEmpty()) {
                status.show(Any(), value, null, { notice = "" }, null)
                timer.postDelayed(dismissNotice, 5000)
            }
        }
    private val controls = mutableListOf<AutoCloseable>()
    private var sessionAccount: String? = null
    private val secrets = mutableListOf<EditText>()
    private var visibleEye: View? = null
    private var remask: (() -> Unit)? = null
    private val hideLater = Runnable { hide() }
    private val clipboardTimeout = Runnable { scheduleClipboardExpiry() }
    private var back: (() -> Unit)? = null
    private var afterMenu: (() -> Unit)? = null
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) acceptImage(intent)
        offerBiometric = savedInstanceState?.getBoolean("offer", true) ?: true
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setRecentsScreenshotEnabled(false)
        root = FrameLayout(this).apply {
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
            isSaveFromParentEnabled = false
            setOnApplyWindowInsetsListener { v, insets ->
                val p = insets.getInsets(WindowInsets.Type.systemBars() or
                    WindowInsets.Type.displayCutout() or WindowInsets.Type.systemGestures() or WindowInsets.Type.ime())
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
            if (!busy) { val goBack = back; if (goBack != null) goBack() else if (isTaskRoot) moveTaskToBack(true) else finish() }
        }
    }

    override fun onResume() {
        super.onResume()
        Favicon.resume()
        foreground = true
        VaultPasskeyChanges.observe(passkeyObserver)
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

    private var passkeyRevision = VaultPasskeyChanges.revision
    private val passkeyObserver = { if (syncWakeReady()) refreshPasskeys() }

    private fun refreshPasskeys() {
        val revision = VaultPasskeyChanges.revision
        if (passkeyRevision == revision) return
        val token = epoch
        sessionAccount?.let(::recordSyncPending)
        worker.execute {
            if (token != epoch) return@execute
            val rows = runCatching { session.refreshVault() }.getOrNull()
            timer.post {
                if (token != epoch) return@post
                if (rows == null) { lockOwnSession(); return@post }
                passkeyRevision = revision
                currentRows = rows
                updateList?.invoke(rows)
                syncChange()
            }
        }
    }

    private fun admitSyncWake(visit: Any?) {
        if (!foreground || !unlocked || !syncVisit.admit(visit)) return
        refreshPasskeys()
        activateSyncWake()
        resumeFile()
        scheduleImages()
    }

    private var retryMs = 5000L
    private val retrySync = Runnable {
        if (syncPrefs.getBoolean("pending", false)) wakeOwnSync()
    }

    private fun suspendSyncWake() {
        timer.removeCallbacks(retrySync)
        retryMs = 5000L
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
        VaultPasskeyChanges.remove(passkeyObserver)
        DuplicateReview.clear()
        localDisclosure.retire()
        displayDisclosure.retire()
        foreground = false
        afterMenu = null
        controls.filterIsInstance<NativePopupMenu<*>>().forEach { controls.remove(it); it.close() }
        timer.removeCallbacks(clipboardTimeout)
        syncVisit.pause()
        Favicon.pause()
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
            displayDisclosure.retire()
            timer.removeCallbacks(clipboardTimeout)
            hide()
        } else {
            scheduleClipboardExpiry()
            resumeFile()
            scheduleImages()
            val selected = afterMenu
            afterMenu = null
            selected?.invoke()
        }
    }

    override fun onDestroy() {
        VaultPasskeyChanges.remove(passkeyObserver)
        unregisterReceiver(screenOff)
        timer.removeCallbacks(clipboardTimeout)
        retire(preserve = preserveSavedSession())
        motion.cancel()
        indexer.shutdownNow()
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
        Favicon.retire()
        discardTransfer()
        DuplicateReview.clear()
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
        archivedIds = emptySet()
        olderTrashIds = emptySet()
        pendingTrash.clear()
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

    private fun icon(group: LinearLayout, name: String, mark: MaterialRoundedIcon?, drawable: Int = 0, run: () -> Unit): View {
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
        val target = toolbarTarget(density.density)
        group.addView(button, target, target)
        return button.visual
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

    private fun removal(input: EditText, title: String, concealed: Boolean, changed: (Boolean) -> Unit) {
        val glyph = NativeGlyphView(this, MaterialRoundedIcon.Delete, colors.onSurface, ::MaterialRoundedIconDrawable)
        val control = NativeStandardIconButtonView(this, density.density, colors.onSurface, glyph,
            { window, node -> glyph.bindDescriptionAccessibility(window, { node(glyph) }, { !node(glyph).hidden }) },
            { root })
        val hint = input.hint
        fun bind(removed: Boolean) {
            val action = if (removed) "Keep $title" else "Remove $title"
            glyph.bindGlyph(if (removed) MaterialRoundedIcon.Undo else MaterialRoundedIcon.Delete, colors.onSurface)
            control.visual.contentDescription = action
            control.visual.tooltipText = action
            control.bindAction(density.density, action, true, colors.onSurface) {
                if (busy || !input.isAttachedToWindow) return@bindAction
                hide()
                val remove = !removed
                if (remove && concealed) input.text.clear()
                input.isEnabled = !remove
                input.hint = if (remove) "Remove on save" else hint
                changed(remove)
                bind(remove)
                notice = if (remove) "Marked for removal. Save to confirm." else "Removal canceled."
            }
        }
        control.filterTouchesWhenObscured = true
        bind(false)
        (input.parent as LinearLayout).addView(control, dp(48), dp(48))
    }

    private fun clear() {
        DuplicateReview.clear()
        timer.removeCallbacks(dismissNotice)
        localDisclosure.retire()
        displayDisclosure.retire()
        localScreenOwner = null
        replaceIndex(null)
        pendingFile = null
        afterMenu = null
        listWake = null
        PasswordsChanged.wakes.retire(wakeOwner)
        categoryLoading = false
        updateList = null
        repaintList = null
        hide()
        secrets.forEach { it.text.clear() }
        secrets.clear()
        controls.toList().forEach { it.close() }
        controls.clear()
        if (::page.isInitialized) page.removeAllViews()
        root.removeAllViews()
        back = null
    }

    private fun <T> runTask(error: String, secret: CharArray? = null, job: () -> T,
                           failed: (() -> Unit)? = null, displayOwner: Any? = null, done: (T) -> Unit) {
        val token = epoch
        // Passive reads can finish after navigation. They never own the input gate
        // or spinner, including while a later save is still in flight.
        fun current() = epoch == token && (displayOwner == null || displayOwner === localScreenOwner)
        if (displayOwner == null) {
            busy = true
            hide()
            notice = ""
            progress.visibility = View.VISIBLE
        }
        worker.execute {
            val result = try {
                if (!current()) return@execute
                runCatching(job)
            } finally { secret?.fill('\u0000') }
            timer.post {
                if (!current()) {
                    when (val discarded = result.getOrNull()) {
                        is CharArray -> discarded.fill('\u0000')
                        is VerificationCode -> discarded.clear()
                        is LocalTaskResult<*> -> discarded.clear()
                    }
                    if (epoch == token && unlocked && !session.active()) lockOwnSession()
                    return@post
                }
                if (displayOwner == null) {
                    busy = false
                    updateProgress()
                }
                result.fold(done) { failure ->
                    if (unlocked && failure is StaleLoginRows && session.active()) {
                        // A normal stale selection after a same-actor sync
                        // is not a vault failure or a new sync mutation.
                        currentRows = failure.rows
                        localCategories(if (failure.trash) "Trash" else "Logins")
                        notice = "Entry changed. Open it again."
                    } else if (unlocked && failure is StaleCodeRows && session.active()) {
                        localCategories(if (failure.trash) "Trash" else "Authenticator")
                        notice = "Code changed. Open it again."
                    } else if (unlocked && failure is CodeWindowChanged && session.active()) {
                        notice = "Code changed. Try again."
                    } else if (unlocked) {
                        retire()
                        gate(false, error)
                    } else if (failed != null) failed() else notice = error
                }
            }
        }
    }

    private fun updateProgress() {
        progress.visibility = if (busy || categoryLoading || indexing != null) View.VISIBLE else View.GONE
    }

    private fun screen(center: Boolean = false, list: Boolean = false, previous: (() -> Unit)? = null) {
        clear()
        back = previous
        page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = if (center) Gravity.CENTER else Gravity.TOP
            // The header extends through page gutters, never through root insets.
            if (list) clipToPadding = false
            setPadding(dp(14), dp(8), dp(14), dp(8))
        }
        val content = if (list) page else ScrollView(this).apply {
            setEdgeEffectColor(colors.primary)
            isFillViewport = true
            addView(page)
        }
        val limit = if (center) 388 else 620
        fun capped(child: View) = object : FrameLayout(this@MainActivity) {
            init { addView(child, -1, -1) }
            override fun onMeasure(w: Int, h: Int) {
                val width = minOf(MeasureSpec.getSize(w), dp(limit))
                super.onMeasure(MeasureSpec.makeMeasureSpec(width, MeasureSpec.EXACTLY), h)
            }
        }
        val frame = if (list || center) content else LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(content, LinearLayout.LayoutParams(-1, 0, 1f))
        }
        root.addView(capped(frame), FrameLayout.LayoutParams(-1, -1, Gravity.CENTER))
        progress = NativeCircularProgress(this, colors.primary,
            requireNotNull(motion.coroutineContext[MonotonicFrameClock]), motion,
            { android.animation.ValueAnimator.getDurationScale() }).apply { visibility = View.GONE }
        root.addView(progress, FrameLayout.LayoutParams(dp(24), dp(24), Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL)
            .apply { bottomMargin = dp(12) })
        status = UndoNoticeView(this, colors)
        root.addView(capped(status), FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL)
            .apply { setMargins(dp(14), 0, dp(14), dp(16)) })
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

    private fun primaryAction(value: String, run: () -> Unit) {
        val filled = appearance.buttons.filled
        val recipe = filled.copy(surface = filled.surface.copy(minimumHeightDp = 48))
        val button = NativeMaterialButtonView(this, recipe, density, fonts) {
            if (!busy) { hide(); run() }
        }.apply {
            filterTouchesWhenObscured = true
            bind(value, true, colors.buttonPalette)
        }
        controls.add(button)
        page.addView(button, -1, -2)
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
            setPaddingRelative(dp(12), 0, 0, 0)
        }
    }

    private fun form() = group().also {
        page.addView(it, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(NativeScreenSpacing.CONTROL_GAP_DP) })
    }

    private fun fieldRow(panel: NativeGroupLayout? = null) = LinearLayout(this).apply {
        gravity = Gravity.CENTER_VERTICAL
        if (panel != null) panel.append(this, panel.childCount > 0)
        else page.addView(this, LinearLayout.LayoutParams(-1, -2).apply {
            bottomMargin = dp(NativeScreenSpacing.CONTROL_GAP_DP)
        })
    }

    private fun field(name: String, value: String = "", sensitive: Boolean = false, panel: NativeGroupLayout? = null,
                      leadingLabel: String? = null, row: LinearLayout = fieldRow(panel)): EditText {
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
            // setSingleLine installs a 5,000-character filter on recent Android.
            // Validate on submit. Silently truncating a saved field would turn
            // an unrelated edit into a destructive change.
            filters = emptyArray()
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
            eye(row, if (name.contains("password", true)) "password" else name.lowercase()) { shown ->
                if (editor.requestFocus()) {
                    masked(false)
                    shown { masked(true) }
                }
            }
        }
        return editor
    }

    // The same grouped rows as detail, with a persistent label while typing.
    private fun editorField(panel: NativeGroupLayout, caption: String, initial: String = "",
                            sensitive: Boolean = false, hint: String = caption): EditText {
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPaddingRelative(0, dp(8), 0, 0)
        }
        val captionView = ParagraphView(this, appearance.typography[LABEL_LARGE], density, fonts, colors.muted).apply {
            setText(caption)
            setPaddingRelative(dp(12), 0, dp(8), 0)
        }
        column.addView(captionView, -1, -2)
        val row = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        column.addView(row, -1, -2)
        panel.append(column, panel.childCount > 0)
        return field(caption, initial, sensitive, row = row).apply {
            id = View.generateViewId()
            captionView.labelFor = id
            this.hint = if (caption == hint) "" else hint
            if (!sensitive) secrets.add(this)
        }
    }

    private fun EditText.takeChars() = CharArray(length()).also {
        android.text.TextUtils.getChars(text, 0, it.size, it, 0)
        text.clear()
    }

    private fun storageUnavailable() {
        // Do not leave a stale Create or Unlock form active after a
        // failed storage observation. Retry must recheck the original path.
        screen(center = true)
        label("Cannot open vault storage.", TITLE_MEDIUM).isAccessibilityHeading = true
        primaryAction("Retry") { checkVault() }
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
                afterChange(rows, reopen = true)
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
        label("Vault missing", TITLE_MEDIUM).isAccessibilityHeading = true
        label(if (syncPrefs.contains("account"))
            "Keep the MySync link and restore the existing vault. New vault setup is separate."
        else "Restore the existing vault before continuing. New vault setup is separate.")
        primaryAction("Retry") { checkVault() }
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
        }, LinearLayout.LayoutParams(-2, -2).apply { setMargins(0, dp(8), 0, dp(NativeScreenSpacing.CONTROL_GAP_DP)) })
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
                afterChange(rows, reopen = true)
                if (retirementWarning.isNotEmpty()) notice = retirementWarning
                else if (untilLock && accepted == null) notice = "Could not save this session."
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
        primaryAction(if (create) "Create vault" else "Unlock") { submit() }
        if (!create && !unlocked && session.canDeposit()) {
            val panel = group()
            panel.append(NativeSettingsRow(this, colors.settingsControls).apply {
                filterTouchesWhenObscured = true
                bind("Add login while locked", icon = mark(MaterialRoundedIcon.Add), value = "›") {
                    if (!busy && !unlocked && password.isAttachedToWindow) {
                        offerBiometric = false
                        loginEditor(null, true) { gate(false) }
                    }
                }
            })
            page.addView(panel, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) })
        }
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

    private val listPrefs by lazy { getSharedPreferences("vault-display", MODE_PRIVATE) }
    private val iconPrefs by lazy { getSharedPreferences("site-icons", MODE_PRIVATE) }

    private fun navigationRow(panel: NativeGroupLayout, title: String, glyph: Int, open: () -> Unit) {
        val row = NativeSettingsRow(this, colors.settingsControls).apply {
            filterTouchesWhenObscured = true
            val image = requireNotNull(getDrawable(glyph)).mutate().apply { setTint(colors.muted) }
            bind(title, icon = image, value = "›") { if (!busy && unlocked) open() }
        }
        panel.append(row, panel.childCount > 0)
    }

    private fun settings(previous: () -> Unit) {
        if (!unlocked) return
        screen(previous = previous)
        heading("Settings", previous)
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
        section("Android services")
        val providers = form()
        navigationRow(providers, "Set up autofill", R.drawable.mypass_login) {
            runCatching {
                startActivity(Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                    android.net.Uri.parse("package:$packageName")))
            }.onFailure { notice = "Select MyPass in Android autofill settings." }
        }
        navigationRow(providers, "Set up passkeys", R.drawable.mypass_key) {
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
        section("Appearance")
        val preferences = form()
        setting("Fetch icons directly from sites", iconPrefs.getBoolean("enabled", true), true,
            mark(MaterialRoundedIcon.Download), preferences) { on ->
            iconPrefs.edit().putBoolean("enabled", on).apply()
            if (!on) Favicon.retire()
        }
        setting("Fuzzy search", listPrefs.getBoolean("fuzzySearch", true), true,
            mark(MaterialRoundedIcon.Search), preferences) { on ->
            listPrefs.edit().putBoolean("fuzzySearch", on).apply()
        }
        setting("Hide Trash older than 30 days here", listPrefs.getBoolean("hideOlderTrash", false), true,
            mark(MaterialRoundedIcon.Delete), preferences) { on ->
            listPrefs.edit().putBoolean("hideOlderTrash", on).apply()
            olderTrashIds = if (on) null else emptySet()
        }
        val token = epoch
        val current = page
        worker.execute {
            if (token != epoch) return@execute
            val verified = runCatching { session.owner() }.getOrNull()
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
                val local = syncPrefs.getString("local", null)
                val state = syncSetting(linked, local, disabled, verified?.account, verified?.local)
                section(syncGuidance(state, linked, verified?.account, sessionAccount) ?: "Sync")
                val sync = state.toggle
                setting("Sync with MySync", sync.checked, sync.available, mark(MaterialRoundedIcon.Devices), form(),
                    deferEnable = true) { on ->
                    if (on) {
                        // The displayed account is not an authorization to
                        // link whichever account happens to be active later.
                        busy = true
                        progress.visibility = View.VISIBLE
                        worker.execute {
                            val observed = if (token == epoch) runCatching { session.owner() }.getOrNull() else null
                            timer.post applyOptIn@{
                                if (token != epoch) return@applyOptIn
                                busy = false
                                if (current !== page || !unlocked) return@applyOptIn
                                progress.visibility = View.GONE
                                val selected = confirmedSyncOptIn(verified?.account, observed?.account)
                                    ?.takeIf { verified == observed }
                                val unchanged = syncPrefs.getString("account", null) == linked &&
                                    syncPrefs.getString("local", null) == local &&
                                    syncPrefs.getBoolean("off", false) == disabled
                                if (selected != null && unchanged) {
                                    syncPrefs.edit().remove("off").putString("account", selected).apply {
                                        putString("local", observed?.local)
                                        if (linked != selected) remove("pending")
                                    }.apply()
                                }
                                settings(previous)
                                notice = if (selected != null && unchanged) ""
                                    else "MySync account changed. Try again."
                            }
                        }
                    } else {
                        syncPrefs.edit().clear().putBoolean("off", true).apply()
                        sessionAccount = null
                        settings(previous)
                        notice = ""
                    }
                }
            }
        }
    }

    private fun syncChange() {
        sessionAccount?.let { exchange(it, newDemand = true) }
    }

    private fun afterChange(rows: List<LoginRow>, account: String? = sessionAccount, reopen: Boolean = false) {
        currentRows = rows
        localCategories(if (reopen) savedSection(listPrefs.getString("section", "")) else "")
        if (reopen) scheduleImages()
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
        when (syncAdmission(link, account, busy || categoryLoading || pendingTrash.inFlight, syncing)) {
            SyncAdmission.IGNORE -> return
            SyncAdmission.DEFER -> { recordSyncPending(account); return }
            SyncAdmission.START -> Unit
        }
        val token = epoch
        val visit = checkNotNull(syncVisit.ready())
        timer.removeCallbacks(retrySync)
        syncing = true
        val demand = syncPrefs.ensureDemand()
        worker.execute {
            if (token != epoch) return@execute
            // Recheck persisted ownership before touching the provider. A
            // settings disconnect may race with queued (not yet admitted) work.
            val admitted = syncVisit.permits(visit) && !syncPrefs.getBoolean("off", false) &&
                syncPrefs.getString("account", null) == account
            val merged = if (admitted) runCatching { session.exchangeUpdate(account) }.getOrNull() else null
            timer.post {
                if (token != epoch) return@post
                syncing = false
                if (merged != null) {
                    // An already-admitted transaction may have committed
                    // locally even if sync was disconnected in the meantime.
                    val changed = merged.rows != currentRows
                    if (changed) currentRows = merged.rows
                    if (merged.refresh) updateList?.invoke(currentRows)
                    else if (changed) repaintList?.invoke() ?: updateList?.invoke(currentRows)
                    if (syncLink().permits(account)) {
                        syncPrefs.completeDemand(demand)
                        retryMs = 5000L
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
                        if (syncWakeReady()) {
                            timer.postDelayed(retrySync, retryMs)
                            retryMs = (retryMs * 2).coerceAtMost(60000L)
                        }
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

    private fun popup(anchor: View, items: List<NativeMenuAction<Int>>) {
        if (!anchor.isAttachedToWindow || !anchor.isShown || busy) return
        val icons = object : NativeMenuIcons<Int> {
            override val check = R.drawable.mypass_login
            override fun create(context: Context, icon: Int, color: Int) =
                ImageView(context).also { bind(it, icon, color) }
            override fun bind(view: View, icon: Int, color: Int) {
                val glyph = if (icon == 0) mark(MaterialRoundedIcon.Check) else requireNotNull(getDrawable(icon))
                (view as ImageView).setImageDrawable(glyph.mutate().apply { setTint(color) })
            }
        }
        lateinit var menu: NativePopupMenu<Int>
        menu = NativePopupMenu(anchor, density, appearance.typography, fonts, colors,
            NativeVerticalScrollState(), requireNotNull(motion.coroutineContext[MonotonicFrameClock]),
            motion, icons, appearance.modals.anchoredPanel,
            onDismissRequest = { menu.expanded(false) },
            onTerminal = { controls.remove(menu); menu.close() })
        menu.bindActions(items.map { item -> item.copy(onClick = {
            if (menu.acceptAction()) {
                // Android releases menu focus asynchronously. Wait for the
                // Activity before starting a picker or a sensitive operation.
                val select = {
                    if (anchor.isAttachedToWindow && anchor.isShown && foreground && !busy) item.onClick()
                }
                if (hasWindowFocus()) select() else if (foreground) afterMenu = select
            }
        }) })
        controls.add(menu)
        menu.show()
    }

    private fun addMenu(bar: LinearLayout, label: String, open: (View) -> Unit) {
        lateinit var anchor: View
        anchor = icon(bar, label, MaterialRoundedIcon.Add) { open(anchor) }
    }

    private fun searchField(bar: LinearLayout?, actions: LinearLayout, hint: String, initial: String): EditText {
        lateinit var toggle: () -> Unit
        val row = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        val editor = field(hint, initial, row = row)
        editor.imeOptions = editor.imeOptions or EditorInfo.IME_ACTION_SEARCH
        val (title, find) = if (bar == null) vaultBar(row) { toggle() } else {
            val heading = bar.getChildAt(1)
            bar.addView(row, 2, LinearLayout.LayoutParams(0, -2, 1f))
            icon(actions, hint, MaterialRoundedIcon.Search) { toggle() }
            heading to actions
        }
        fun visible(show: Boolean) {
            title.visibility = if (show) View.GONE else View.VISIBLE
            find.visibility = title.visibility
            row.visibility = if (show) View.VISIBLE else View.GONE
        }
        visible(initial.isNotEmpty())
        val previous = back
        toggle = {
            if (row.visibility == View.VISIBLE) {
                editor.clearFocus()
                window.insetsController?.hide(WindowInsets.Type.ime())
                visible(false)
                editor.hint = hint
                editor.text.clear()
            } else {
                visible(true)
                editor.requestFocus()
                window.insetsController?.show(WindowInsets.Type.ime())
            }
        }
        back = { if (row.visibility == View.VISIBLE) toggle() else previous?.invoke() }
        icon(row, "Close search", MaterialRoundedIcon.Close, run = toggle)
        return editor
    }

    private fun vaultBar(row: LinearLayout, search: () -> Unit): Pair<View, View> {
        fun tool(name: String, glyph: android.graphics.drawable.Drawable, run: () -> Unit) =
            NativeMaterialButtonView(this, appearance.buttons.raisedIcon, density, fonts) {
                if (!busy) { hide(); run() }
            }.apply {
                bind("", true, colors.buttonPalette)
                setLeadingIcon(glyph.mutate())
                contentDescription = name
                tooltipText = name
                filterTouchesWhenObscured = true
                controls.add(this)
            }
        val lock = tool("Lock", requireNotNull(getDrawable(R.drawable.mypass_lock))) { lockNow() }
        val change = tool("Change vault", mark(MaterialRoundedIcon.Folder)) {
            screen(previous = { localCategories() })
            heading("Vaults") { localCategories() }
            val vaults = form()
            navigationRow(vaults, "Personal", R.drawable.mypass_folder) { localCategories() }
            navigationRow(vaults, "Settings", R.drawable.mypass_key) { settings { localCategories() } }
        }
        val start = NativeMergedActionLayout(this, listOf(lock, change), colors)
        val end = NativeMergedActionLayout(this, listOfNotNull(
            tool("Search vault", mark(MaterialRoundedIcon.Search), search),
            tool("Password generator", mark(MaterialRoundedIcon.Shuffle)) { generator() }
        ), colors)
        val title = ImageView(this).apply {
            setImageResource(R.mipmap.mypass)
            contentDescription = "MyPass"
            isAccessibilityHeading = true
            scaleType = ImageView.ScaleType.FIT_CENTER
        }
        // Shared merged actions round each touch target before summing their widths.
        val target = toolbarTarget(density.density)
        val editorParams = LinearLayout.LayoutParams(0, -2, 1f)
        val leading = object : LinearLayout(this@MainActivity) {
            override fun onMeasure(w: Int, h: Int) {
                // Keep Lock reachable even when search needs its own row.
                val stack = row.visibility == VISIBLE && stackToolbar(MeasureSpec.getSize(w), target * 2, target * 2)
                orientation = if (stack) VERTICAL else HORIZONTAL
                editorParams.width = if (stack) -1 else 0
                editorParams.weight = if (stack) 0f else 1f
                super.onMeasure(w, h)
            }
        }.apply {
            gravity = Gravity.CENTER_VERTICAL
            addView(start, target * 2, -2)
            addView(title, LinearLayout.LayoutParams(0, dp(40), 1f))
            addView(row, editorParams)
        }
        val tools = ToolbarLayout(leading, end, target * 3).apply {
            setPaddingRelative(dp(8), 0, dp(8), 0)
        }
        val header = FrameLayout(this).apply {
            addView(ReverbTopBarLayout(this@MainActivity, density.density, colors), -1, -1)
            minimumHeight = dp(58)
            addView(tools, FrameLayout.LayoutParams(-1, -2, Gravity.CENTER_VERTICAL))
        }
        page.addView(header, LinearLayout.LayoutParams(-1, -2).apply {
            setMargins(-dp(14), -dp(8), -dp(14), dp(8))
        })
        return title to end
    }

    private fun createAction(list: ListView, name: String, add: (View) -> Unit): View {
        val recipe = appearance.buttons.filled.copy(surface = appearance.buttons.largeRaisedIcon.surface)
        lateinit var button: NativeMaterialButtonView
        button = NativeMaterialButtonView(this, recipe, density, fonts) {
            if (!busy) { hide(); add(button) }
        }.apply {
            bind("", true, colors.buttonPalette)
            setLeadingIcon(mark(MaterialRoundedIcon.Add))
            contentDescription = name
            tooltipText = name
            filterTouchesWhenObscured = true
        }
        controls.add(button)
        val floating = NativeFloatingActionRecipe.Default
        root.addView(button, 1, floating.layoutParams(this))
        ((status.parent as View).layoutParams as FrameLayout.LayoutParams).bottomMargin = dp(84)
        list.clipToPadding = false
        controls.add(floating.bindScrollClearance(button, list))
        return button
    }

    private fun heading(name: String, previous: () -> Unit) = LinearLayout(this).apply {
        gravity = Gravity.CENTER_VERTICAL
        val frame = (page.parent as? ScrollView)?.parent as? LinearLayout
        if (frame == null) page.addView(this, -1, -2) else {
            setPaddingRelative(dp(14), dp(8), dp(14), 0)
            frame.addView(this, 0, LinearLayout.LayoutParams(-1, -2))
        }
        icon(this, "Back", MaterialRoundedIcon.ArrowBack, run = previous)
        label(name, TITLE_LARGE, this).setTextLayout(maxLines = 1, overflow = TextOverflow.Ellipsis)
    }

    private inner class VaultRow : LinearLayout(this@MainActivity) {
        private val item = LinearLayout(context)
        private val marker = FrameLayout(context)
        private val favicon = ImageView(context).apply {
            visibility = GONE
            background = android.graphics.drawable.ColorDrawable(colors.surface)
        }
        private val title = design.paragraph(context, "", TITLE_MEDIUM)
        private val subtitle = ParagraphView(context, appearance.typography[BODY_MEDIUM], density, fonts, colors.muted)
        private var initial = ""
        private var inline: LiveCode? = null

        fun code(entry: Entry?) {
            if (entry == null) {
                inline?.let { removeView(it) }
                inline = null
            } else {
                val strip = inline ?: LiveCode(true).also { addView(it, -2, -2); inline = it }
                strip.bind(entry.id, entry.imported)
            }
        }

        init {
            gravity = Gravity.CENTER_VERTICAL
            item.gravity = Gravity.CENTER_VERTICAL
            item.minimumHeight = dp(56)
            item.setPaddingRelative(dp(12), dp(8), dp(4), dp(8))
            item.filterTouchesWhenObscured = true
            // The clickable row owns the label and selected state. Keep inline actions separate.
            item.isScreenReaderFocusable = true
            marker.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS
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
        }

        fun bind(name: String, summary: String, origin: String = "", checked: Boolean = false,
                 select: (() -> Unit)? = null, open: () -> Unit) {
            title.setText(name)
            subtitle.setText(summary)
            subtitle.visibility = if (summary.isBlank()) GONE else VISIBLE
            val letter = if (checked) "✓" else name.trim().take(1).uppercase().ifEmpty { "?" }
            if (initial != letter) {
                initial = letter
                marker.removeAllViews()
                NativeDetailCardMarker(context, appearance.typography[TITLE_MEDIUM], density, fonts,
                    appearance.detailCards, markerText = letter).also {
                    it.bind(colors)
                    marker.addView(it.view, -1, -1)
                }
                marker.addView(favicon, -1, -1)
            }
            if (!checked && origin.isNotBlank()) Favicon.bind(favicon, origin)
            else Favicon.clear(favicon)
            item.isSelected = checked
            item.setOnLongClickListener(if (select == null) null else View.OnLongClickListener {
                if (!busy) select()
                true
            })
            item.isLongClickable = select != null
            item.contentDescription = listOf(name, summary).filter{it.isNotBlank()}.joinToString(", ")
            item.setOnClickListener { if (!busy) open() }
        }
    }

    private fun detailPanel(title: String): NativeGroupLayout {
        section(title)
        return form()
    }

    private fun detailField(panel: NativeGroupLayout, name: String, text: String? = null,
                            read: (((CharArray) -> Unit) -> Unit)? = null) {
        val line = fieldRow(panel)
        val stack = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPaddingRelative(dp(16), dp(10), dp(4), dp(10))
            addView(ParagraphView(context, appearance.typography[LABEL_LARGE], density, fonts, colors.muted).apply {
                setText(name)
                setPadding(0, 0, 0, dp(3))
            }, -1, -2)
        }
        line.addView(stack, LinearLayout.LayoutParams(0, -2, 1f))
        if (text != null) {
            stack.addView(design.paragraph(this, text, BODY_LARGE), -1, -2)
            icon(line, "Copy $name", MaterialRoundedIcon.ContentCopy) {
                if (hasWindowFocus()) {
                    val chars = text.toCharArray()
                    try { copySecret(chars) } finally { chars.fill('\u0000') }
                }
            }
            return
        }
        val request = requireNotNull(read)
        val value = appearance.compactField.createField(this, colors).apply {
            hint = "••••••••"
            isSaveEnabled = false
            keyListener = null
            isFocusable = false
            isLongClickable = false
            isCursorVisible = false
            isSingleLine = false
            background = null
            setPadding(0, 0, 0, 0)
            minimumHeight = 0
            minHeight = 0
        }
        stack.addView(value, -1, -2)
        val subject = if (name == "Password") "password" else name
        eye(line, subject) { shown ->
            request { chars ->
                value.setText(chars, 0, chars.size)
                shown { value.text.clear() }
            }
        }
        icon(line, "Copy $subject", MaterialRoundedIcon.ContentCopy) { request { copySecret(it) } }
    }

    private fun detail(row: LoginRow, previous: () -> Unit) {
        screen(previous = previous)
        val owner = localOwner()
        val bar = heading(loginDisplay(row.origin, row.user), previous)
        val active = !row.deleted && !row.conflict
        if (active) {
            archiveAction(bar, row.id, previous)
            icon(bar, "Edit login", MaterialRoundedIcon.Edit) { edit(row) { detail(row, previous) } }
            icon(bar, "Move to Trash", MaterialRoundedIcon.Delete) {
                trashSelected(listOf(row.id), previous)
            }
        }
        if (row.user.isNotEmpty() || active) {
            val panel = detailPanel("Login details")
            if (row.user.isNotEmpty()) detailField(panel, "Username", row.user)
            if (active) detailField(panel, "Password") { use ->
                runTask("Unlock to retry.", job = { session.reveal(row) }) { chars ->
                    try { if (hasWindowFocus()) use(chars) } finally { chars.fill('\u0000') }
                }
            }
        }
        if (active && row.hasTotp) liveVerification(row.id)
        if (row.origin.isNotEmpty()) detailField(detailPanel("Websites"), "Website", row.origin)
        if (active && row.hasNotes) displayLocal(owner, sensitive = true, job = { session.loginNotes(row) }) { chars ->
            try { detailField(detailPanel("Additional information"), "Notes", String(chars)) }
            finally { chars.fill('\u0000') }
        }
        when {
            row.conflict -> label("Conflicting versions. Editing is disabled.")
            row.deleted -> icon(bar, "Restore", MaterialRoundedIcon.Undo) {
                runTask("Unlock to check Restore.", job = { session.restore(row) }) { currentRows = it; previous(); syncChange() }
            }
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
                is VerificationCode -> discarded.clear()
                is LocalEditFields -> discarded.clear()
                else -> Unit
            }
        }
    }

    private fun localOwner()=Any().also {localScreenOwner=it}
    private fun localFocused(owner:Any):Boolean = localScreenOwner===owner && unlocked && session.active() &&
        foreground && hasWindowFocus() && !isFinishing && !isDestroyed

    private fun <T> displayLocal(owner: Any, sensitive: Boolean = false, job: () -> T, done: (T) -> Unit) =
        runLocalTask(owner, sensitive = sensitive, display = true, job = job, done = done)

    /** A prior view may never publish details or refresh a replacement view;
     * the ordinary session epoch also still fences every actual worker. */
    private fun <T> runLocalTask(owner:Any,error:String="Unlock to retry.",secret:CharArray?=null,
                                 sensitive:Boolean=false,restartPages:Boolean=true,display:Boolean=false,job:()->T,done:(T)->Unit):Unit {
        if(localScreenOwner!==owner || !unlocked || !session.active() || (sensitive&&!localFocused(owner))) {
            secret?.fill('\u0000');return
        }
        val gate=if(display)displayDisclosure else localDisclosure
        val ticket=if(sensitive)gate.begin() else null
        try {
            runTask<LocalTaskResult<T>>(error,secret,displayOwner=if(display)owner else null,job={
                if(ticket!=null&&!gate.permits(ticket)) LocalTaskResult.Retired
                else try {LocalTaskResult.Value(job())}
                catch(e:StaleLocalRows){LocalTaskResult.Stale(e)}
                catch(e:LocalPageChanged){LocalTaskResult.PageChanged(e)}
            }) { result ->
                val admitted=ticket==null || (gate.claim(ticket)&&localFocused(owner))
                if(!admitted || localScreenOwner!==owner || !unlocked || !session.active()) {
                    result.clear();return@runTask
                }
                when(result) {
                    is LocalTaskResult.Value -> done(result.value)
                    is LocalTaskResult.Stale -> {
                        val stale=result.failure
                        localCategories(if (stale.trash) "Trash" else stale.kind.plural)
                        notice="Entry changed. Open it again."
                    }
                    is LocalTaskResult.PageChanged -> {
                        val changed=result.failure
                        // Never retry a possibly committed mutation. Restart
                        // only the metadata list once, using the current owner.
                        if(restartPages) runLocalTask(owner,restartPages=false,
                            job={session.localItems(changed.kind,changed.trash)}) {
                            localCategories(if (changed.trash) "Trash" else changed.kind.plural)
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
            if(ticket!=null)gate.claim(ticket)
            throw e
        }
    }

    private val archive by lazy { getSharedPreferences("personal-archive", MODE_PRIVATE) }
    private var archivedIds: Set<String> = emptySet()
    private var olderTrashIds: Set<String>? = emptySet()
    private fun archived(id: String) = id.take(32).let { it in archivedIds || archive.contains(it) }
    private fun archiveAction(bar: LinearLayout, id: String, previous: () -> Unit) {
        val stored = archived(id)
        icon(bar, if (stored) "Unarchive" else "Archive", if (stored) MaterialRoundedIcon.Undo else null, R.drawable.mypass_archive) {
            val key = id.take(32)
            runTask("Unlock to retry.", job = { runCatching { session.archived(id, !stored) } }) { result ->
                if (!session.active()) lockNow()
                else if (result.isFailure || (key in result.getOrThrow()) == stored) notice = "Entry changed. Open it again."
                else {
                    archivedIds = result.getOrThrow()
                    archive.edit().remove(key).apply()
                    previous()
                    syncChange()
                    notice = if (stored) "Returned to vault" else "Archived"
                }
            }
        }
    }

    private fun shareDuplicates(groups: List<List<String>>, entries: List<Entry>) {
        if (!foreground || !unlocked) return
        val visible = entries.filterNot { it.deleted }.associateBy { it.id }
        val shared = groups.mapNotNull { ids ->
            val matches = ids.distinct().mapNotNull { visible[it]?.metadata }
            val first = matches.firstOrNull() ?: return@mapNotNull null
            if (matches.size < 2 || first.site.isEmpty()) return@mapNotNull null
            DuplicateReview.Group(first.site, first.user, matches.size)
        }
        DuplicateReview.publish(shared)
        notice = if (shared.isEmpty()) "No groups to share" else "Shared for 2 minutes or until you leave this screen"
    }

    private sealed interface SearchRow
    private class Group(val key: String, val title: String, val count: Int, val folded: Boolean) : SearchRow
    private class Entry(val id: String, name: String, val type: String, val deleted: Boolean,
                        user: String = "", val origin: String = "", val hasFiles: Boolean = false, val hasTotp: Boolean = false,
                        val conflict: Boolean = false, val imported: Boolean = false, val open: () -> Unit) : SearchRow {
        val metadata = VaultSearch(name, user, origin, login = type == "Logins")
        fun sameAs(other: Entry) = id == other.id && deleted == other.deleted && conflict == other.conflict &&
            hasFiles == other.hasFiles && hasTotp == other.hasTotp && type == other.type && imported == other.imported &&
            metadata.name == other.metadata.name && metadata.user == other.metadata.user && origin == other.origin
    }

    private val pendingTrash = PendingTrash()
    private var repaintList: (() -> Unit)? = null

    private fun trashSelected(ids: List<String>, previous: (() -> Unit)? = null) {
        if (!unlocked || !foreground || !hasWindowFocus()) return
        if (!pendingTrash.begin(ids)) {
            notice = if (ids.size > 4096) "Select up to 4,096 items." else "Refresh your selection."
            return
        }
        val token = epoch
        repaintList?.invoke()
        val selected = ids.toHashSet()
        val nativeLogin = currentRows.any { it.id in selected }
        sessionAccount?.let(::recordSyncPending)
        worker.execute {
            if (token != epoch) return@execute
            val changed = runCatching { session.trashBatch(ids) }.getOrDefault(false)
            val rows = if (changed && nativeLogin) runCatching { session.logins() }.getOrNull() else null
            timer.post {
                if (token != epoch) return@post
                pendingTrash.complete(ids, changed)
                if (!session.active()) { lockNow(); return@post }
                if (rows != null) currentRows = rows
                if (changed) syncChange() else {
                    repaintList?.invoke()
                    if (syncPrefs.getBoolean("pending", false)) wakeOwnSync()
                }
                notice = if (changed) "Moved ${ids.size} to Trash" else "Could not move items to Trash. List restored."
            }
        }
        // Enqueue the mutation first. A detail screen's return load must see
        // its result, and the original folder is already filtered optimistically.
        previous?.invoke()
    }

    private fun localCategories(folder: String = "", initial: String = "") =
        localCategories(folder, initial, SearchBy.ALL)

    private fun localCategories(folder: String, initial: String, initialScope: SearchBy,
                                position: VaultPosition? = null, returnTo: (() -> Unit)? = null,
                                initialGroup: SearchBy = SearchBy.ALL, folds: VaultFolds = VaultFolds(),
                                suggested: AuthenticatorTransfer.Account? = null) {
        if (unlocked && (folder.isEmpty() || folder in sections)) listPrefs.edit().putString("section", folder).apply()
        val attaching = folder == "Attach to note"
        val linking = folder == "Choose login"
        val review = folder == "Duplicates"
        val sources = CategoryScope(folder)
        val home = returnTo ?: { localCategories() }
        var restore = position
        lateinit var previous: () -> Unit
        lateinit var remember: () -> Unit
        screen(list = true, previous = if (folder.isEmpty()) ({ moveTaskToBack(true); Unit }) else home)
        val owner = localOwner()
        val actions = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        val toolbar = if (folder.isEmpty()) null else LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            icon(this, "Back", MaterialRoundedIcon.ArrowBack, run = home)
            label(folder, TITLE_LARGE, this).setTextLayout(maxLines = 1, overflow = TextOverflow.Ellipsis)
            val titleRoom = (96 * resources.displayMetrics.scaledDensity).toInt()
            page.addView(ToolbarLayout(this, actions, toolbarTarget(density.density) + titleRoom), -1, -2)
        }
        var scope = initialScope
        var grouping = initialGroup
        lateinit var render: () -> Unit
        val search = searchField(toolbar, actions, if (folder.isEmpty()) "Search vault" else "Search " + folder.lowercase(), initial)
        val normalBar = page.getChildAt(0)
        if (toolbar != null) {
            val bar = actions
            if (folder in listOf("All items", "Logins", "Archive", "Trash", "Authenticator")) {
                lateinit var anchor: View
                anchor = icon(bar, "Group by", MaterialRoundedIcon.FormatListBulleted) {
                    popup(anchor, SearchBy.entries.map { by ->
                        val glyph = when (by) {
                            SearchBy.ALL -> R.drawable.mypass_folder
                            SearchBy.USER -> R.drawable.mypass_identity
                            else -> R.drawable.mypass_login
                        }
                        NativeMenuAction(if (by == SearchBy.ALL) "No grouping" else by.label,
                            if (grouping == by) 0 else glyph) {
                            grouping = by
                            render()
                        }
                    })
                }
            }
            if (folder == "Logins") {
                icon(bar, "Review duplicates", MaterialRoundedIcon.ContentCopy) {
                    remember()
                    localCategories("Duplicates", "", SearchBy.ALL, returnTo = previous)
                }
            }
            LocalKind.entries.find { it.plural == folder }?.let { kind ->
                icon(bar, "Add item", MaterialRoundedIcon.Add) { editLocalItem(kind, null, null) { localCategories(folder) } }
            }
            if (folder == "Secure notes") icon(bar, "Add note", MaterialRoundedIcon.Add) { noteEditor(NoteKind.Note, null, null) }
            if (folder == "Authenticator") addMenu(bar, "Add authenticator") { remember(); authenticatorMenu(it, previous) }
            if (folder == "Files") icon(bar, "Attach file", MaterialRoundedIcon.Add) {
                remember()
                localCategories("Attach to note", "", SearchBy.ALL, returnTo = previous)
            }
            if (attaching) icon(bar, "Add note", MaterialRoundedIcon.Add) { noteEditor(NoteKind.Note, null, null) }
            if (folder == "Barcodes") addMenu(bar, "Add barcode") { remember(); barcodeMenu(it, owner, previous) }
        }
        val menu = sections + listOf("Password generator", "Settings")
        val symbols = listOf(0, R.drawable.mypass_login, R.drawable.mypass_note, R.drawable.mypass_card,
            R.drawable.mypass_identity, R.drawable.mypass_clock, 0, R.drawable.mypass_barcode, R.drawable.mypass_archive)
        val tools = mapOf("All items" to MaterialRoundedIcon.FormatListBulleted, "Files" to MaterialRoundedIcon.Folder,
            "Trash" to MaterialRoundedIcon.Delete,
            "Password generator" to MaterialRoundedIcon.Shuffle, "Settings" to MaterialRoundedIcon.Settings)
        var entries = emptyList<Entry>()
        var shown = emptyList<SearchRow>()
        var counts = emptyMap<String, Int>()
        var categories = folder.isEmpty() && initial.isEmpty() && scope == SearchBy.ALL && grouping == SearchBy.ALL
        var duplicateIds = emptyList<List<String>>()
        var duplicates = emptyList<List<Entry>>()
        if (review) {
            label("Same site, username and password. Paths may differ. Long-press to select copies.")
            icon(actions, "Clean up duplicate logins", MaterialRoundedIcon.CheckCircle) {
                screen(previous = previous)
                val taskOwner = localOwner()
                heading("Clean up duplicate logins", previous)
                label("Check the whole vault, including Trash. Filters do not limit cleanup. Move redundant copies to Trash, restore copies with extra details and keep conflicts for review.")
                primaryAction("Clean up") {
                    runLocalTask(taskOwner, "Could not clean up logins.", job = {
                        session.cleanupDuplicates() to session.logins()
                    }) { (result, rows) ->
                        currentRows = rows
                        previous()
                        if (result == null) notice = "Review the updated list."
                        else {
                            if (result.moved + result.restored > 0) syncChange()
                            notice = "${result.moved} trashed, ${result.restored} restored, ${result.ambiguous} groups need review."
                        }
                    }
                }
            }
            icon(actions, "Share with Control", MaterialRoundedIcon.Share) {
                if (duplicates.isEmpty()) notice = "No groups to share."
                else if (localFocused(owner)) shareDuplicates(duplicates.map { group -> group.map { it.id } }, duplicates.flatten())
            }
            label("Share sends domains, usernames and copy counts to Control for up to 2 minutes.")
        }
        fun navigate(name: String) {
            when (name) {
                "Password generator" -> generator()
                "Settings" -> settings(home)
                else -> localCategories(name)
            }
        }
        val selection = TrashSelection()
        var selectable = emptyList<Entry>()
        var confirming = false
        val selectionLead = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        val selectionActions = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        val selectionBar = ToolbarLayout(selectionLead, selectionActions,
            toolbarTarget(density.density) + (96 * resources.displayMetrics.scaledDensity).toInt()).apply {
            visibility = View.GONE
            page.addView(this, 0, LinearLayout.LayoutParams(-1, -2))
        }
        fun selectionState() {
            val selecting = selection.count > 0
            if (selecting && normalBar.visibility == View.VISIBLE) {
                search.clearFocus()
                window.insetsController?.hide(WindowInsets.Type.ime())
            }
            normalBar.visibility = if (selecting) View.GONE else View.VISIBLE
            selectionBar.visibility = if (selecting) View.VISIBLE else View.GONE
            if (selection.count == 0) { confirming = false; return }
            selectionLead.removeAllViews()
            selectionActions.removeAllViews()
            icon(selectionLead, "Cancel selection", MaterialRoundedIcon.Close) { selection.clear(); render() }
            if (confirming) {
                label(if (folder == "Trash") "Restore ${selection.count} items?" else "Move ${selection.count} to Trash?", BODY_MEDIUM, selectionLead)
                icon(selectionActions, if (folder == "Trash") "Confirm restore" else "Confirm move to Trash", MaterialRoundedIcon.Check) {
                    if (localFocused(owner)) {
                        val ids = selectable.filter { it.id in selection }.map { it.id }
                        if (ids.size <= 4096) selection.clear()
                        if (folder != "Trash") trashSelected(ids)
                        else if (ids.size > 4096) notice = "Select up to 4,096 items."
                        else {
                            remember()
                            runLocalTask(owner, "Restore failed.", job = {
                                if (session.trashBatch(ids, true)) session.logins() else null
                            }) { rows ->
                                if (rows != null) { currentRows = rows; syncChange() }
                                previous()
                                notice = if (rows == null) "Refresh your selection." else "Restored ${ids.size} items."
                            }
                        }
                    }
                }
            } else {
                label("${selection.count} selected", BODY_MEDIUM, selectionLead)
                if (!review) icon(selectionActions, "Select all visible items", MaterialRoundedIcon.SelectAll) {
                    selection.selectAll(selectable.map { it.id })
                    render()
                }
                icon(selectionActions, if (folder == "Trash") "Restore selected" else "Move selected to Trash",
                    if (folder == "Trash") MaterialRoundedIcon.Undo else MaterialRoundedIcon.Delete) {
                    confirming = true
                    selectionState()
                }
            }
        }
        val leaveSearch = back
        back = {
            if (selection.count > 0) { selection.clear(); render() }
            else leaveSearch?.invoke()
        }
        fun canSelect(entry: Entry) = !attaching && !linking && entry.deleted == (folder == "Trash") && !entry.conflict && entry.id !in pendingTrash
        fun toggle(entry: Entry) {
            if (localScreenOwner !== owner || !canSelect(entry)) return
            confirming = false
            selection.toggle(entry.id)
            render()
        }
        val adapter = object : BaseAdapter() {
            override fun getCount() = if (categories) menu.size else shown.size
            override fun getItem(position: Int): Any = if (categories) menu[position] else shown[position]
            override fun getItemId(position: Int) = position.toLong()
            override fun getViewTypeCount() = 3
            override fun getItemViewType(position: Int) = if (categories) 0 else if (shown[position] is Group) 2 else 1
            override fun getView(position: Int, recycled: View?, parent: ViewGroup): View {
                if (!categories) {
                    val entry = shown[position]
                    if (entry is Group) return (recycled as? ParagraphView ?: design.paragraph(this@MainActivity, "", LABEL_LARGE)).apply {
                        setPaddingRelative(dp(12), dp(12), dp(12), dp(8))
                        minimumHeight = dp(48)
                        isAccessibilityHeading = true
                        filterTouchesWhenObscured = true
                        stateDescription = if (entry.folded) "Collapsed" else "Expanded"
                        contentDescription = "${entry.title}, ${entry.count} items"
                        val chevron = if (!entry.folded) "⌄" else if (layoutDirection == View.LAYOUT_DIRECTION_RTL) "‹" else "›"
                        setText("$chevron   ${entry.title}  ·  ${entry.count}")
                        setOnClickListener {
                            if (localScreenOwner === owner) {
                                folds.toggle(entry.key)
                                render()
                            }
                        }
                    }
                    entry as Entry
                    val meta = entry.metadata
                    val summary = if (entry.type == "Logins") meta.user.takeUnless { it == meta.label }.orEmpty().ifBlank { "Login" }
                    else loginIdentitySummary(meta.user, meta.site, grouping == SearchBy.USER).ifBlank { entry.type }
                    val select: (() -> Unit)? = if (canSelect(entry)) ({ toggle(entry) }) else null
                    return (recycled as? VaultRow ?: VaultRow()).apply {
                        if (folder == "Authenticator") code(entry.takeIf { !it.conflict && selection.count == 0 })
                        bind(meta.label, summary, if (entry.type == "Barcodes") Loyalty.brand(meta.name).orEmpty() else entry.origin, entry.id in selection, select) {
                            if (entry.id !in pendingTrash && localScreenOwner === owner) {
                                if (attaching) pickFile(NoteFilesView(owner, entry.id, FrameLayout(this@MainActivity), true), null)
                                else if (selection.count == 0) { remember(); entry.open() } else select?.invoke()
                            }
                        }
                    }
                }
                val name = menu[position]
                return LinearLayout(this@MainActivity).apply {
                    gravity = Gravity.CENTER_VERTICAL
                    minimumHeight = dp(52)
                    setPaddingRelative(dp(14), 0, dp(14), 0)
                    filterTouchesWhenObscured = true
                    val glyph = tools[name]?.let { mark(it) }
                        ?: requireNotNull(getDrawable(symbols[position])).mutate().apply { setTint(colors.muted) }
                    addView(ImageView(context).apply { setImageDrawable(glyph) }, dp(22), dp(22))
                    label(name, BODY_LARGE, this).setPaddingRelative(dp(16), 0, 0, 0)
                    val count = counts[name]?.toString().orEmpty()
                    addView(ParagraphView(context, appearance.typography[BODY_MEDIUM], density, fonts, colors.muted).apply {
                        setText(count + "    ›")
                    }, -2, -2)
                    contentDescription = "$name $count"
                    setOnClickListener { if (!busy) navigate(name) }
                }
            }
        }
        val list = ListView(this).apply {
            nativePanel(colors)
            filterTouchesWhenObscured = true
            setEdgeEffectColor(colors.primary)
            divider = null
            this.adapter = adapter
        }
        page.addView(list, LinearLayout.LayoutParams(-1, 0, 1f))
        val create = if (folder.isEmpty() || folder == "Logins" || folder == "All items") {
            createAction(list, if (folder == "Logins") "New login" else "New item") { anchor ->
                if (localFocused(owner) && selection.count == 0) {
                    remember()
                    if (folder == "Logins") edit(null, previous)
                    else popup(anchor, listOf(
                        NativeMenuAction("Login", R.drawable.mypass_login) { edit(null, previous) },
                        NativeMenuAction("Secure note", R.drawable.mypass_note) { noteEditor(NoteKind.Note, null, null) },
                        NativeMenuAction("Card", R.drawable.mypass_card) { editLocalItem(LocalKind.Card, null, null, previous) },
                        NativeMenuAction("Identity", R.drawable.mypass_identity) { editLocalItem(LocalKind.Identity, null, null, previous) },
                        NativeMenuAction("Authenticator", R.drawable.mypass_clock) { authenticatorMenu(anchor, previous) },
                        NativeMenuAction("File", R.drawable.mypass_folder) { localCategories("Attach to note", "", SearchBy.ALL, returnTo = previous) },
                        NativeMenuAction("Barcode", R.drawable.mypass_barcode) { barcodeMenu(anchor, owner, previous) }
                    ))
                }
            }
        } else null
        var loadedOnce = false
        var empty: ScrollView? = null
        var emptyTitle: String? = null
        fun showEmpty(title: String?, searching: Boolean) {
            if (title == emptyTitle) return
            emptyTitle = title
            empty?.let { page.removeView(it) }
            empty = null
            list.visibility = if (title == null) View.VISIBLE else View.GONE
            if (title == null) return
            val glyph = when {
                searching -> MaterialRoundedIcon.Search
                review -> MaterialRoundedIcon.CheckCircle
                else -> tools[folder] ?: MaterialRoundedIcon.Folder
            }
            val body = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                addView(NativeDecorativeIconView(this@MainActivity, mark(glyph), colors.muted), dp(40), dp(40))
                addView(design.paragraph(this@MainActivity, title, TITLE_MEDIUM).apply {
                    isAccessibilityHeading = true
                    accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
                }, LinearLayout.LayoutParams(-2, -2).apply { topMargin = dp(NativeScreenSpacing.CONTROL_GAP_DP) })
            }
            empty = ScrollView(this).apply {
                isFillViewport = true
                addView(body)
                page.addView(this, LinearLayout.LayoutParams(-1, 0, 1f))
            }
        }
        fun keyAt(index: Int) = when (val row = shown.getOrNull(index)) {
            is Entry -> row.id.take(32)
            is Group -> "header:" + row.key
            null -> null
        }
        remember = {
            if (!categories && list.childCount > 0) {
                val first = list.firstVisiblePosition
                restore = VaultPosition(first, list.getChildAt(0).top,
                    (first..list.lastVisiblePosition).mapNotNull(::keyAt))
            }
        }
        render = {
            val query = search.text.toString().trim()
            val searchText = SearchText(query, listPrefs.getBoolean("fuzzySearch", true))
            categories = folder.isEmpty() && query.isEmpty() && scope == SearchBy.ALL && grouping == SearchBy.ALL
            val matches: List<Entry> = if (review) {
                val active = entries.filter { it.type == "Logins" && !it.deleted && !archived(it.id) && !it.conflict }
                duplicates = reviewGroups(duplicateIds, active.associateBy { it.id }) { it.metadata.rank(SearchBy.ALL, searchText) < 4 }
                emptyList() // The review branch renders groups directly.
            } else if (categories) emptyList() else {
                val ranks = Array(4) { ArrayList<Entry>() }
                entries.forEach { item ->
                    val included = when (folder) {
                    "All items" -> !item.deleted && !archived(item.id)
                    "Choose login" -> !item.deleted && !item.conflict && !archived(item.id) && item.type == "Logins"
                    "Attach to note" -> !item.deleted && !item.conflict && !archived(item.id) && item.type == "Secure notes"
                    "Archive" -> !item.deleted && archived(item.id)
                    "Trash" -> item.deleted
                    "Authenticator" -> (item.hasTotp || item.type == folder) && !item.deleted && !archived(item.id)
                    "Files" -> item.hasFiles && !item.deleted && !archived(item.id)
                    else -> !item.deleted && !archived(item.id) && (folder.isEmpty() || item.type == folder)
                    }
                    if (included) {
                        val rank = if (searchText.isEmpty) { if (scope == SearchBy.ALL || item.metadata.group(scope).isNotBlank()) 0 else 4 }
                            else item.metadata.rank(scope, searchText)
                        if (rank < ranks.size) ranks[rank].add(item)
                    }
                }
                val first = ranks.indexOfFirst { it.isNotEmpty() }
                if (first < 0) emptyList() else ranks[first].apply {
                    for (i in first + 1 until ranks.size) if (ranks[i].isNotEmpty()) addAll(ranks[i])
                }
            }
            fun MutableList<SearchRow>.section(key: String, title: String, items: List<Entry>) {
                val folded = key in folds
                add(Group(key, title, items.size, folded))
                if (!folded) addAll(items)
            }
            shown = if (review) buildList<SearchRow> {
                duplicates.forEachIndexed { index, group ->
                    val site = group.first().metadata.site.ifBlank { "Login" }
                    section("duplicate:${group.first().id}", "Group ${index + 1} · $site", group)
                }
            } else if (grouping == SearchBy.ALL) matches else buildList<SearchRow> {
                val groups = matches.groupBy { it.metadata.group(grouping) }
                for (key in groups.keys.sortedWith(String.CASE_INSENSITIVE_ORDER))
                    section("${grouping.name}:$key", key.ifBlank { "Ungrouped" }, groups.getValue(key))
            }
            selectable = buildList {
                for (item in shown) if (item is Entry && canSelect(item)) add(item)
            }
            if (selection.count > 0) {
                val before = selection.count
                selection.retain(selectable.map { it.id })
                if (selection.count != before) confirming = false
            }
            selectionState()
            val title = if (categories || shown.isNotEmpty() || !loadedOnce || indexing != null) null
                else emptyVaultTitle(folder, !searchText.isEmpty, hideOlderTrash = olderTrashIds?.isNotEmpty() == true)
            create?.visibility = if (selection.count == 0 && (title == null || searchText.isEmpty)) View.VISIBLE else View.GONE
            showEmpty(title, !searchText.isEmpty)
            adapter.notifyDataSetChanged()
        }
        previous = { localCategories(folder, search.text.toString(), scope, restore, returnTo, grouping, folds, suggested) }
        val linked = { discardTransfer(); openCodes() }
        var extras = emptyList<Entry>()
        val hideOlder = sources.all && listPrefs.getBoolean("hideOlderTrash", false)
        if (sources.all) olderTrashIds = if (hideOlder) null else emptySet()
        var lastRows: List<LoginRow>? = null
        var loginEntries = emptyList<Entry>()
        fun refresh(rows: List<LoginRow>) {
            if (restore == null) remember()
            if (sources.logins && lastRows !== rows) {
                lastRows = rows
                loginEntries = emptyList()
                val ticket = if (rows.isEmpty()) null else Any()
                replaceIndex(ticket)
                updateProgress()
                if (ticket != null) indexer.execute {
                    if (indexing !== ticket) return@execute
                    val indexed = ArrayList<Entry>(rows.size)
                    for (row in rows) {
                        if (indexing !== ticket) return@execute
                        indexed.add(Entry(row.id, row.title, "Logins", row.deleted, row.user, row.origin,
                            hasTotp = row.hasTotp, conflict = row.conflict) {
                            if (linking) loginEditor(row, false, linked, suggested, previous) else detail(row, previous)
                        })
                    }
                    timer.post {
                        if (indexing !== ticket || localScreenOwner !== owner || !unlocked) return@post
                        indexing = null
                        updateProgress()
                        if (currentRows === rows) loginEntries = indexed
                        refresh(currentRows)
                    }
                }
            }
            var moving = 0
            entries = buildList {
                fun visible(it: Entry): Boolean {
                    if (it.deleted) return !hideOlder || visibleTrashItem(it.id, true, olderTrashIds)
                    if (it.id !in pendingTrash) return true
                    moving++
                    return false
                }
                extras.filterTo(this, ::visible)
                loginEntries.filterTo(this, ::visible)
            }
            if (folder.isEmpty()) {
                val sizes = entries.groupingBy { if (it.deleted) "Trash" else if (archived(it.id)) "Archive" else it.type }.eachCount()
                counts = sections.associateWith { name ->
                    val regular = sizes[name] ?: 0
                    when (name) {
                        "All items" -> entries.count { !it.deleted && !archived(it.id) }
                        "Trash" -> regular + moving
                        "Files" -> entries.count { it.hasFiles && !it.deleted && !archived(it.id) }
                        "Authenticator" -> regular + entries.count { it.hasTotp && !it.deleted && !archived(it.id) }
                        else -> regular
                    }
                }
            }
            render()
            if (loadedOnce && indexing == null) restore?.let { place ->
                val index = place.resolve(shown.size, ::keyAt)
                if (index >= 0) list.setSelectionFromTop(index, place.top)
                restore = null
            }
        }
        search.doAfterTextChanged {
            folds.queryChanged(!it.isNullOrBlank())
            restore = null
            render()
        }
        sessionAccount?.let { account ->
            listWake = { if (syncWakeReady() && syncLink().permits(account)) exchange(account) }
            activateSyncWake()
        }
        fun loadCategories() {
            // This worker serializes exchanges and loads. If an exchange just
            // finished, the pending load is already ordered after its merge.
            if (categoryLoading) return
            categoryLoading = true
            updateProgress()
            worker.execute {
                if (localScreenOwner !== owner) return@execute
                val result = runCatching {
                    val archived = session.archived()
                    val older = if (hideOlder) session.olderTrash() else emptySet()
                    val loaded = buildList<Entry> {
                        for (kind in LocalKind.entries) if (sources.includes(kind)) for (row in session.localItems(kind)) {
                            if (localScreenOwner !== owner) return@execute
                            add(Entry(row.id, row.title, kind.plural, row.deleted,
                                conflict = row.conflict) { localDetail(row, previous) })
                        }
                        if (localScreenOwner !== owner) return@execute
                        if (sources.codes) for (item in session.codes())
                            add(Entry(item.id, item.title, "Authenticator", item.deleted, item.account,
                                conflict = item.conflict) { codeDetail(item, previous) })
                        if (sources.imported) for (row in session.importedRows()) {
                            if (localScreenOwner !== owner) return@execute
                            val type = when (row.getString("category")) {
                                "login" -> "Logins"
                                "note" -> "Secure notes"
                                "card" -> "Cards"
                                "identity" -> "Identities"
                                else -> "Secure notes"
                            }
                            if (!sources.wants(type, row.optBoolean("hasFiles"), row.optBoolean("hasTotp"))) continue
                            add(Entry(row.getString("id"), row.getString("title"), type, row.getBoolean("deleted"),
                                row.optString("user"), row.optString("origin"), row.optBoolean("hasFiles"), row.optBoolean("hasTotp"),
                                conflict = row.getBoolean("conflict"), imported = true) {
                                if (linking) runLocalTask(owner, job = {
                                    session.imported("preview", JSONObject().put("id", row.getString("id")).put("trash", false))
                                }) { preview ->
                                    if (preview.has("editors")) importedChoices(row, preview, linked, previous, suggested)
                                    else notice = importedError(preview)
                                } else importedDetail(row, previous)
                            })
                        }
                        if (localScreenOwner !== owner) return@execute
                        if (sources.notes) for (row in session.notes()) if (sources.wants(row.kind.label, row.hasFiles, false))
                            add(Entry(row.id, row.title, row.kind.label, row.deleted, hasFiles = row.hasFiles,
                                conflict = row.conflict) { noteDetail(row, previous) })
                    }
                    Triple(archived, older, loaded to if (review) session.duplicates() else emptyList())
                }
                timer.post {
                    if (localScreenOwner === owner && unlocked) {
                        categoryLoading = false
                        updateProgress()
                        if (!session.active()) { lockNow(); return@post }
                        if (result.isFailure) notice = "Could not load all categories"
                        else {
                            val (ids, older, loaded) = result.getOrThrow()
                            val changed = !loadedOnce || archivedIds != ids || (sources.all && olderTrashIds != older) ||
                                duplicateIds != loaded.second || (sources.logins && lastRows != currentRows) ||
                                extras.size != loaded.first.size || extras.indices.any { !extras[it].sameAs(loaded.first[it]) }
                            loadedOnce = true
                            if (sources.all) olderTrashIds = older
                            archivedIds = ids
                            if (changed) extras = loaded.first
                            if (sources.all) pendingTrash.refreshed(buildSet {
                                currentRows.filterNot { it.deleted }.forEach { add(it.id) }
                                extras.filterNot { it.deleted }.forEach { add(it.id) }
                            })
                            duplicateIds = loaded.second
                            if (changed) refresh(currentRows)
                        }
                        if (syncPrefs.getBoolean("pending", false)) wakeOwnSync()
                    }
                }
            }
        }
        // Restore only against the complete list, including asynchronously loaded imported items.
        repaintList = { refresh(currentRows) }
        updateList = { loadCategories() }
        refresh(currentRows)
        loadCategories()
    }

    private fun generatorControls(password: EditText, standalone: Boolean, bar: LinearLayout? = null) {
        val options = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val title = LinearLayout(this)
        val length = label("24 characters", BODY_LARGE, title)
        options.addView(title, -1, -2)
        val slider = SeekBar(this).apply {
            min = 12; max = 64; progress = 24
            contentDescription = "Password length"
            filterTouchesWhenObscured = true
            isSaveEnabled = false
        }
        controls.add(AutoCloseable { slider.setOnSeekBarChangeListener(null) })
        options.addView(slider, -1, dp(48))
        var alphabet = PasswordGenerator.Alphabet.SYMBOLS
        fun generate() {
            if (busy) return
            if (!password.isEnabled) return
            if (!standalone && password.length() != 0) { notice = "Clear the password first"; return }
            val chars = PasswordGenerator.generate(slider.progress, alphabet)
            try { password.setText(chars, 0, chars.size) } finally { chars.fill('\u0000') }
        }
        slider.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onStartTrackingTouch(bar: SeekBar) {}
            override fun onStopTrackingTouch(bar: SeekBar) {}
            override fun onProgressChanged(bar: SeekBar, value: Int, user: Boolean) {
                length.setText("$value characters")
                if (standalone && user) generate()
            }
        })
        val choices = PasswordGenerator.Alphabet.entries.map {
            NativeChoice(it.name, it.label, semantics = NativeChoiceSemantics.RADIO)
        }
        val choice = NativeSegmentedChoice(this, colors.settingsControls,
            appearance.settingsSelectors.segmented.choiceStyle, activateOnFocusNavigation = false)
        choice.bind(choices, alphabet.name)
        choice.onSelectionRequest = { id ->
            if (busy) false else {
                alphabet = PasswordGenerator.Alphabet.valueOf(id)
                choice.bind(choices, id)
                if (standalone) generate()
                true
            }
        }
        controls.add(choice)
        options.addView(choice, -1, -2)
        if (!standalone) {
            options.visibility = View.GONE
            val row = password.parent as LinearLayout
            icon(row, "Generate password", MaterialRoundedIcon.Shuffle, run = ::generate)
            icon(row, "Generator options", MaterialRoundedIcon.FormatListBulleted) {
                options.visibility = if (options.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            }
        }
        page.addView(options, LinearLayout.LayoutParams(-1, -2).apply { bottomMargin = dp(8) })
        if (!standalone) return
        generate()
        icon(password.parent as LinearLayout, "Copy password", MaterialRoundedIcon.ContentCopy) {
            val chars = CharArray(password.length())
            android.text.TextUtils.getChars(password.text, 0, chars.size, chars, 0)
            try { copySecret(chars) } finally { chars.fill('\u0000') }
        }
        icon(requireNotNull(bar), "Generate again", MaterialRoundedIcon.Shuffle, run = ::generate)
    }

    private fun generator() {
        screen(previous = { localCategories() })
        val bar = heading("Password generator") { localCategories() }
        generatorControls(field("Password", sensitive = true), standalone = true, bar = bar)
    }

    private fun importedDetail(row: JSONObject, previous: () -> Unit) {
        screen(previous = previous)
        val owner = localOwner()
        val id = row.getString("id")
        val deleted = row.getBoolean("deleted")
        val bar = heading(if (row.optString("category") == "login") loginDisplay(row.optString("origin"), row.optString("user"))
            else row.getString("title"), previous)
        if (row.getBoolean("conflict")) { label("Conflicting versions"); return }
        fun change() {
            if (!deleted) return trashSelected(listOf(id), previous)
            runLocalTask(owner, job = { session.imported("restore", JSONObject().put("id", id)) }) {
                if (it.optBoolean("changed")) { previous(); syncChange() } else notice = "Reopen this entry."
            }
        }
        if (deleted) {
            icon(bar, "Restore", MaterialRoundedIcon.Undo, run = ::change)
            return
        }
        archiveAction(bar, id, previous)
        icon(bar, "Move to Trash", MaterialRoundedIcon.Delete, run = ::change)
        displayLocal(owner, job = { session.imported("preview", JSONObject().put("id", id).put("trash", false)) }) { preview ->
            if ((preview.optJSONArray("editors")?.length() ?: 0) > 0) {
                icon(bar, "Edit item", MaterialRoundedIcon.Edit) {
                    if (localFocused(owner)) importedChoices(row, preview, previous)
                }
            }
            importedFields(owner, id, preview)
        }
    }

    private fun importedFields(owner: Any, id: String, preview: JSONObject) {
        val fields = preview.optJSONArray("fields") ?: run { notice = "Reopen this entry."; return }
        val proof = if (preview.getBoolean("reprompt")) field("Master password", sensitive = true) else null
        val byKind = (0 until fields.length()).map { fields.getJSONObject(it) }.groupBy { it.getInt("kind") }
        fun show(title: String, vararg kinds: Int) {
            val specs = kinds.flatMap { byKind[it].orEmpty() }
            if (specs.isEmpty()) return
            val panel = detailPanel(title)
            for (spec in specs) {
                val name = spec.getString("label")
                val kind = spec.getInt("kind")
                val visible = proof == null && kind != 3 && kind != 6 && !spec.optBoolean("concealed", true)
                val text = if (visible) spec.opt("value") as? String else null
                detailField(panel, name, text) { use ->
                    if (!localFocused(owner)) return@detailField
                    val password = proof?.takeChars()
                    runLocalTask(owner, sensitive = true, secret = password, job = {
                        val request = JSONObject().put("id", id).put("kind", kind).put("index", spec.getInt("index"))
                        if (password != null) request.put("proof", String(password))
                        session.imported("field", request).optString("value", "").toCharArray()
                    }) { chars ->
                        try {
                            if (chars.isEmpty()) notice = "Field unavailable. Check verification."
                            else use(chars)
                        } finally { chars.fill('\u0000') }
                    }
                }
            }
        }
        show("Login details", 2, 3)
        show("Item details", 7)
        val keys = preview.getJSONArray("passkeys")
        if (keys.length() > 0) {
            val panel = detailPanel("Passkeys")
            repeat(keys.length()) {
                val key = keys.getJSONObject(it)
                detailField(panel, "Relying party", key.getString("rp_id"))
                if (proof == null) {
                    (key.opt("username") as? String)?.let { user -> detailField(panel, "Passkey username", user) }
                    (key.opt("display_name") as? String)?.let { name -> detailField(panel, "Display name", name) }
                }
            }
        }
        if (preview.optBoolean("totp") && proof == null) liveVerification(id, true)
        else if (preview.optBoolean("totp")) verificationField { use ->
            if (!localFocused(owner)) return@verificationField
            val password = proof?.takeChars()
            runLocalTask(owner, sensitive = true, secret = password, job = {
                session.importedCode(id, password)
            }) { code ->
                if (code == null) notice = "Code unavailable. Check verification."
                else use(code)
            }
        }
        if (preview.optBoolean("totp_present") && !preview.optBoolean("totp")) {
            section("Verification code")
            label("This setup key is saved but unsupported. Edit the authenticator setup key to replace it.")
        }
        show("Websites", 4)
        show("Additional information", 1)
        show("Custom fields", 5)
        show("Password history", 6)
        val folder = (preview.opt("folder") as? String)?.takeIf { it.isNotBlank() }
        if (folder != null || preview.optBoolean("favorite")) {
            val panel = detailPanel("Organization")
            if (folder != null) detailField(panel, "Folder", folder)
            if (preview.optBoolean("favorite")) detailField(panel, "Favorite", "Yes")
        }
        if (preview.optString("category") == "note") {
            if (proof == null) noteFiles(owner, id)
            else label("Attachments are unavailable for notes that require verification.")
        }
    }

    private fun authenticatorField(panel: NativeGroupLayout, owner: Any, present: Boolean,
                                   suggested: AuthenticatorTransfer.Account?): LocalSecretField {
        val hint = if (present) "Unchanged" else "Enter key or scan QR"
        val input = editorField(panel, "Setup key", suggested?.setupUri().orEmpty(), sensitive = true, hint = hint)
        val line = input.parent as LinearLayout
        var remove = false
        lateinit var scan: View
        scan = icon(line, "Set up authenticator", null, R.drawable.mypass_scan) {
            if (!remove) authenticatorPicker(scan, owner, input)
        }
        if (present) removal(input, "authenticator", true) { remove = it }
        return LocalSecretField(input) {
            when {
                remove -> LocalSecretMode.Clear
                input.length() > 0 -> LocalSecretMode.Set
                else -> LocalSecretMode.Keep
            }
        }
    }

    // Keep the current form attached during camera capture. Returning from
    // the scanner must never reconstruct a draft from persisted credentials.
    private fun authenticatorPicker(anchor: View, owner: Any, setup: EditText) {
        fun accept(format: String, text: String) {
            if (!localFocused(owner) || !setup.isEnabled) return
            val key = if (format == "QR_CODE") AuthenticatorTransfer.setupFromQr(text) else null
            if (key != null) setup.setText(key)
            else notice = "Choose a single TOTP setup QR. Use Authenticator for account transfers."
        }
        fun scan() {
            if (!localFocused(owner)) return
            val previous = back
            val overlay = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                nativePanel(colors)
                isClickable = true
            }
            lateinit var camera: VaultScanner
            fun close() {
                camera.close()
                controls.remove(camera)
                if (localScreenOwner !== owner) return
                root.removeView(overlay)
                back = previous
                root.getChildAt(0).visibility = View.VISIBLE
            }
            camera = VaultScanner(this, true, onError = { message ->
                close()
                if (localScreenOwner === owner) notice = message
            }) { format, text -> close(); accept(format, text) }
            controls.add(camera)
            val top = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
            icon(top, "Close scanner", MaterialRoundedIcon.Close, run = ::close)
            label("Scan authenticator QR", TITLE_MEDIUM, top)
            overlay.addView(top, -1, -2)
            overlay.addView(camera, LinearLayout.LayoutParams(-1, 0, 1f))
            root.getChildAt(0).visibility = View.INVISIBLE
            root.addView(overlay, -1, -1)
            back = ::close
        }
        popup(anchor, listOf(
            NativeMenuAction("Scan QR code", R.drawable.mypass_scan) { scan() },
            NativeMenuAction("Read from image", R.drawable.mypass_image) {
                if (localFocused(owner)) readCodeImage(true, ::accept)
            },
            NativeMenuAction("Enter manually", R.drawable.mypass_note) {
                if (localFocused(owner) && setup.requestFocus()) window.insetsController?.show(WindowInsets.Type.ime())
            }
        ))
    }

    private fun importedChoices(row: JSONObject, preview: JSONObject, previous: () -> Unit,
                                cancel: () -> Unit = { importedDetail(row, previous) },
                                suggested: AuthenticatorTransfer.Account? = null) {
        val id = row.getString("id")
        val reprompt = preview.optBoolean("reprompt")
        val owner = localScreenOwner ?: return
        fun prepare(active: Any, password: CharArray?) {
            runLocalTask(active, sensitive = true, secret = password, job = {
                val request = JSONObject().put("id", id)
                if (password != null) request.put("proof", String(password))
                session.importedWrite("edit_form", request)
            }) { prepared ->
                if (!prepared.has("editors")) notice = importedError(prepared)
                else {
                    prepared.put("passkeys", preview.optJSONArray("passkeys"))
                    prepared.put("folder", preview.opt("folder"))
                    importedEditor(id, prepared, reprompt, previous, cancel, suggested, row.optString("category") == "login")
                }
            }
        }
        if (!reprompt) return prepare(owner, null)
        screen(previous = cancel)
        val verifyOwner = localOwner()
        val bar = heading("Verify to edit", cancel)
        val proof = field("Master password", sensitive = true)
        fun verify() {
            if (proof.length() == 0) notice = "Enter a master password"
            else if (localFocused(verifyOwner) && !busy) prepare(verifyOwner, proof.takeChars())
        }
        icon(bar, "Verify", MaterialRoundedIcon.Check, run = ::verify)
        proof.imeOptions = proof.imeOptions or EditorInfo.IME_ACTION_DONE
        proof.setOnEditorActionListener { _, id, _ ->
            (id == EditorInfo.IME_ACTION_DONE).also { if (it) verify() }
        }
    }

    private fun importedEditor(id: String, prepared: JSONObject, reprompt: Boolean,
                               previous: () -> Unit, cancel: () -> Unit, suggested: AuthenticatorTransfer.Account?, login: Boolean) {
        val specs = prepared.getJSONArray("editors")
        val grant = prepared.getString("grant")
        val fields = List(specs.length()) { i ->
            val spec = specs.getJSONObject(i)
            ImportedEdit(spec.getJSONObject("selector"), JSONObject().put("grant", grant).put("view", spec.getJSONObject("view")))
        }
        screen(previous = cancel)
        val owner = localOwner()
        val bar = heading(if (login) "Edit login" else "Edit item", cancel)
        val changes = mutableListOf<Pair<ImportedEdit, () -> JSONObject?>>()
        var canUseGrant = reprompt
        val opened = SystemClock.elapsedRealtime()
        val verify = if (reprompt) form().apply { visibility = View.GONE } else null
        val proof = verify?.let { field("Master password", sensitive = true, panel = it) }
        fun reverify() {
            verify?.visibility = View.VISIBLE
            proof?.requestFocus()
            notice = "Verify your master password again to save."
        }
        fun save(edits: org.json.JSONArray) {
            if (!localFocused(owner)) return
            val current = grant.takeIf { canUseGrant && SystemClock.elapsedRealtime() - opened < 115_000L }
            val password = if (current == null && proof != null) {
                if (proof.length() == 0) return reverify()
                proof.takeChars()
            } else null
            canUseGrant = false
            runLocalTask(owner, secret = password, job = {
                session.saveImported(id, current, password, edits)
            }) { reply ->
                if (reply.optBoolean("changed")) {
                    previous()
                    syncChange()
                    notice = "Saved"
                } else if (reprompt && current != null && reply.optString("error") == "stale_portable") {
                    reverify()
                } else {
                    if (reprompt) verify?.visibility = View.VISIBLE
                    notice = importedError(reply)
                }
            }
        }
        lateinit var submit: View
        submit = icon(bar, "Save", MaterialRoundedIcon.Check) {
            if (!localFocused(owner)) return@icon
            val edits = org.json.JSONArray()
            val warnings = mutableListOf<String>()
            for ((spec, read) in changes) {
                val update = try { read() } catch (_: IllegalArgumentException) {
                    notice = "Check ${spec.view.getString("label").lowercase()}."
                    return@icon
                } ?: continue
                edits.put(update)
                if (spec.concealed && spec.present && !update.optBoolean("preserve_value"))
                    warnings.add(if (update.optBoolean("remove") || update.isNull("value")) "Remove" else "Replace")
            }
            if (edits.length() == 0) { cancel(); return@icon }
            if (reprompt && (!canUseGrant || SystemClock.elapsedRealtime() - opened >= 115_000L) && proof?.length() == 0) {
                reverify()
                return@icon
            }
            if (warnings.isEmpty()) save(edits) else {
                val warning = if (warnings.size == 1) "${warnings.single()} protected value"
                    else "Change ${warnings.size} protected values"
                popup(submit, listOf(
                    NativeMenuAction(warning, 0) { save(edits) },
                    NativeMenuAction("Cancel", R.drawable.mypass_close) {}
                ))
            }
        }

        fun option(line: LinearLayout, label: String, options: List<String>, initial: Int, select: (Int) -> Unit) {
            lateinit var button: View
            var index = initial
            button = icon(line, label, MaterialRoundedIcon.Settings) {
                popup(button, options.mapIndexed { i, text ->
                    NativeMenuAction(text, if (index == i) 0 else R.drawable.mypass_note) {
                        select(i)
                        index = i
                        button.stateDescription = text
                        button.tooltipText = "$label · $text"
                    }
                })
            }
            button.stateDescription = options[index]
            button.tooltipText = "$label · ${options[index]}"
        }
        fun render(spec: ImportedEdit, panel: NativeGroupLayout) {
            val custom = spec.type == "custom"
            val website = spec.type == "website"
            val title = spec.view.getString("label")
            if (spec.type == "totp") {
                val setup = authenticatorField(panel, owner, spec.present, suggested)
                changes.add(spec to { spec.change(setup.editor.text.toString(), setup.mode() == LocalSecretMode.Clear) })
                return
            }
            if (spec.type == "favorite") {
                var checked = spec.favorite
                val state = ToggleState("Favorite", checked, true)
                lateinit var toggle: ToggleRow
                toggle = ToggleRow(this, state, design.controls, { root }) { on ->
                    if (!busy && localFocused(owner)) {
                        checked = on
                        toggle.bind(state.copy(checked = on), design.controls)
                    }
                }
                toggle.view.filterTouchesWhenObscured = true
                controls.add(toggle)
                panel.append(toggle.view, panel.childCount > 0)
                changes.add(spec to { spec.change("", nextFavorite = checked) })
                return
            }
            var remove = false
            var kind = spec.fieldType
            var match = spec.match
            val name = if (custom) editorField(panel, "Field name", spec.name) else null
            val caption = when {
                custom -> "Value"
                website && !spec.present -> "New website"
                else -> title
            }
            val hint = when {
                spec.concealed && spec.present -> "Unchanged"
                website -> "https://example.com"
                else -> ""
            }
            val value = editorField(panel, caption, spec.initial, spec.concealed, hint)
            val line = value.parent as LinearLayout
            if (spec.notes) { value.setSingleLine(false); value.minLines = 3; value.maxLines = 12 }
            if (spec.kind == 3) generatorControls(value, false)
            if (spec.present && (spec.concealed || custom || website)) {
                removal(value, title, spec.concealed) {
                    remove = it
                    name?.isEnabled = !remove
                }
            }
            if (website) {
                val modes = listOf("Domain", "Host", "Starts with", "Exact", "Regular expression", "Never")
                val inherited = (spec.view.opt("default_match") as? Int)?.let { modes.getOrNull(it) }
                val options = if (inherited == null) modes else listOf("Default ($inherited)") + modes
                val offset = options.size - modes.size
                option(line, "Website match", options, match + offset) { match = it - offset }
            }
            if (custom) option(line, "Field type", listOf("Text", "Hidden", "Boolean"), kind) {
                kind = it
                if (!spec.concealed) value.inputType = InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or (if (kind == 1) InputType.TYPE_TEXT_VARIATION_PASSWORD else 0)
            }
            changes.add(spec to {
                spec.change(value.text.toString(), remove, name?.text?.toString().orEmpty(), kind, match)
            })
        }
        fun group(title: String, include: (ImportedEdit) -> Boolean) {
            val rows = fields.filter(include)
            if (rows.isEmpty()) return
            val panel = detailPanel(title)
            rows.forEach { render(it, panel) }
        }
        group("Item information") { (!login && it.type == "title") || it.kind == 2 || it.kind == 3 }
        group("Item details") { it.kind == 7 }
        group("Authenticator") { it.type == "totp" }
        prepared.optJSONArray("passkeys")?.takeIf { it.length() > 0 }?.let { keys ->
            val panel = detailPanel("Passkeys")
            repeat(keys.length()) { index ->
                val key = keys.getJSONObject(index)
                val user = if (reprompt) null else key.opt("username") as? String
                detailField(panel, user?.takeIf { it.isNotBlank() } ?: "Relying party", key.getString("rp_id"))
            }
        }
        group("Websites") { it.type == "website" }
        group("Additional information") { it.notes }
        group("Custom fields") { it.type == "custom" }
        val organization = detailPanel("Organization")
        (prepared.opt("folder") as? String)?.takeIf { it.isNotBlank() }?.let { detailField(organization, "Folder", it) }
        fields.firstOrNull { it.type == "favorite" }?.let { render(it, organization) }
    }

    private class NoteFilesView(val owner: Any, val parent: String, val container: FrameLayout, val fromPicker: Boolean = false)
    private class PendingFile(val owner: Any, val request: Int, val selected: (List<android.net.Uri>) -> Unit) {
        var images: List<android.net.Uri>? = null
    }
    private var pendingFile: PendingFile? = null
    private var fileRequest = 1000

    private fun noteFiles(owner: Any, parent: String) {
        val view = NoteFilesView(owner, parent, FrameLayout(this))
        val header = fieldRow()
        label("Attachments · 1 MiB per file", LABEL_LARGE, header)
        icon(header, "Attach file", MaterialRoundedIcon.Add) { pickFile(view, null) }
        page.addView(view.container, -1, -2)
        displayLocal(owner, job = { runCatching { session.attachments(parent) } }) { result ->
            result.fold({ displayFiles(view, it) }, ::fileError)
        }
    }

    private fun displayFiles(view: NoteFilesView, files: List<NoteFile>) {
        view.container.removeAllViews()
        if (files.isEmpty()) return
        val panel = group()
        view.container.addView(panel, -1, -2)
        for (file in files) {
            val line = fieldRow(panel)
            val size = android.text.format.Formatter.formatShortFileSize(this, file.size.toLong())
            label(file.name + " · " + size, BODY_MEDIUM, line).setPaddingRelative(dp(12), dp(8), 0, dp(8))
            icon(line, "Save ${file.name} to files", MaterialRoundedIcon.Download) { pickFile(view, file) }
        }
    }

    private fun pickFile(view: NoteFilesView, save: NoteFile?) =
        pickDocument(view.owner, filePicker(save)) { transferFile(view, save, it) }

    @Suppress("DEPRECATION")
    private fun pickDocument(owner: Any, intent: Intent, selected: (android.net.Uri) -> Unit) =
        pickDocuments(owner, intent) { if (it.size == 1) selected(it.single()) }

    @Suppress("DEPRECATION")
    private fun pickDocuments(owner: Any, intent: Intent, selected: (List<android.net.Uri>) -> Unit) {
        if (pendingFile != null || !localFocused(owner)) return
        fileRequest = if (fileRequest == 65534) 1000 else fileRequest + 1
        pendingFile = PendingFile(owner, fileRequest, selected)
        try { startActivityForResult(intent, fileRequest) }
        catch (_: RuntimeException) { pendingFile = null; notice = "Could not open the file picker." }
    }

    @Deprecated("Platform Activity document picker")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        val pending = pendingFile
        if (pending == null || pending.request != requestCode) {
            super.onActivityResult(requestCode, resultCode, data)
            return
        }
        val clip = data?.clipData
        val images = if (clip != null && clip.itemCount in 1..12)
            (0 until clip.itemCount).mapNotNull { clip.getItemAt(it).uri } else listOfNotNull(data?.data)
        if (resultCode != RESULT_OK || images.isEmpty() || images.any {
            it.scheme != ContentResolver.SCHEME_CONTENT || it.authority.isNullOrBlank()
        }) {
            pendingFile = null
            if (resultCode == RESULT_OK) notice = "Select up to 12 images."
            return
        }
        pending.images = images
        resumeFile()
    }

    private fun fileError(error: Throwable) {
        if (!session.active()) lockNow()
        else notice = (error as? FileFailure)?.notice ?: "Could not transfer the file."
    }

    // Results may arrive before onResume or before the saved session is verified.
    private fun resumeFile() {
        val pending = pendingFile ?: return
        val images = pending.images ?: return
        if (!syncWakeReady() || !localFocused(pending.owner)) return
        pendingFile = null
        if (busy || SystemClock.elapsedRealtime() >= expires) { lockOwnSession(); return }
        pending.selected(images)
    }

    private fun transferFile(view: NoteFilesView, save: NoteFile?, uri: android.net.Uri) {
        val ticket = localDisclosure.begin()
        fun checkOwner() = check(localDisclosure.permits(ticket) && localScreenOwner === view.owner && session.active())
        runTask("Unlock to retry.", job = {
            runCatching {
                checkOwner()
                if (save == null) contentResolver.attachFrom(uri) { name, bytes ->
                    checkOwner()
                    session.attach(view.parent, name, bytes)
                } else {
                    val bytes = session.readAttachment(view.parent, save)
                    try {
                        checkOwner()
                        requireNotNull(contentResolver.openOutputStream(uri, "wt")).use { output ->
                            checkOwner()
                            output.write(bytes)
                        }
                    } finally { bytes.fill(0) }
                    null
                }
            }
        }) { result ->
            if (save == null && result.isSuccess) syncChange()
            if (!localDisclosure.claim(ticket) || !localFocused(view.owner)) {
                if (!session.active()) lockNow()
                return@runTask
            }
            result.fold({ files ->
                if (view.fromPicker) localCategories("Files") else if (files != null) displayFiles(view, files)
                notice = if (save == null) "File attached" else "File saved"
            }, ::fileError)
        }
    }

    private val incomingImages = linkedSetOf<android.net.Uri>()
    private val reviewImages: Runnable = Runnable {
        if (incomingImages.isEmpty() || !syncWakeReady() || !hasWindowFocus()) return@Runnable
        if (busy) { timer.postDelayed(reviewImagesRetry, 300); return@Runnable }
        val images = incomingImages.toList()
        incomingImages.clear()
        barcodeBatch(images)
    }
    private val reviewImagesRetry = Runnable { scheduleImages() }
    private fun scheduleImages() {
        if (incomingImages.isEmpty()) return
        timer.removeCallbacks(reviewImages)
        timer.postDelayed(reviewImages, 700)
    }
    private fun acceptImage(source: Intent?) {
        if (source?.action != Intent.ACTION_VIEW || source.type?.startsWith("image/") != true ||
            source.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION == 0 || incomingImages.size >= 12) return
        val uri = source.data ?: return
        if (uri.scheme == "content" && uri.authority == "media" &&
            uri.path?.matches(Regex("/external(?:_primary)?/images/media/[0-9]+")) == true)
            incomingImages.add(uri)
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        acceptImage(intent)
        scheduleImages()
    }

    private fun savedBarcodes(): Map<String, NoteRow> {
        val archived = session.archived()
        return buildMap {
            for (row in session.notes()) {
                if (row.kind != NoteKind.Barcode || row.deleted || row.conflict ||
                    row.id.take(32) in archived || archive.contains(row.id.take(32))) continue
                val raw = session.readNote(row)
                try {
                    val body = String(raw)
                    if (Loyalty.hasFormat(body)) put(Loyalty.number(body), row)
                } finally { raw.fill('\u0000') }
            }
        }
    }

    private fun barcodePreview(panel: NativeGroupLayout, body: String, height: Int) {
        val image = ImageView(this).apply {
            contentDescription = Loyalty.type(body)
            scaleType = ImageView.ScaleType.FIT_CENTER
            setPadding(dp(12), dp(8), dp(12), dp(8))
        }
        panel.addRow(image, NativeGroupLayout.LayoutParams(-1, dp(height)))
        val owner = localScreenOwner
        worker.execute {
            val bitmap = Barcode.render(body, 720, if (body.startsWith("QR_CODE")) 720 else 180)
            timer.post {
                if (owner !== localScreenOwner || !unlocked) bitmap?.recycle()
                else if (bitmap == null) image.visibility = View.GONE
                else image.setImageBitmap(bitmap)
            }
        }
    }

    private fun barcodeBatch(images: List<android.net.Uri>) {
        val previous = { localCategories("Barcodes") }
        screen(previous = previous)
        val owner = localOwner()
        heading("Add cards", previous)
        runLocalTask(owner, sensitive = true, job = {
            val decoded = images.mapNotNull { uri ->
                val body = Barcode.decode(this, uri) ?: return@mapNotNull null
                if (Loyalty.protected(Loyalty.number(body))) return@mapNotNull null
                val check = Barcode.render(body, 800, 400) ?: return@mapNotNull null
                check.recycle()
                body
            }.distinctBy(Loyalty::number)
            decoded to savedBarcodes()
        }) { (decoded, saved) -> reviewBarcodes(decoded, saved, images.size) }
    }

    private fun reviewBarcodes(decoded: List<String>, saved: Map<String, NoteRow>, total: Int) {
        val previous = { localCategories("Barcodes") }
        screen(previous = previous)
        val owner = localOwner()
        val bar = heading("Review cards", previous)
        if (decoded.isEmpty()) {
            label("No supported barcodes found. Choose a clear image of a QR, EAN-13 or Code 128 barcode.")
            addMenu(bar, "Add barcode") { barcodeMenu(it, owner, previous) }
            return
        }
        if (total > decoded.size) label("${total - decoded.size} repeated or unreadable images skipped.")
        val fields = mutableListOf<Pair<EditText, String>>()
        val pending = decoded.count { Loyalty.number(it) !in saved }
        lateinit var save: View
        fun update() {
            val count = fields.count { it.first.text.isNotBlank() }
            val caption = when (count) { 0 -> "Enter a merchant name"; 1 -> "Save card"; else -> "Save $count cards" }
            save.contentDescription = caption
            save.tooltipText = caption
        }
        for (body in decoded) {
            val existing = saved[Loyalty.number(body)]
            val panel = form()
            val line = fieldRow(panel)
            val marker = ImageView(this).apply {
                setImageDrawable(requireNotNull(getDrawable(R.drawable.mypass_card)).mutate().apply { setTint(colors.muted) })
                setPaddingRelative(dp(10), 0, dp(6), 0)
            }
            line.addView(marker, dp(44), dp(40))
            val type = Loyalty.type(body)
            label(if (existing != null) "$type   ·   Already saved" else type, LABEL_LARGE, line)
            if (existing != null) {
                label(existing.title, TITLE_MEDIUM, fieldRow(panel)).setPaddingRelative(dp(14), 0, 0, dp(8))
                if (iconPrefs.getBoolean("enabled", true)) Loyalty.brand(existing.title)?.let {
                    Favicon.bind(marker, it, marker.drawable)
                }
            } else {
                val input = editorField(panel, "Merchant name")
                fields.add(input to body)
                input.doAfterTextChanged { update() }
            }
            barcodePreview(panel, body, if (body.startsWith("QR_CODE")) 148 else 86)
        }
        if (pending == 0) return
        save = icon(bar, "Save cards", MaterialRoundedIcon.Check) {
            val selected = fields.filter { it.first.text.isNotBlank() }.map { it.first.text.toString().trim() to it.second }
            if (selected.isEmpty() || selected.any { Loyalty.title(it.first) == null }) {
                notice = "Check the merchant names."; return@icon
            }
            val token = epoch
            sessionAccount?.let(::recordSyncPending)
            runLocalTask(owner, "Check Barcodes before retrying.", job = {
                val known = savedBarcodes().keys.toMutableSet()
                for ((name, body) in selected) {
                    if (epoch != token) break
                    if (!known.add(Loyalty.number(body))) continue
                    val chars = body.toCharArray()
                    try { session.notes("saveNote", null, NoteKind.Barcode.prefix + name, chars) }
                    finally { chars.fill('\u0000') }
                }
                val visible = savedBarcodes()
                selected.count { Loyalty.number(it.second) in visible }
            }) { verified ->
                previous()
                syncChange()
                notice = if (verified == selected.size) "Saved $verified of ${selected.size} cards."
                    else "Only $verified of ${selected.size} cards could be verified."
            }
        }
        update()
        if (pending > 1) label("Only named cards will be saved.")
    }

    private fun chooseBarcodes(owner: Any) {
        pickDocuments(owner, filePicker(null).setType("image/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true), ::barcodeBatch)
    }

    private fun scanCode(authenticator: Boolean, previous: () -> Unit, result: (String, String) -> Unit) {
        screen(list = true, previous = previous)
        val owner = localOwner()
        heading(if (authenticator) "Scan authenticator QR" else "Scan barcode", previous)
        val scanner = VaultScanner(this, authenticator, onError = { message ->
            if (localScreenOwner === owner && unlocked) { previous(); notice = message }
        }) { format, text ->
            if (localFocused(owner)) result(format, text)
        }
        controls.add(scanner)
        page.addView(scanner, LinearLayout.LayoutParams(-1, 0, 1f))
        label("Pinch to zoom")
    }

    private fun readCodeImage(authenticator: Boolean, result: (String, String) -> Unit) {
        val owner = localScreenOwner ?: return
        pickDocument(owner, filePicker(null).setType("image/*")) { uri ->
            runLocalTask(owner, sensitive = true, job = { Barcode.decode(this, uri, authenticator) }) { body ->
                if (body == null) notice = if (authenticator) "No QR code found." else "No supported barcode found."
                else result(body.substringBefore('\n'), body.substringAfter('\n'))
            }
        }
    }

    private fun barcodeMenu(anchor: View, owner: Any, previous: () -> Unit) {
        popup(anchor, listOf(
            NativeMenuAction("Scan barcode", R.drawable.mypass_scan) {
                scanCode(false, previous) { kind, value ->
                    if (Loyalty.protected(value)) { previous(); notice = "Use Authenticator for this code." }
                    else {
                        val scan = localScreenOwner ?: return@scanCode
                        runLocalTask(scan, sensitive = true, job = { savedBarcodes() }) { saved ->
                            reviewBarcodes(listOf(kind + "\n" + value), saved, 1)
                        }
                    }
                }
            },
            NativeMenuAction("Read from images", R.drawable.mypass_image) { chooseBarcodes(owner) },
            NativeMenuAction("Enter manually", R.drawable.mypass_note) { newBarcode() }
        ))
    }

    private fun newBarcode(row: NoteRow? = null, initial: String = "", draftName: String = row?.title.orEmpty()) {
        val previous = { localCategories("Barcodes") }
        screen(previous = previous)
        val owner = localOwner()
        val bar = heading(if (row == null) "Add barcode" else "Edit card", previous)
        val panel = detailPanel("Card details")
        val title = editorField(panel, "Merchant name", draftName)
        val payload = editorField(panel, "Card number or QR text", Loyalty.number(initial))
        var fixed = initial.substringBefore('\n').takeIf { it in Barcode.formats }
        fun format() = fixed ?: Barcode.infer(payload.text.toString())
        lateinit var more: View
        more = icon(bar, "More options", MaterialRoundedIcon.MoreVert) {
            window.insetsController?.hide(WindowInsets.Type.ime())
            popup(more, (listOf("Auto") + Barcode.formats).map { type ->
                NativeMenuAction(if (type == "Auto") "Automatic" else Loyalty.type(type),
                    if (type == (fixed ?: "Auto")) 0 else R.drawable.mypass_barcode) {
                    fixed = type.takeUnless { it == "Auto" }
                }
            })
        }
        icon(bar, "Save", MaterialRoundedIcon.Check) {
            val value = payload.text.toString()
            val merchant = Loyalty.title(title.text.toString())
            if (value.isBlank() || value.length > 2000 || Loyalty.protected(value)) {
                notice = "Check the barcode value."; return@icon
            }
            if (merchant == null && row != null) { notice = "Enter a merchant name."; return@icon }
            val body = format() + "\n" + value
            val chars = body.toCharArray()
            runLocalTask(owner, secret = chars, job = {
                val known = savedBarcodes()
                val prior = known[value]
                when {
                    prior != null && prior.id != row?.id -> "Already saved as ${prior.title}"
                    merchant == null -> "Enter a merchant name."
                    else -> {
                        val bitmap = Barcode.render(body, 800, 400) ?: return@runLocalTask "Check the barcode format."
                        bitmap.recycle()
                        // The write returns all notes, including archived cards omitted from duplicate checks.
                        val saved = session.notes("saveNote", row, NoteKind.Barcode.prefix + merchant, chars)
                        if (saved.any { item ->
                            !item.deleted && !item.conflict && item.kind == NoteKind.Barcode && item.title == merchant &&
                                (row == null || item.id.take(32) == row.id.take(32)) &&
                                session.readNote(item).let { actual ->
                                    try { actual.contentEquals(chars) } finally { actual.fill('\u0000') }
                                }
                        }) null else "Could not verify the saved card."
                    }
                }
            }) { error ->
                if (error == null) { previous(); syncChange() } else notice = error
            }
        }
    }

    private fun barcodeDetail(row: NoteRow, bar: LinearLayout, owner: Any) {
        displayLocal(owner, sensitive = true, job = { session.readNote(row) }) { chars ->
            val body = try { String(chars) } finally { chars.fill('\u0000') }
            // Older desktop notes can have a barcode-like title but an ordinary multiline body.
            if (!Loyalty.hasFormat(body)) {
                detailField(detailPanel("Secure note"), "Note", body)
                icon(bar, "Edit note", MaterialRoundedIcon.Edit) {
                    val text = body.toCharArray()
                    try { noteEditor(NoteKind.Note, row, text) } finally { text.fill('\u0000') }
                }
                noteFiles(owner, row.id)
                return@displayLocal
            }
            icon(bar, "Edit barcode", MaterialRoundedIcon.Edit) { newBarcode(row, body) }
            val card = form()
            card.append(VaultRow().apply {
                bind(row.title, Loyalty.type(body), Loyalty.brand(row.title).orEmpty()) {}
            })
            barcodePreview(card, body, if (body.startsWith("QR_CODE")) 300 else 168)
            detailField(card, "Value", Loyalty.number(body))
        }
    }

    private fun noteDetail(row: NoteRow, previous: () -> Unit) {
        screen(previous = previous)
        val owner = localOwner()
        val bar = heading(row.title, previous)
        if (row.conflict) { label("Conflicting versions"); return }
        fun change() {
            if (!row.deleted) return trashSelected(listOf(row.id), previous)
            runLocalTask(owner, job = { session.notes("restoreNote", row) }) { previous(); syncChange() }
        }
        if (row.deleted) {
            icon(bar, "Restore", MaterialRoundedIcon.Undo, run = ::change)
            return
        }
        fun editNote() {
            runLocalTask(owner, sensitive = true, job = { session.readNote(row) }) {
                try { noteEditor(row.kind, row, it) } finally { it.fill('\u0000') }
            }
        }
        archiveAction(bar, row.id, previous)
        icon(bar, "Move to Trash", MaterialRoundedIcon.Delete, run = ::change)
        if (row.kind == NoteKind.Barcode) return barcodeDetail(row, bar, owner)
        icon(bar, "Edit note", MaterialRoundedIcon.Edit, run = ::editNote)
        val panel = detailPanel("Secure note")
        if (row.kind == NoteKind.Key) {
            detailField(panel, "Key or license text") { use ->
                runLocalTask(owner, sensitive = true, job = { session.readNote(row) }) { chars ->
                    try { use(chars) } finally { chars.fill('\u0000') }
                }
            }
            noteFiles(owner, row.id)
        } else displayLocal(owner, sensitive = true, job = { session.readNote(row) }) { chars ->
            val label = if (row.kind == NoteKind.Asset) "Asset details" else "Note"
            try { detailField(panel, label, String(chars)) } finally { chars.fill('\u0000') }
            noteFiles(owner, row.id)
        }
    }

    private fun noteEditor(kind: NoteKind, row: NoteRow?, cleartext: CharArray?) {
        val previous = { localCategories(kind.label) }
        screen(previous = previous)
        val owner = localOwner()
        val bar = heading(if (row == null) "New note" else "Edit note", previous)
        val panel = detailPanel("Item information")
        val original = if (kind == NoteKind.Note) row?.raw else row?.title
        val title = editorField(panel, "Title", original.orEmpty())
        val body = editorField(panel, when (kind) {
            NoteKind.Asset -> "Asset details"
            NoteKind.Key -> "Key or license text"
            NoteKind.Note -> "Note"
            NoteKind.Barcode -> "Barcode value"
        }, sensitive = kind != NoteKind.Note).apply {
            setSingleLine(false)
            minLines = 4
            maxLines = 12
            if (cleartext != null) setText(cleartext, 0, cleartext.size)
        }
        icon(bar, "Save", MaterialRoundedIcon.Check) {
            val name = kind.prefix + title.text.toString().trim()
            if (title.text.isBlank() || !name.fitsDeposit(512) ||
                (kind == NoteKind.Note && name != row?.raw && NoteKind.entries.any { it != kind && name.startsWith(it.prefix) })) {
                notice = "Check the note title."
                return@icon
            }
            if (!body.text.fitsDeposit(65_536)) {
                notice = "The note exceeds 65,536 UTF-8 bytes."
                return@icon
            }
            val secret = CharArray(body.length())
            android.text.TextUtils.getChars(body.text, 0, secret.size, secret, 0)
            runLocalTask(owner, secret = secret, job = { session.notes("saveNote", row, name, secret) }) {
                if (row?.kind == NoteKind.Barcode && name == row.raw) localCategories("Barcodes") else previous()
                syncChange()
            }
        }
    }

    private fun localDetail(row:LocalRow,previous:()->Unit) {
        screen(previous=previous)
        val owner=localOwner()
        val bar=heading(row.title,previous)
        when {
            row.conflict -> label("Conflicting versions. Editing is disabled.")
            row.deleted -> icon(bar, "Restore", MaterialRoundedIcon.Undo){
                if(localFocused(owner)) runLocalTask(owner,job={session.moveLocal(row)}){
                    previous(); syncChange()
                }
            }
            else -> {
                archiveAction(bar, row.id, previous)
                icon(bar,"Edit ${row.kind.singular.lowercase()}",MaterialRoundedIcon.Edit) {
                    if(localFocused(owner)) runLocalTask(owner,sensitive=true,job={session.localEditFields(row)}){fields ->
                        try {
                            if(localFocused(owner)) editLocalItem(row.kind,row,fields){localDetail(row,previous)}
                        } finally {fields.clear()}
                    }
                }
                icon(bar,"Move to Trash",MaterialRoundedIcon.Delete){
                    if(localFocused(owner)) trashSelected(listOf(row.id), previous)
                }
                displayLocal(owner, sensitive = true, job = { session.localEditFields(row) }) { fields ->
                    val panel = detailPanel("Item information")
                    fun ordinary(field: LocalField, value: CharArray) {
                        if (value.isNotEmpty()) detailField(panel, field.label, String(value))
                    }
                    fun protected(field: LocalField, label: String = field.label) {
                        detailField(panel, label) { use ->
                            runLocalTask(owner, sensitive = true, job = { session.revealLocal(row, field) }) { chars ->
                                try { use(chars) } finally { chars.fill('\u0000') }
                            }
                        }
                    }
                    try {
                        when (fields) {
                            is LocalEditFields.Card -> {
                                ordinary(LocalField.Holder, fields.holder)
                                protected(LocalField.Number, "Card number ending in " + fields.lastFour)
                                detailField(panel, "Expiry", fields.month.toString().padStart(2, '0') + "/" + fields.year)
                                if (fields.hasCvv) protected(LocalField.Cvv)
                            }
                            is LocalEditFields.Identity -> {
                                ordinary(LocalField.Name, fields.name)
                                ordinary(LocalField.Email, fields.email)
                                ordinary(LocalField.Phone, fields.phone)
                                ordinary(LocalField.Address, fields.address)
                            }
                        }
                    } finally { fields.clear() }
                }
            }
        }
    }

    private class LocalSecretField(val editor: EditText, val mode: () -> LocalSecretMode)

    // Blank keeps the saved number or code. Only the explicit remove action clears it.
    private fun cardSecret(panel: NativeGroupLayout, label: String, fresh: Boolean,
                           optional: Boolean = false, present: Boolean = !fresh): LocalSecretField {
        val editor = editorField(panel, label, sensitive = true,
            hint = if (present) "Unchanged" else if (optional) "Optional" else "")
        val face = editor.typeface
        editor.inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        editor.typeface = face
        editor.transformationMethod = android.text.method.PasswordTransformationMethod.getInstance()
        var clear = false
        if (optional && present) removal(editor, "security code", true) { clear = it }
        return LocalSecretField(editor) {
            when {
                clear -> LocalSecretMode.Clear
                editor.length() > 0 -> LocalSecretMode.Set
                !fresh -> LocalSecretMode.Keep
                optional -> LocalSecretMode.Clear
                else -> LocalSecretMode.Set
            }
        }
    }

    private fun editLocalItem(kind:LocalKind,row:LocalRow?,details:LocalEditFields?,previous:()->Unit) {
        if(row!=null && (row.kind!=kind ||
            (if(kind==LocalKind.Card)details !is LocalEditFields.Card else details !is LocalEditFields.Identity))){
            details?.clear();return
        }
        screen(previous=previous)
        val owner=localOwner()
        val bar=heading(if(row==null)"New ${kind.singular.lowercase()}" else "Edit ${kind.singular.lowercase()}",previous)
        val panel = detailPanel("Item information")
        val title = editorField(panel, "Title", row?.title.orEmpty())
        if(kind==LocalKind.Card) {
            val old=details as? LocalEditFields.Card
            val holder = editorField(panel, "Cardholder")
            try { old?.holder?.let { holder.setText(it, 0, it.size) } } finally { details?.clear() }
            val number = cardSecret(panel, old?.lastFour?.let { "Card number ending in $it" } ?: "Card number", row == null)
            val month = editorField(panel, "Expiry month", old?.month?.toString().orEmpty(), hint = "MM")
                .apply { inputType = InputType.TYPE_CLASS_NUMBER }
            val year = editorField(panel, "Expiry year", old?.year?.toString().orEmpty(), hint = "YYYY")
                .apply { inputType = InputType.TYPE_CLASS_NUMBER }
            val cvv = cardSecret(panel, "Security code", row == null, optional = true, present = old?.hasCvv == true)
            icon(bar, "Save", MaterialRoundedIcon.Check) {
                if(!localFocused(owner)) return@icon
                val mm=month.text.toString().toIntOrNull()
                val yy=year.text.toString().toIntOrNull()
                val nm=number.mode();val cm=cvv.mode()
                val n=number.editor.text;val c=cvv.editor.text
                if(title.text.isBlank()||!title.text.fitsDeposit(512)||!holder.text.fitsDeposit(512)||mm==null||mm !in 1..12||
                    yy==null||yy !in 1000..9999||
                    (nm==LocalSecretMode.Set&&(n.length !in 8..19||n.any{it !in '0'..'9'}))||
                    (cm==LocalSecretMode.Set&&(c.length !in setOf(3,4)||c.any{it !in '0'..'9'}))) {
                    notice="Check the card fields.";return@icon
                }
                val draft=LocalDraft.card(title.text,holder.text,if(nm==LocalSecretMode.Set)n else "",mm,yy,
                    if(cm==LocalSecretMode.Set)c else "",nm,cm)
                // Keep masked replacements until the write succeeds. On rejection, blank would mean Keep.
                runLocalTask(owner,secret=draft.input,job={session.saveLocal(row,draft)}){result ->
                    if(result==null) notice="Check the card fields." else { localCategories(kind.plural); syncChange() }
                }
            }
        } else {
            val old=details as? LocalEditFields.Identity
            val name = editorField(panel, "Full name")
            val email = editorField(panel, "Email").apply {
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS or
                    InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            }
            val phone = editorField(panel, "Phone").apply { inputType = InputType.TYPE_CLASS_PHONE }
            val address = editorField(panel, "Address").apply {
                setSingleLine(false)
                minLines = 2
                maxLines = 6
            }
            try {
                if(old!=null) for((view,chars) in listOf(name to old.name,email to old.email,phone to old.phone,address to old.address))
                    view.setText(chars,0,chars.size)
            } finally {details?.clear()}
            icon(bar, "Save", MaterialRoundedIcon.Check) {
                if(!localFocused(owner)) return@icon
                if(title.text.isBlank()||!title.text.fitsDeposit(512)||!name.text.fitsDeposit(512)||!email.text.fitsDeposit(512)||
                    !phone.text.fitsDeposit(128)||!address.text.fitsDeposit(4096)){notice="Check the identity fields.";return@icon}
                val draft=LocalDraft.identity(title.text,name.text,email.text,phone.text,address.text)
                runLocalTask(owner,secret=draft.input,job={session.saveLocal(row,draft)}){result ->
                    if(result==null) notice="Check the identity fields." else { localCategories(kind.plural); syncChange() }
                }
            }
        }
        title.requestFocus()
    }

    private fun openCodes() { localCategories("Authenticator") }

    private var pendingTransfer: AuthenticatorTransfer? = null

    private fun discardTransfer() {
        pendingTransfer?.let { synchronized(it) { it.clear() } }
        pendingTransfer = null
    }

    private fun authenticatorMenu(anchor: View, previous: () -> Unit, pending: AuthenticatorTransfer? = null) {
        fun read(camera: Boolean) {
            val transfer = pending ?: AuthenticatorTransfer().also { discardTransfer(); pendingTransfer = it }
            readTransfer(transfer, camera, previous)
        }
        popup(anchor, buildList {
            add(NativeMenuAction(if (pending == null) "Scan QR code" else "Scan next QR code", R.drawable.mypass_scan) { read(true) })
            add(NativeMenuAction("Read from image", R.drawable.mypass_image) { read(false) })
            if (pending == null) {
                add(NativeMenuAction("Enter manually", R.drawable.mypass_note) { enrollCode() })
                add(NativeMenuAction("Add to existing login", R.drawable.mypass_login) {
                    localCategories("Choose login", "", SearchBy.ALL, returnTo = previous)
                })
            }
        })
    }

    private fun readTransfer(transfer: AuthenticatorTransfer, camera: Boolean, previous: () -> Unit) {
        val token = epoch
        val read: (String, String) -> Unit = result@{ format, payload ->
            if (pendingTransfer !== transfer || token != epoch || !unlocked || !foreground) return@result
            try {
                require(format == "QR_CODE")
                transfer.add(payload)
            } catch (_: IllegalArgumentException) {
                previous()
                notice = if (transfer.received == 0) "Choose a TOTP or Google Authenticator transfer QR."
                    else "Scan a different QR from this transfer."
                return@result
            }
            reviewTransfer(transfer)
        }
        if (camera) scanCode(true, previous, read) else readCodeImage(true, read)
    }

    private fun reviewTransfer(transfer: AuthenticatorTransfer) {
        val cancel = { discardTransfer(); openCodes() }
        screen(list = true, previous = cancel)
        val owner = localOwner()
        val bar = heading("Review codes", cancel)
        if (transfer.unsupported > 0)
            label("Skipped ${transfer.unsupported} unsupported accounts. Only time-based codes can be added.")
        if (!transfer.complete) {
            label("Received ${transfer.received} of ${transfer.expected} QR codes. Scan the remaining codes in any order.")
            addMenu(bar, "Add next QR code") { authenticatorMenu(it, { reviewTransfer(transfer) }, transfer) }
            return
        }
        val accounts = transfer.entries
        if (accounts.isEmpty()) {
            label("No supported time-based codes found.")
            return
        }
        if (accounts.size == 1 && transfer.unsupported == 0) {
            icon(bar, "Add to existing login", null, R.drawable.mypass_login) {
                if (localFocused(owner) && pendingTransfer === transfer) {
                    localCategories("Choose login", "", SearchBy.ALL,
                        returnTo = { reviewTransfer(transfer) }, suggested = accounts.single())
                }
            }
        }
        displayLocal(owner, job = { session.codes() }) { existing ->
            val seen = existing.filterNot { it.deleted }.mapTo(hashSetOf()) { it.issuer.lowercase() to it.account.lowercase() }
            val duplicate = accounts.map { !seen.add(it.issuer.lowercase() to it.account.lowercase()) }
            val selected = BooleanArray(accounts.size) { !duplicate[it] }
            fun caption() = "Add selected (${selected.count { it }})"
            if (duplicate.any { it }) label("Matching service and account names are unselected. Tap a row to include it.")
            else label("Tap an account to include or skip it.")
            lateinit var save: View
            val list = ListView(this).apply {
                nativePanel(colors)
                filterTouchesWhenObscured = true
                setEdgeEffectColor(colors.primary)
                divider = null
                adapter = object : BaseAdapter() {
                    override fun getCount() = accounts.size
                    override fun getItem(position: Int) = accounts[position]
                    override fun getItemId(position: Int) = position.toLong()
                    override fun getView(position: Int, recycled: View?, parent: ViewGroup): View {
                        val account = getItem(position)
                        val summary = account.account + if (duplicate[position]) " · Matching name" else ""
                        return (recycled as? VaultRow ?: VaultRow()).apply {
                            bind(account.issuer, summary, checked = selected[position]) {
                                if (localFocused(owner)) {
                                    selected[position] = !selected[position]
                                    save.contentDescription = caption()
                                    save.tooltipText = caption()
                                    notifyDataSetChanged()
                                }
                            }
                        }
                    }
                }
            }
            page.addView(list, LinearLayout.LayoutParams(-1, 0, 1f))
            save = icon(bar, caption(), MaterialRoundedIcon.Check) {
                if (!localFocused(owner) || pendingTransfer !== transfer) return@icon
                val chosen = accounts.filterIndexed { index, _ -> selected[index] }
                if (chosen.isEmpty()) { notice = "Select at least one account."; return@icon }
                val token = epoch
                sessionAccount?.let(::recordSyncPending)
                runTask("Unlock to check which codes were added.", job = {
                    var added = 0
                    try {
                        for (account in chosen) {
                            val seed = synchronized(transfer) {
                                if (token == epoch && transfer.complete) account.seed.copyOf() else null
                            } ?: break
                            if (session.enroll(account.issuer, account.account, seed, account.settings) != null) added++
                        }
                    } finally { synchronized(transfer) { transfer.clear() } }
                    added
                }) { added ->
                    discardTransfer()
                    openCodes()
                    if (added > 0) syncChange()
                    notice = "Added $added of ${chosen.size} selected accounts"
                }
            }
        }
    }

    private fun enrollCode() {
        discardTransfer()
        codeEditor(null, ::openCodes)
    }

    private fun codeEditor(item: Authenticator?, previous: () -> Unit) {
        val cancel = { if (item == null) previous() else codeDetail(item, previous) }
        screen(previous = cancel)
        val owner = localOwner()
        val bar = heading(if (item == null) "Add code" else "Edit code", cancel)
        val panel = detailPanel("Account details")
        val title = if (item != null && item.title != item.issuer) editorField(panel, "Title", item.title) else null
        val issuer = editorField(panel, "Service", item?.issuer.orEmpty())
        val user = editorField(panel, "Account", item?.account.orEmpty())
        val key = editorField(panel, "Setup key", sensitive = true, hint = if (item == null) "Setup key" else "Unchanged")
        val initial = item?.settings ?: TotpEnrollment.DEFAULT
        var algorithm = initial.algorithm
        var digits = initial.digits.toString()
        lateinit var options: NativeGroupLayout
        lateinit var advanced: View
        lateinit var period: EditText
        advanced = icon(bar, "Advanced options", MaterialRoundedIcon.MoreVert) {
            val expanded = options.visibility != View.VISIBLE
            options.visibility = if (expanded) View.VISIBLE else View.GONE
            val configured = TotpEnrollment.parse(algorithm, digits, period.text.toString())
            val collapsedLabel = if (configured != null && (configured.algorithm != TotpEnrollment.DEFAULT.algorithm ||
                configured.digits != TotpEnrollment.DEFAULT.digits || configured.period != TotpEnrollment.DEFAULT.period))
                "Advanced · ${configured.algorithm.replace("SHA", "SHA-")} · ${configured.digits} · ${configured.period}s"
                else "Advanced options"
            advanced.contentDescription = if (expanded) "Hide advanced options" else collapsedLabel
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
        period = field("Seconds", initial.period.toString(), panel = options,
            leadingLabel = "Period (seconds)").apply {
            val fieldTypeface = typeface
            inputType = InputType.TYPE_CLASS_NUMBER
            typeface = fieldTypeface
        }
        lateinit var save: View
        save = icon(bar, "Save", MaterialRoundedIcon.Check) {
            if (!localFocused(owner)) return@icon
            val name = issuer.text.toString().trim()
            val label = title?.text?.toString()?.trim() ?: name
            val account = user.text.toString().trim()
            if (label.isEmpty() || account.isEmpty() || item == null && key.text.isBlank()) {
                notice = if (item == null) "Enter the service, account and setup key."
                    else if (title == null) "Enter the service and account." else "Enter the title and account."
                return@icon
            }
            if (!label.fitsDeposit(512) || !name.fitsDeposit(512) || !account.fitsDeposit(512) || key.length() > 512) {
                notice = "Shorten the service, account or setup key."
                return@icon
            }
            val settings = TotpEnrollment.parse(algorithm, digits, period.text.toString())
            if (settings == null) {
                options.visibility = View.VISIBLE
                advanced.contentDescription = "Hide advanced options"
                advanced.stateDescription = "Expanded"
                notice = "Enter a period from 1 to 300 seconds."
                return@icon
            }
            val changeKey = key.text.isNotBlank()
            val changeSettings = algorithm != initial.algorithm || settings.digits != initial.digits || settings.period != initial.period
            if (item != null && !changeKey && !changeSettings && label == item.title && name == item.issuer && account == item.account) {
                cancel()
                return@icon
            }
            fun commit() {
                if (!localFocused(owner)) return
                val seed = CharArray(key.length())
                android.text.TextUtils.getChars(key.text, 0, seed.size, seed, 0)
                runLocalTask(owner, secret = seed, job = {
                    session.enroll(name, account, seed, settings, item, label)
                }) { rows ->
                    if (rows == null) notice = "Check the service, account and Base32 key."
                    else {
                        val updated = if (item == null) null else rows.singleOrNull { it.id.take(32) == item.id.take(32) }
                        if (updated == null) previous() else codeDetail(updated, previous)
                        syncChange()
                        notice = "Saved"
                    }
                }
            }
            if (item != null && (changeKey || changeSettings))
                popup(save, listOf(NativeMenuAction(if (changeKey) "Replace setup key" else "Change code settings", 0, onClick = ::commit)))
            else commit()
        }
    }

    private fun codeDetail(item: Authenticator, previous: () -> Unit) {
        screen(previous = previous)
        localOwner()
        val bar = heading(item.title, previous)
        val panel = detailPanel("Account details")
        if (item.issuer.isNotBlank() && item.issuer != item.title) detailField(panel, "Service", item.issuer)
        detailField(panel, "Account", item.account)
        when {
            item.conflict -> label("Conflicting versions. Editing is disabled.")
            item.deleted -> icon(bar, "Restore", MaterialRoundedIcon.Undo) {
                runTask("Unlock to check Restore.", job = { session.moveCode(item) }) { previous(); syncChange() }
            }
            else -> {
                archiveAction(bar, item.id, previous)
                icon(bar, "Edit authenticator", MaterialRoundedIcon.Edit) { codeEditor(item, previous) }
                icon(bar, "Move to Trash", MaterialRoundedIcon.Delete) {
                    trashSelected(listOf(item.id), previous)
                }
                liveVerification(item.id)
            }
        }
    }

    private fun liveVerification(id: String, imported: Boolean = false) {
        detailPanel("Verification code").append(LiveCode(false).apply { bind(id, imported) })
    }

    // Only attached, visible rows ask for a code. A recycled row must never
    // inherit a reply or a clipboard action from its previous login.
    private inner class LiveCode(private val compact: Boolean) : LinearLayout(this@MainActivity) {
        private val owner = localScreenOwner
        private val ring = CodeTimer(context, colors.primary)
        private val digits = design.paragraph(context, "••• •••", if (compact) BODY_LARGE else TITLE_LARGE)
        private var active: VerificationCode? = null
        private var listening = false
        private var target = ""
        private var imported = false
        @Volatile private var ticket = 0
        private val tick = Runnable { update() }

        init {
            gravity = Gravity.CENTER_VERTICAL
            setPaddingRelative(dp(if (compact) 4 else 12), 0, 0, 0)
            minimumHeight = dp(if (compact) 48 else 60)
            ring.visibility = INVISIBLE
            addView(ring, dp(30), dp(30))
            digits.setPaddingRelative(dp(8), 0, 0, 0)
            addView(digits, if (compact) LayoutParams(-2,-2) else LayoutParams(0,-2,1f))
            icon(this, "Copy code", MaterialRoundedIcon.ContentCopy) {
                val value = active
                if (value != null && focused()) copySecret(value.digits, value.window)
                else if (focused()) notice = "Open the login to verify this code."
            }
        }

        fun bind(id: String, portable: Boolean) {
            if (target == id && imported == portable) return
            target = id
            imported = portable
            reset()
        }
        private fun focused() = owner != null && localFocused(owner) && isAttachedToWindow && isShown
        override fun onVisibilityAggregated(isVisible: Boolean) {
            super.onVisibilityAggregated(isVisible)
            visibilityChanged(isVisible)
        }
        override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
            super.onWindowFocusChanged(hasWindowFocus)
            visibilityChanged(hasWindowFocus)
        }
        override fun onDetachedFromWindow() {
            reset(false)
            super.onDetachedFromWindow()
        }

        // ListView reattaches visible rows when a digit changes the measured width.
        // Repeated visibility notifications must not blank a still-visible code.
        private fun visibilityChanged(visible: Boolean) {
            if (!visible || !focused()) reset(false) else if (!listening) reset()
        }
        private fun reset(resume: Boolean = true) {
            ticket++
            timer.removeCallbacks(tick)
            active?.clear()
            active = null
            ring.visibility = INVISIBLE
            digits.setText("••• •••")
            listening = resume && target.isNotEmpty() && focused()
            if (listening) timer.postDelayed(tick, if (compact) 40 else 0)
        }
        private fun update() {
            if (!focused()) return reset(false)
            val value = active
            if (value != null) {
                val left = value.window.remaining(System.currentTimeMillis(), SystemClock.elapsedRealtime())
                if (left == null) return reset()
                ring.show(left, value.window.periodMillis)
                ring.visibility = VISIBLE
                timer.postDelayed(tick, (left - 1) % 1000 + 1)
                return
            }
            val stamp = ++ticket
            val id = target
            val portable = imported
            worker.execute {
                if (ticket != stamp) return@execute
                val result = runCatching { if (portable) session.importedCode(id) else session.code(id) }
                val code = result.getOrNull()
                timer.post {
                    if (stamp != ticket || !focused()) { code?.clear(); return@post }
                    if (result.exceptionOrNull() is CodeWindowChanged) {
                        timer.postDelayed(tick, 250)
                        return@post
                    }
                    if (code == null) {
                        digits.setText(if (compact) "Open login" else "Unavailable")
                        return@post
                    }
                    if (code.window.remaining(System.currentTimeMillis(), SystemClock.elapsedRealtime()) == null) {
                        code.clear()
                        timer.postDelayed(tick, 1000)
                        return@post
                    }
                    active = code
                    digits.setText(String(code.digits).chunked(code.digits.size / 2).joinToString(" "))
                    update()
                }
            }
        }
    }

    private fun verificationField(read: ((VerificationCode) -> Unit) -> Unit) {
        section("Verification code")
        val line = fieldRow(form())
        val value = label("••• •••", TITLE_LARGE, line).apply {
            setPaddingRelative(dp(12), 0, 0, 0)
        }
        eye(line, "code") { shown ->
            read { code ->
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
            read { code ->
                try {
                    if (hasWindowFocus()) copySecret(code.digits, code.window)
                } finally { code.clear() }
            }
        }
    }

    private fun edit(row: LoginRow?, previous: () -> Unit) = loginEditor(row, false, previous = previous)

    private fun loginEditor(row: LoginRow?, locked: Boolean, linked: (() -> Unit)? = null,
                            suggested: AuthenticatorTransfer.Account? = null, previous: () -> Unit) {
        screen(previous = previous)
        val owner = localOwner()
        val bar = heading(if (row == null) "New login" else "Edit login", previous)
        if (locked) label("This login will be encrypted now and added to your vault on the next unlock.")
        val panel = detailPanel("Item information")
        val user = editorField(panel, "Username", row?.user.orEmpty())
        val password = editorField(panel, "Password", sensitive = true, hint = if (row == null) "Password" else "Unchanged")
        generatorControls(password, standalone = false)
        val setup = if (locked) null else authenticatorField(detailPanel("Authenticator"), owner, row?.hasTotp == true, suggested)
        val origin = editorField(detailPanel("Websites"), "Website", row?.origin.orEmpty(), hint = "https://example.com")
        val notes = if (locked) null else editorField(detailPanel("Additional information"), "Notes").apply {
            setSingleLine(false)
            minLines = 3
            maxLines = 12
        }
        if (notes != null && row?.hasNotes == true) {
            notes.isEnabled = false
            displayLocal(owner, sensitive = true, job = { session.loginNotes(row) }) { text ->
                try { notes.setText(text, 0, text.size); notes.isEnabled = true }
                finally { text.fill('\u0000') }
            }
        }
        if (row == null) user.requestFocus()
        fun save() {
            val site = origin.text.toString()
            val username = user.text.toString()
            val name = row?.title?.takeIf { it.isNotBlank() }
                ?: loginDisplay(site, username).takeIf { it.fitsDeposit(512) } ?: "Login"
            val key = setup?.let { when (it.mode()) {
                LocalSecretMode.Clear -> ""
                LocalSecretMode.Set -> it.editor.text.toString()
                LocalSecretMode.Keep -> null
            } }
            val note = notes?.takeIf { it.isEnabled }?.text?.toString()
            if (password.length() == 0 && row == null) { notice = "Enter a password"; return }
            if (!name.fitsDeposit(512) || !site.fitsDeposit(2048) || !username.fitsDeposit(1024) ||
                !password.text.fitsDeposit(4096) || key?.fitsDeposit(8192) == false || note?.fitsDeposit(65536) == false) {
                notice = "Shorten the login fields."
                return
            }
            if (locked) {
                if (unlocked || row != null) return
                val pass = password.takeChars()
                val error = "Save unconfirmed. Unlock to check your vault."
                runTask(error, pass, { session.deposit(name, site, username, pass) },
                    failed = { gate(false, error) }) {
                    gate(false, "Login queued. Unlock to add it to your vault.")
                }
                return
            }
            if (!localFocused(owner)) return
            if (row != null && name == row.title && site == row.origin && username == row.user &&
                password.length() == 0 && key == null && !row.hasNotes && note.isNullOrEmpty()) {
                previous()
                return
            }
            val pass = CharArray(password.length())
            android.text.TextUtils.getChars(password.text, 0, pass.size, pass, 0)
            runLocalTask(owner, "Unlock to check the saved login.", pass, job = {
                session.save(row, name, site, username, pass, note, key)
            }) { rows ->
                if (rows == null) notice = "Check the authenticator setup key."
                else {
                    currentRows = rows
                    if (linked != null) linked() else localCategories("Logins")
                    syncChange()
                    notice = "Saved"
                }
            }
        }
        lateinit var submit: View
        submit = icon(bar, "Save", MaterialRoundedIcon.Check) {
            val mode = setup?.let { it.mode() } ?: LocalSecretMode.Keep
            if (row?.hasTotp == true && mode != LocalSecretMode.Keep) {
                popup(submit, listOf(NativeMenuAction(if (mode == LocalSecretMode.Clear) "Remove authenticator" else "Replace authenticator", 0, onClick = ::save)))
            } else save()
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
