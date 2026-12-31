package dev.mypass
import smallthingz.ui.icons.MaterialRoundedIcon
import smallthingz.ui.icons.MaterialRoundedIconDrawable
import smallthingz.ui.icons.NativeGlyphView

import android.app.Activity
import android.app.KeyguardManager
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.service.autofill.Dataset
import android.text.InputType
import android.view.*
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.view.inputmethod.EditorInfo
import android.widget.LinearLayout
import android.widget.RemoteViews
import dev.mypass.passkeys.ApprovalScreen
import smallthingz.ui.components.*
import smallthingz.ui.reverb.ReverbDesign
import java.util.concurrent.Executors

/** Never reuse an unlocked session. Every request requires a fresh unlock and consent. */
class FillApproval : Activity() {
    private var grant: FillGrant? = null
    private val vault by lazy { LoginSession(applicationContext) }
    private val pins by lazy { NativePins(applicationContext) }
    private val worker = Executors.newSingleThreadExecutor()
    private val appearance = ReverbDesign.appearance.sharpControls()
    private val design by lazy { ReverbDesign.theme(this,NativeThemeMode.SYSTEM.isDark(resources.configuration)) }
    private val colors get() = design.palette
    private lateinit var ui: ApprovalScreen
    private val expiry = Runnable { finish() }
    private var master: NativeTextField? = null
    private var busy = false
    private val biometric by lazy { BiometricUnlock(this) }

    private fun valid(g: FillGrant) = !isFinishing && !isDestroyed && GrantSlot.active(g) &&
        callingActivity == g.app.component && selectedForFill() &&
        getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false &&
        resolveNative(g.app.component) == g.app

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        setResult(RESULT_CANCELED)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setRecentsScreenshotEnabled(false)
        val g = GrantSlot.claim(intent.action)
        grant = g
        if (state != null || g == null || !valid(g)) { finish(); return }
        ui = ApprovalScreen(this,"Unlock MyPass") { !busy }
        ui.page.postDelayed(expiry,g.expires-SystemClock.elapsedRealtime())
        gate(g)
    }

    private fun gate(g: FillGrant, error: Boolean = false) {
        clear()
        ui.heading("Unlock MyPass")
        ui.detail(ui.group(),"Requesting app",g.app.pkg)
        val field = appearance.compactField.createField(this,colors).apply {
            hint = "Master password"
            isSaveEnabled = false
            filterTouchesWhenObscured = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or EditorInfo.IME_ACTION_DONE
            setSingleLine()
        }
        master = field
        val row = LinearLayout(this)
        row.addView(field,LinearLayout.LayoutParams(0,-2,1f))
        val glyph = NativeGlyphView(this, MaterialRoundedIcon.Visibility, colors.onSurface, ::MaterialRoundedIconDrawable)
        val scale = design.density.density
        val eye = NativeStandardIconButtonView(this,scale,colors.onSurface,glyph,
            { scope, node -> glyph.bindDescriptionAccessibility(scope, { node(glyph) }, { !node(glyph).hidden }) },
            { ui.page })
        eye.filterTouchesWhenObscured = true
        fun mask(hidden: Boolean) {
            val cursor = field.selectionEnd
            field.transformationMethod = if (hidden) android.text.method.PasswordTransformationMethod.getInstance() else null
            field.setSelection(cursor.coerceIn(0,field.length()))
            val name = if (hidden) "Show password" else "Hide password"
            glyph.bindGlyph(if (hidden) MaterialRoundedIcon.Visibility else MaterialRoundedIcon.VisibilityOff,colors.onSurface)
            eye.visual.contentDescription = name
            eye.bindAction(scale,name,true,colors.onSurface) {
                if (master === field && hasWindowFocus() && !busy) mask(!hidden)
            }
            if (!hidden) field.postDelayed({ if (master === field) mask(true) },10_000)
        }
        mask(true)
        row.addView(eye,dp(48),dp(48))
        ui.group().addRow(row,NativeGroupLayout.LayoutParams(-1,-2))
        field.requestFocus()
        if (error) ui.label("Could not unlock the vault.")
        fun submit(pass: CharArray) {
            if (busy || !valid(g) || master !== field) {
                pass.fill('\u0000')
                return
            }
            waitForVault()
            worker.execute {
                val rows = try {
                    if (!GrantSlot.active(g)) return@execute
                    runCatching { vault.unlock(pass,false) }.getOrNull()
                } finally {
                    pass.fill('\u0000')
                    if (!GrantSlot.active(g)) vault.lock()
                }
                val candidates = rows?.let { pins.candidates(g,it) }
                runOnUiThread {
                    if (!valid(g)) { finish(); return@runOnUiThread }
                    if (candidates == null) gate(g,true)
                    else choose(g,candidates)
                }
            }
        }
        fun unlock() {
            if (!busy && !biometric.prompting && master === field && hasWindowFocus())
                submit(CharArray(field.length()) { field.text[it] })
        }
        field.setOnEditorActionListener { _, action, event ->
            val enter = event?.keyCode == KeyEvent.KEYCODE_ENTER
            if (action != EditorInfo.IME_ACTION_DONE && !enter) return@setOnEditorActionListener false
            if (event == null || event.action == KeyEvent.ACTION_UP) unlock()
            true
        }
        ui.action("Unlock") { unlock() }
        if (!error && biometric.enabled && biometric.available) field.post {
            if (valid(g) && master === field) biometric.authenticate({
                !isFinishing && !isDestroyed && master === field && GrantSlot.active(g)
            }) { pass ->
                if (pass != null) submit(pass)
            }
        }
    }

    private fun choose(g: FillGrant, rows: List<LoginRow>) {
        clear()
        ui.heading("Choose login")
        ui.detail(ui.group(),"Requesting app",g.app.pkg)
        if (rows.isEmpty()) {
            ui.label("No available app logins. Save a login without a website in MyPass.")
            return
        }
        val accounts = ui.group("Logins")
        for (row in rows) {
            ui.choice(accounts,row.title,row.user) {
                if (!valid(g)) { finish(); return@choice }
                clear()
                ui.heading("Fill this login?")
                val login = ui.group()
                ui.detail(login,"Login",row.title)
                ui.detail(login,"Username",row.user)
                val app = ui.group("Only for this app and signer")
                ui.detail(app,"Requesting app",g.app.pkg)
                ui.detail(app,"Signing certificate",g.app.signer.chunked(16).joinToString("\n"))
                ui.action("Confirm and fill") { release(g,row) }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun release(g: FillGrant, row: LoginRow) {
        if (!valid(g) || !hasWindowFocus() || !pins.allows(g.app,row)) { finish(); return }
        val confirmed = GrantSlot.confirm(g,row) ?: run { finish(); return }
        waitForVault()
        worker.execute {
            // Rust confirms the exact snapshot and item revision before revealing.
            val password = try {
                if (GrantSlot.confirmed(confirmed)) runCatching { vault.reveal(confirmed.row) }.getOrNull() else null
            } finally { vault.lock() }
            runOnUiThread {
                try {
                    if (password == null || !valid(g) || !hasWindowFocus() || !pins.pin(confirmed) ||
                        !valid(g) || !hasWindowFocus() || !GrantSlot.consumePinned(confirmed)) return@runOnUiThread
                    val label = RemoteViews(packageName,android.R.layout.simple_list_item_1)
                    label.setTextViewText(android.R.id.text1,"MyPass")
                    val result = Dataset.Builder(label)
                        .setValue(g.form.username,AutofillValue.forText(row.user))
                        .setValue(g.form.password,AutofillValue.forText(String(password)))
                        .build()
                    // Only Android's authenticated result contract carries the dataset.
                    setResult(RESULT_OK,Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT,result)
                        .putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET,true))
                } finally {
                    password?.fill('\u0000')
                    finish()
                }
            }
        }
    }

    private fun dp(n: Int) = (n * design.density.density).toInt()
    private fun waitForVault() {
        clear()
        busy = true
        ui.spinner()
    }
    private fun clear() {
        busy = false
        master?.text?.clear()
        master = null
        if (::ui.isInitialized) ui.clear()
    }
    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (event.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0)
            return true
        return super.dispatchTouchEvent(event)
    }
    override fun onPause() {
        biometric.cancel()
        grant?.let(GrantSlot::discard)
        if (::ui.isInitialized) ui.page.removeCallbacks(expiry)
        clear()
        vault.lock()
        finish()
        super.onPause()
    }
    override fun onDestroy() {
        grant?.let(GrantSlot::discard)
        worker.shutdown()
        super.onDestroy()
    }
}
