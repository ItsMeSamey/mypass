package dev.mypass
import android.app.Activity
import android.content.*
import android.os.*
import android.text.InputType
import android.view.*
import android.view.inputmethod.EditorInfo
import android.widget.*
import smallthingz.ui.components.NativeUiAppearance

class MainActivity : Activity() {
    private val model = Controller(RustCore.open())
    private val colors by lazy { NativeUiAppearance.Default.resolveColorScheme(this, true) }
    private val timer = Handler(Looper.getMainLooper())
    private val timeout = Runnable { lockNow() }
    private lateinit var page: LinearLayout
    private var draft: EditText? = null
    private var display: CharArray? = null
    private var revealed: TextView? = null
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setRecentsScreenshotEnabled(false)
        page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }
        setContentView(ScrollView(this).apply {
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
            addView(page)
        })
        home()
    }
    override fun onUserInteraction() {
        super.onUserInteraction()
        timer.removeCallbacks(timeout)
        timer.postDelayed(timeout, 90_000)
    }
    override fun onPause() {
        lockNow()
        super.onPause()
    }
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) hide()
    }
    override fun onDestroy() {
        timer.removeCallbacksAndMessages(null)
        super.onDestroy()
    }
    private fun lockNow() {
        timer.removeCallbacks(timeout)
        model.lock()
        home()
    }
    private fun hide() {
        revealed?.text = ""
        revealed = null
        display?.fill(0.toChar())
        display = null
    }
    private fun reset() {
        hide()
        draft?.text?.clear()
        draft = null
        page.removeAllViews()
        (page.parent as ScrollView).scrollTo(0, 0)
    }
    private fun label(value: String, size: Int = 15) =
        TextView(this).also {
            it.text = value
            it.textSize = size.toFloat()
            it.setTextColor(colors.onSurface)
            it.setPadding(0, dp(8), 0, dp(8))
            page.addView(it)
        }
    private fun action(value: String, enabled: Boolean = true, run: () -> Unit = {}) {
        page.addView(Button(this).apply {
            text = value
            isAllCaps = false
            isEnabled = enabled
            alpha = if (enabled) 1f else .55f
            filterTouchesWhenObscured = true
            backgroundTintList = android.content.res.ColorStateList.valueOf(colors.primaryContainer)
            setTextColor(colors.onPrimaryContainer)
            minimumHeight = dp(48)
            setOnClickListener { hide(); run() }
        }, LinearLayout.LayoutParams(-1, -2))
    }
    private fun field(name: String, value: String = "", sensitive: Boolean = false,
                      multi: Boolean = false) = EditText(this).apply {
        isSaveEnabled = false
        filterTouchesWhenObscured = true
        hint = name
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
            (if (sensitive) InputType.TYPE_TEXT_VARIATION_PASSWORD else 0) or
            (if (multi) InputType.TYPE_TEXT_FLAG_MULTI_LINE else 0)
        imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        setText(value)
        if (sensitive) draft = this
        page.addView(this)
    }
    private fun EditText.takeChars() = CharArray(length()).also {
        text.getChars(0, it.size, it, 0)
        text.clear()
    }
    private fun home() {
        reset()
        val s = model.state
        label("MyPass", 30)
        s.message?.let { label(it) }
        if (!s.unlocked) {
            label("Personal vault  ·  Locked", 19)
            val password = field("Master password", sensitive = true)
            password.isEnabled = s.available
            action("Unlock", s.available) {
                model.unlock(password.takeChars())
                onUserInteraction()
                home()
            }
            if (!s.available) label("Vault engine unavailable. Unlock is disabled.")
            return
        }
        action("Lock") { lockNow() }
        action(s.vault?.name ?: "Choose vault") {
            reset()
            label("Vaults", 26)
            s.vaults.forEach { v -> action(v.name) { model.choose(v.id); home() } }
            action("Cancel") { home() }
        }
        action("Central sync unavailable", false)
        if (s.vault == null) return
        action(if (s.trash) "Back to items" else "Trash") {
            model.showTrash(!s.trash)
            home()
        }
        if (s.trash) label("Trash  ·  Kept indefinitely", 19)
        else action("Add item") {
            reset()
            label("New item", 26)
            Kind.values().forEach { k ->
                action(k.name + if (k.editable) "" else " · unavailable", k.editable) {
                    edit(k, null)
                }
            }
            action("Cancel") { home() }
        }
        val search = field("Search titles and accounts", s.query)
        action("Search") { model.search(search.text.toString()); home() }
        if (s.items.isEmpty()) label("No matching items")
        s.items.forEach { item ->
            action((if (s.trash) "Restore · " else "") + item.title + "  ·  " + item.kind.name + "\nRevision " + item.ref.revision +
                if (item.account.isBlank()) "" else "\n" + item.account) {
                if (s.trash) {
                    model.restore(item.ref)
                    home()
                } else detail(item)
            }
        }
    }

    private fun detail(item: Item) {
        reset()
        label(item.title, 26)
        label("Revision " + item.ref.revision)
        label(item.kind.name + "  ·  " + item.account)
        val value = label("", 19)
        if (item.kind.editable) {
            action("Reveal for 10 seconds") {
                model.reveal(item.ref) { data ->
                    val chars = data.copyOf()
                    display = chars
                    revealed = value
                    value.setText(chars, 0, chars.size)
                    timer.postDelayed({ if (display === chars) hide() }, 10_000)
                }
                if (!model.state.unlocked || revealed == null) home()
            }
            action("Hide") {}
            label("Clipboard data can be read by other apps. Clearing is best effort.")
            action("Copy to system clipboard") {
                model.copy(item.ref) { copySecret(it) }
                home()
            }
            action("Edit") { edit(item.kind, item) }
        } else label("This item type is unavailable in this build.")
        action("Move to Trash") { model.trash(item.ref); home() }
        action("Back") { home() }
    }
    private fun edit(kind: Kind, item: Item?) {
        reset()
        label(kind.name, 26)
        val title = field("Title", item?.title.orEmpty())
        val account = field("Account or label", item?.account.orEmpty())
        val secret = field(when (kind) {
            Kind.LOGIN -> "Password"
            Kind.CARD -> "Card details"
            Kind.IDENTITY -> "Identity details"
            else -> "Private note"
        }, sensitive = true, multi = kind != Kind.LOGIN)
        if (item != null) label("Leave the private field empty to keep its value.")
        action("Save") {
            if (title.text.isBlank() || (item == null && secret.length() == 0)) {
                if (title.text.isBlank()) title.error = "Enter a title"
                else secret.error = "Enter a private value"
            } else {
                model.save(item?.ref, kind, title.text.toString(), account.text.toString(), secret.takeChars())
                home()
            }
        }
        action("Cancel") { home() }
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
