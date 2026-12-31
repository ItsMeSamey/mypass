package dev.mypass.passkeys

import android.app.Activity
import android.text.InputType
import android.view.*
import android.view.inputmethod.EditorInfo
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import smallthingz.ui.components.*
import smallthingz.ui.icons.MaterialRoundedIcon
import smallthingz.ui.icons.MaterialRoundedIconDrawable
import smallthingz.ui.icons.NativeGlyphView
import smallthingz.ui.reverb.ReverbDesign
import smallthingz.ui.text.NativeTypographyRole.*
import smallthingz.ui.text.style.TextOverflow

/** Shared presentation only. The calling activity owns request validation and consent. */
class ApprovalScreen(private val activity: Activity, title: String, private val ready: () -> Boolean) {
    private val appearance = ReverbDesign.appearance.sharpControls()
    private val dark = NativeThemeMode.SYSTEM.isDark(activity.resources.configuration)
    private val design = ReverbDesign.theme(activity,dark)
    private val colors = design.palette
    private val scale = design.density.density
    private val controls = mutableListOf<AutoCloseable>()
    private val root = FrameLayout(activity)
    private val heading = design.paragraph(activity,title,TITLE_LARGE)
    private val scroll = ScrollView(activity)
    val page = LinearLayout(activity)
    private fun dp(n: Int) = (n * scale).toInt()
    private fun active() = activity.hasWindowFocus() && !activity.isFinishing && !activity.isDestroyed

    init {
        root.isSaveFromParentEnabled = false
        root.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        root.importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        root.setOnApplyWindowInsetsListener { view,insets ->
            val p = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or
                WindowInsets.Type.ime())
            view.setPadding(p.left,p.top,p.right,p.bottom)
            insets
        }
        val frame = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
        val width = if (activity.resources.configuration.screenWidthDp > 620) dp(620) else -1
        root.addView(frame,FrameLayout.LayoutParams(width,-1,Gravity.CENTER_HORIZONTAL))
        val bar = LinearLayout(activity).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPaddingRelative(dp(14),dp(8),dp(14),0)
        }
        frame.addView(bar,-1,-2)
        val close = icon(MaterialRoundedIcon.Close)
        close.visual.contentDescription = "Cancel"
        close.visual.tooltipText = "Cancel"
        close.bindAction(scale,"Cancel",true,colors.onSurface) { if (active()) activity.finish() }
        bar.addView(close,dp(48),dp(48))
        heading.isAccessibilityHeading = true
        heading.setTextLayout(maxLines = 1, overflow = TextOverflow.Ellipsis)
        bar.addView(heading,LinearLayout.LayoutParams(0,-2,1f))
        frame.addView(scroll,LinearLayout.LayoutParams(-1,0,1f))
        scroll.isFillViewport = true
        page.orientation = LinearLayout.VERTICAL
        page.setPaddingRelative(dp(14),dp(8),dp(14),dp(16))
        scroll.addView(page,-1,-2)
        activity.setNativeContentView(root,colors,appearance)
        val light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
            WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        activity.window.insetsController?.setSystemBarsAppearance(if (dark) 0 else light,light)
    }

    private fun icon(mark: MaterialRoundedIcon): NativeStandardIconButtonView {
        val glyph = NativeGlyphView(activity,mark,colors.onSurface,::MaterialRoundedIconDrawable)
        return NativeStandardIconButtonView(activity,scale,colors.onSurface,glyph,
            { scope,node -> glyph.bindDescriptionAccessibility(scope,{ node(glyph) },{ !node(glyph).hidden }) },
            { root }).apply { filterTouchesWhenObscured = true }
    }

    fun heading(title: String) { heading.setText(title) }

    fun label(text: String) {
        page.addView(design.paragraph(activity,text,BODY_MEDIUM),LinearLayout.LayoutParams(-1,-2).apply {
            bottomMargin = dp(12)
        })
    }

    fun group(title: String? = null): NativeGroupLayout {
        if (title != null) page.addView(design.paragraph(activity,title,LABEL_LARGE).apply {
            isAccessibilityHeading = true
            setPaddingRelative(dp(12),dp(8),0,dp(4))
        },-1,-2)
        return appearance.groupSurfaces.settingsGroup.run {
            create(activity).also {
                bindImmediately(it,colors)
                page.addView(it,LinearLayout.LayoutParams(-1,-2).apply { bottomMargin = dp(12) })
            }
        }
    }

    private fun NativeGroupLayout.append(child: View) =
        addRow(child,NativeGroupLayout.LayoutParams(-1,-2).apply { dividerTop = childCount > 0 })

    // Full wrapping for security-sensitive identities, including origins and signing certificates.
    fun detail(group: NativeGroupLayout, name: String, value: String) {
        group.append(LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPaddingRelative(dp(16),dp(10),dp(16),dp(10))
            addView(design.paragraph(activity,name,LABEL_LARGE),-1,-2)
            addView(design.paragraph(activity,value,BODY_LARGE),-1,-2)
        })
    }

    fun choice(group: NativeGroupLayout, title: String, detail: String, select: () -> Unit) {
        val row = NativeSettingsRow(activity,colors.settingsControls)
        row.filterTouchesWhenObscured = true
        row.bind(title,detail,value = "›") {
            if (row.isAttachedToWindow && active() && ready()) select()
        }
        group.append(row)
    }

    fun password(hint: String): NativeTextField {
        val field = appearance.compactField.createField(activity,colors).apply {
            this.hint = hint
            isSaveEnabled = false
            filterTouchesWhenObscured = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            setSingleLine()
            appearance.compactField.bind(this,colors)
        }
        group().append(field)
        controls.add(AutoCloseable { field.text.clear() })
        return field
    }

    fun action(title: String, submit: () -> Unit) {
        lateinit var button: NativeMaterialButtonView
        button = NativeMaterialButtonView(activity,appearance.buttons.filled,design.density,design.fontResolver) {
            if (button.isAttachedToWindow && active() && ready()) submit()
        }.apply {
            filterTouchesWhenObscured = true
            bind(title,true,colors.buttonPalette.copy(accent=colors.onSurface,onAccent=colors.surface))
        }
        controls.add(button)
        page.addView(button,-1,dp(48))
    }

    fun spinner() {
        page.addView(nativeActionSpinner(activity,colors.onSurface),LinearLayout.LayoutParams(dp(32),dp(32)).apply {
            gravity = Gravity.CENTER_HORIZONTAL
        })
    }

    fun clear() {
        if (page.hasFocus()) {
            page.clearFocus()
            activity.window.insetsController?.hide(WindowInsets.Type.ime())
        }
        controls.forEach { it.close() }
        controls.clear()
        page.removeAllViews()
        scroll.scrollTo(0,0)
    }
}
