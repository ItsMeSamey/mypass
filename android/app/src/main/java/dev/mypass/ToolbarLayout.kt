package dev.mypass

import android.view.Gravity
import android.view.View
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import kotlin.math.roundToInt

internal fun toolbarTarget(density: Float) = (48f * density).roundToInt()

internal fun stackToolbar(width: Int, leadingMinimum: Int, actionsWidth: Int) =
    actionsWidth > 0 && width < leadingMinimum + actionsWidth

/** Wrap actions as a group before sacrificing the title. Allow scrolling on very narrow windows. */
internal class ToolbarLayout(
    leading: LinearLayout,
    private val actions: View,
    private val leadingMinimum: Int,
) : LinearLayout(leading.context) {
    private val leadParams = LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f)
    private val strip = HorizontalScrollView(context).apply {
        isHorizontalScrollBarEnabled = false
        addView(actions)
    }

    init {
        gravity = Gravity.CENTER_VERTICAL or Gravity.END
        isBaselineAligned = false
        addView(leading, leadParams)
        addView(strip, LayoutParams.WRAP_CONTENT, LayoutParams.WRAP_CONTENT)
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val natural = MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED)
        if (actions.visibility != GONE) actions.measure(natural, natural)
        val available = MeasureSpec.getSize(widthMeasureSpec) - paddingLeft - paddingRight
        val stack = stackToolbar(available, leadingMinimum,
            if (actions.visibility == GONE) 0 else actions.measuredWidth)
        orientation = if (stack) VERTICAL else HORIZONTAL
        leadParams.width = if (stack) LayoutParams.MATCH_PARENT else 0
        leadParams.weight = if (stack) 0f else 1f
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
    }
}
