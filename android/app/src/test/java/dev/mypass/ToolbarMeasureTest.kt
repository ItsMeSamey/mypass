package dev.mypass

import android.view.View
import android.widget.LinearLayout
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ToolbarMeasureTest {
    @Test fun reflowSearchAndResizePreserveMeasuredTargets() {
        val context = RuntimeEnvironment.getApplication()
        val leading = LinearLayout(context).apply { minimumHeight = 72 }
        val actions = LinearLayout(context).apply {
            repeat(3) { addView(View(context), 48, 48) }
        }
        val bar = ToolbarLayout(leading, actions, 144)
        fun measure(width: Int) {
            bar.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
                View.MeasureSpec.makeMeasureSpec(600, View.MeasureSpec.AT_MOST))
            bar.layout(0, 0, width, bar.measuredHeight)
        }
        measure(288)
        assertEquals(144, leading.width)
        assertEquals(72, bar.height)
        measure(287)
        assertEquals(287, leading.width)
        assertEquals(120, bar.height)
        assertEquals(144, actions.width)
        actions.visibility = View.GONE
        measure(287)
        assertEquals(287, leading.width)
        assertEquals(72, bar.height)
        actions.visibility = View.VISIBLE
        measure(120)
        assertEquals(144, actions.width)
        assertEquals(120, (actions.parent as View).width)
        measure(360)
        assertEquals(216, leading.width)
        assertEquals(72, bar.height)
    }
}
