package dev.mypass

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.util.TypedValue
import android.view.View

/** Remaining lifetime of the digits next to this ring, including non-30-second codes. */
internal class CodeTimer(context: Context, color: Int) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.color = color
        strokeWidth = 2 * resources.displayMetrics.density
        strokeCap = Paint.Cap.ROUND
        textAlign = Paint.Align.CENTER
        textSize = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 11f, resources.displayMetrics)
        isFakeBoldText = true
    }
    private var seconds = 0L
    private var fraction = 0f

    fun show(remaining: Long, period: Long) {
        seconds = (remaining + 999) / 1000
        fraction = remaining.toFloat() / period
        contentDescription = "$seconds seconds remaining"
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        val mid = width / 2f
        val pad = paint.strokeWidth
        paint.style = Paint.Style.STROKE
        paint.alpha = 44
        canvas.drawCircle(mid, mid, mid - pad, paint)
        paint.alpha = 255
        canvas.drawArc(pad, pad, width - pad, height - pad, -90f, 360 * fraction, false, paint)
        paint.style = Paint.Style.FILL
        val value = seconds.toString()
        val size = paint.textSize
        val available = width - 4 * pad
        val required = paint.measureText(value)
        if (required > available && available > 0) paint.textSize = size * available / required
        canvas.drawText(value, mid, mid - (paint.ascent() + paint.descent()) / 2, paint)
        paint.textSize = size
    }
}
