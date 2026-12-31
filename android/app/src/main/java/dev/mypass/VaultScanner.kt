package dev.mypass

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.graphics.Rect
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.WindowManager
import android.widget.FrameLayout
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.CameraState
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import de.markusfisch.android.zxingcpp.ZxingCpp
import de.markusfisch.android.zxingcpp.ZxingCpp.BarcodeFormat
import java.util.concurrent.Executors

/** A single foreground scan. No intent, saved state, gallery write or clipboard. */
internal class VaultScanner(
    private val activity: Activity,
    private val authenticator: Boolean,
    private val onError: (String) -> Unit,
    private val onResult: (format: String, payload: String) -> Unit
) : FrameLayout(activity), LifecycleOwner, AutoCloseable {
    private val registry = LifecycleRegistry(this)
    override val lifecycle: Lifecycle get() = registry
    private val worker = Executors.newSingleThreadExecutor()
    private val preview = PreviewView(activity).apply {
        implementationMode = PreviewView.ImplementationMode.COMPATIBLE
        scaleType = PreviewView.ScaleType.FILL_CENTER
    }
    private var camera: Camera? = null
    private var analysis: ImageAnalysis? = null
    private var closed = false
    private var asked = false
    @Volatile private var visit: Any? = null
    private val pinch = ScaleGestureDetector(activity, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
        private var zoom = 1f
        override fun onScaleBegin(detector: ScaleGestureDetector): Boolean {
            zoom = camera?.cameraInfo?.zoomState?.value?.zoomRatio ?: return false
            return true
        }
        override fun onScale(detector: ScaleGestureDetector): Boolean {
            val current = camera ?: return false
            val limits = current.cameraInfo.zoomState.value ?: return false
            zoom = (zoom * detector.scaleFactor).coerceIn(limits.minZoomRatio, limits.maxZoomRatio)
            current.cameraControl.setZoomRatio(zoom)
            return true
        }
    })

    init {
        activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        isSaveEnabled = false
        isSaveFromParentEnabled = false
        filterTouchesWhenObscured = true
        contentDescription = "Camera preview. Pinch to zoom."
        addView(preview, -1, -1)
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (!onFilterTouchEventForSecurity(event)) return false
        if (event.pointerCount > 1) parent?.requestDisallowInterceptTouchEvent(true)
        pinch.onTouchEvent(event)
        return true
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        if (closed) return
        registry.currentState = Lifecycle.State.CREATED
        // Wait until the new screen has attached and the toolbar owns focus.
        post { update() }
    }

    override fun onDetachedFromWindow() {
        close()
        super.onDetachedFromWindow()
    }

    override fun onVisibilityAggregated(isVisible: Boolean) {
        super.onVisibilityAggregated(isVisible)
        if (isVisible) post { update() } else suspendCamera()
    }

    override fun onWindowFocusChanged(hasWindowFocus: Boolean) {
        super.onWindowFocusChanged(hasWindowFocus)
        if (hasWindowFocus) post { update() } else suspendCamera()
    }

    private fun foreground() = !closed && isAttachedToWindow && isShown && hasWindowFocus() &&
        windowVisibility == VISIBLE && !activity.isFinishing && !activity.isDestroyed

    private fun permitted() = activity.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    private fun update() {
        if (!foreground() || visit != null) return
        if (!permitted()) {
            if (asked) {
                if (!waitingForPermission) fail("Allow camera access in Settings to scan.")
                return
            }
            asked = true
            waitingForPermission = true
            runCatching { activity.requestPermissions(arrayOf(Manifest.permission.CAMERA), 0x4d50) }
                .onFailure { fail("Camera permission unavailable.") }
            // A permanent denial may complete without a visible permission window.
            postDelayed({ if (waitingForPermission && foreground()) {
                waitingForPermission = false
                update()
            } }, 1500)
            return
        }
        val token = Any()
        visit = token
        registry.currentState = Lifecycle.State.RESUMED
        // LifecycleRegistry resumes the already bound use cases after focus loss.
        if (camera != null || closed) return
        val future = runCatching { ProcessCameraProvider.getInstance(activity) }
            .getOrElse { return fail("Camera unavailable.") }
        future.addListener({
            if (visit !== token || !foreground()) return@addListener
            runCatching { bindCamera(future.get()) }
                .onFailure { fail("Camera unavailable. Close other camera apps and try again.") }
        }, activity.mainExecutor)
    }

    private var waitingForPermission = false

    private fun bindCamera(provider: ProcessCameraProvider) {
        val selector = if (provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA))
            CameraSelector.DEFAULT_BACK_CAMERA else CameraSelector.DEFAULT_FRONT_CAMERA
        val feed = Preview.Builder().build().also { it.surfaceProvider = preview.surfaceProvider }
        val frames = ImageAnalysis.Builder()
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .build()
        analysis = frames
        val options = ZxingCpp.ReaderOptions(
            formats = if (authenticator) setOf(BarcodeFormat.QRCode)
                else setOf(BarcodeFormat.QRCode, BarcodeFormat.Code128, BarcodeFormat.EAN13),
            tryHarder = true, tryRotate = true, tryInvert = true, maxNumberOfSymbols = 1,
            textMode = ZxingCpp.TextMode.PLAIN
        )
        frames.setAnalyzer(worker) { image ->
            try {
                val token = visit ?: return@setAnalyzer
                val plane = image.planes.firstOrNull() ?: return@setAnalyzer
                val hits = ZxingCpp.readYBuffer(plane.buffer, plane.rowStride,
                    Rect(0, 0, image.width, image.height), image.imageInfo.rotationDegrees, options)
                    ?: return@setAnalyzer
                try {
                    val hit = hits.firstOrNull { it.error == null && it.text.isNotEmpty() } ?: return@setAnalyzer
                    val format = when (hit.format) {
                        BarcodeFormat.QRCode, BarcodeFormat.QRCodeModel1, BarcodeFormat.QRCodeModel2 -> "QR_CODE"
                        BarcodeFormat.Code128 -> "CODE_128"
                        BarcodeFormat.EAN13 -> "EAN_13"
                        else -> return@setAnalyzer
                    }
                    if (authenticator && format != "QR_CODE") return@setAnalyzer
                    val text = hit.text
                    activity.mainExecutor.execute {
                        if (visit === token && foreground() && permitted()) {
                            close()
                            onResult(format, text)
                        }
                    }
                } finally {
                    hits.forEach { it.rawBytes.fill(0) }
                }
            } catch (_: Exception) {
                // An incomplete frame cannot complete a scan.
            } catch (_: LinkageError) {
                activity.mainExecutor.execute { if (foreground()) fail("Scanner unavailable.") }
            } finally {
                image.close()
            }
        }
        val bound = provider.bindToLifecycle(this, selector, feed, frames)
        camera = bound
        bound.cameraInfo.cameraState.observe(this) { state ->
            if (foreground() && state.error?.type == CameraState.ErrorType.CRITICAL)
                fail("Camera unavailable. Check camera access in Settings.")
        }
    }

    private fun fail(message: String) {
        if (closed) return
        close()
        onError(message)
    }

    private fun suspendCamera() {
        waitingForPermission = false
        visit = null
        if (registry.currentState.isAtLeast(Lifecycle.State.STARTED))
            registry.currentState = Lifecycle.State.CREATED
    }

    override fun close() {
        if (closed) return
        closed = true
        suspendCamera()
        analysis?.clearAnalyzer()
        analysis = null
        camera = null
        if (registry.currentState == Lifecycle.State.CREATED) registry.currentState = Lifecycle.State.DESTROYED
        worker.shutdown()
    }
}
