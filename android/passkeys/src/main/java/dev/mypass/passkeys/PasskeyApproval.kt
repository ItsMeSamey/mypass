package dev.mypass.passkeys

import android.app.Activity
import android.app.KeyguardManager
import android.content.Intent
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricPrompt
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.SystemClock
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.LinearLayout
import android.widget.ScrollView
import smallthingz.ui.components.*
import smallthingz.ui.reverb.ReverbDesign
import smallthingz.ui.text.NativeTypographyRole
import android.view.MotionEvent
import android.view.WindowManager
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.PublicKeyCredential
import androidx.credentials.provider.PendingIntentHandler
import java.util.concurrent.Executors

class PasskeyApproval : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val cancel = CancellationSignal()
    private var pending: Selection? = null
    private var key: DeviceKey? = null
    private val clock = Handler(android.os.Looper.getMainLooper())
    private val appearance = ReverbDesign.appearance.sharpControls()
    private val design by lazy { ReverbDesign.theme(this,NativeThemeMode.SYSTEM.isDark(resources.configuration)) }
    private val colors get() = design.palette
    private lateinit var page: LinearLayout
    private val controls = mutableListOf<AutoCloseable>()
    private var busy = false

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        setResult(RESULT_CANCELED)
        setRecentsScreenshotEnabled(false)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val request = Pending.take(intent.action)
        if (request == null || state != null) { finish(); return }
        pending = request
        val client = runCatching { request.verify(intent).also { verifyClient(it) } }.getOrNull()
        if (client == null || !live(request)) { finish(); return }
        clock.postDelayed({ finish() },request.deadline-SystemClock.elapsedRealtime())
        val task = if (request.options.create) "Create a passkey" else "Sign in with a passkey"
        page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            isSaveFromParentEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
            val pad = dp(NativeScreenSpacing.HORIZONTAL_DP)
            setPadding(pad,pad,pad,pad)
        }
        setNativeContentView(ScrollView(this).apply {
            isFillViewport = true
            setOnApplyWindowInsetsListener { view,insets ->
                val p = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(p.left,p.top,p.right,p.bottom)
                insets
            }
            addView(page,-1,-2)
        },colors,appearance)
        label(task,NativeTypographyRole.TITLE_LARGE)
        label(request.options.rp,NativeTypographyRole.TITLE_MEDIUM)
        label(client.pkg,NativeTypographyRole.BODY_MEDIUM)
        label("MyPass will contact the site to verify this app.",NativeTypographyRole.BODY_MEDIUM)
        action("Verify app",true) {
            if (!live(request)) { finish(); return@action }
            busy = true
            clear()
            page.addView(nativeActionSpinner(this,colors.onSurface),dp(32),dp(32))
            prepare(request,client,task)
        }
        action("Cancel",false) { finish() }
    }

    private fun dp(n: Int) = (n * design.density.density).toInt()
    private fun label(text: String, role: NativeTypographyRole) {
        page.addView(design.paragraph(this,text,role),LinearLayout.LayoutParams(-2,-2).apply {
            bottomMargin = dp(NativeScreenSpacing.CONTROL_GAP_DP)
        })
    }
    private fun action(title: String, primary: Boolean, run: () -> Unit) {
        val recipe = if (primary) appearance.buttons.filled else appearance.buttons.neutralText
        val button = NativeMaterialButtonView(this,recipe,design.density,design.fontResolver) {
            if (!busy && hasWindowFocus()) run()
        }.apply {
            filterTouchesWhenObscured = true
            bind(title,true,colors.buttonPalette.copy(accent=colors.onSurface,onAccent=colors.surface))
        }
        controls.add(button)
        page.addView(NativeButtonTouchTarget(button),-2,-2)
    }
    private fun clear() {
        controls.forEach { it.close() }
        controls.clear()
        if (::page.isInitialized) page.removeAllViews()
    }

    private fun live(request: Selection) = !isFinishing && !isDestroyed &&
        !cancel.isCanceled && Pending.active(request) &&
        getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false

    private fun prepare(request: Selection,client: NativeClient,task: String) {
        if (!live(request)) { finish(); return }
        worker.execute {
            val prepared = runCatching {
                check(Association.verify(request.options,client) && Pending.active(request))
                verifyClient(client)
                val key = DeviceKey(applicationContext,request.options,client)
                try { key.prepare(); key } catch (e: Exception) { key.close(); throw e }
            }.getOrNull()
            runOnUiThread {
                if (prepared == null || !live(request)) {
                    prepared?.close()
                    finish()
                    return@runOnUiThread
                }
                key = prepared
                val callback = object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = finish()
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val authorized = result.cryptoObject?.signature
                        if (authorized !== prepared.operation || !live(request)) { finish(); return }
                        worker.execute {
                            val response = runCatching {
                                verifyClient(client)
                                check(Pending.active(request))
                                prepared.complete(authorized)
                            }.getOrNull()
                            runOnUiThread { finishRequest(request,client,prepared,response) }
                        }
                    }
                }
                BiometricPrompt.Builder(this).setTitle(task).setSubtitle(request.options.rp)
                    .setAllowedAuthenticators(BIOMETRIC_STRONG).setConfirmationRequired(true)
                    .setNegativeButton("Cancel",mainExecutor) { _,_ -> finish() }
                    .build().authenticate(BiometricPrompt.CryptoObject(prepared.operation),cancel,mainExecutor,callback)
            }
        }
    }

    private fun finishRequest(request: Selection, client: NativeClient, device: DeviceKey, json: String?) {
        try {
            if (json == null || !live(request)) return
            runCatching {
                verifyClient(client)
                val result = Intent()
                if (request.options.create) {
                    PendingIntentHandler.setCreateCredentialResponse(result,CreatePublicKeyCredentialResponse(json))
                } else {
                    PendingIntentHandler.setGetCredentialResponse(result,GetCredentialResponse(PublicKeyCredential(json)))
                }
                check(live(request))
                device.publish()
                Pending.cancel(request)
                setResult(RESULT_OK,result)
            }
        } finally { finish() }
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (event.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0)
            return true
        return super.dispatchTouchEvent(event)
    }
    override fun onPause() {
        cancel.cancel()
        pending?.let { Pending.cancel(it) }
        key?.close()
        clear()
        finish()
        super.onPause()
    }
    override fun onDestroy() {
        cancel.cancel()
        pending?.let { Pending.cancel(it) }
        key?.close()
        clock.removeCallbacksAndMessages(null)
        clear()
        worker.shutdown()
        super.onDestroy()
    }
}
