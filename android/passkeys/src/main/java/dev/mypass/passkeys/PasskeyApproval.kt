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
    @Volatile private var vault: VaultPasskeys? = null
    private val clock = Handler(android.os.Looper.getMainLooper())
    private lateinit var ui: ApprovalScreen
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
        ui = ApprovalScreen(this,task) { !busy }
        summary(request,client)
        if (request.options.create && !hasVault()) ui.label("This passkey stays on this device. It will not sync.")
        if (client.web == null) ui.label("My Pass will contact the site to verify this app.")
        ui.action(if (client.web == null) "Verify app" else "Continue") {
            if (!live(request)) { finish(); return@action }
            busy = true
            clear()
            ui.spinner()
            prepare(request,client,task)
        }
    }

    private fun summary(request: Selection, client: NativeClient, account: String? = request.options.account) {
        val group = ui.group()
        ui.detail(group,"Website",request.options.rp)
        ui.detail(group,"Requesting app",client.web?.let { it.origin + " · Chrome" } ?: client.pkg)
        if (!account.isNullOrBlank()) ui.detail(group,"Account",account)
    }

    private fun clear() {
        if (::ui.isInitialized) ui.clear()
    }

    private fun live(request: Selection) = !isFinishing && !isDestroyed &&
        !cancel.isCanceled && Pending.active(request) &&
        getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false

    private fun prepare(request: Selection, client: NativeClient, task: String) {
        worker.execute {
            val keys = runCatching {
                if (client.web == null) check(Association.verify(request.options,client))
                check(Pending.active(request))
                verifyClient(client)
                if (request.options.create) emptyList() else
                    SavedKey.load(applicationContext,request.options,client).filter { it.record.accepts(request.options) }
            }.getOrNull()
            runOnUiThread {
                if (!live(request)) { finish(); return@runOnUiThread }
                if (keys == null) return@runOnUiThread problem("Could not verify this app with the site.")
                clear()
                busy = false
                summary(request,client)
                val available = hasVault()
                if (request.options.create) {
                    val destinations = ui.group("Save passkey in")
                    if (available) ui.choice(destinations,"My Pass","Syncs when My Sync is connected") {
                        unlockVault(request,client)
                    }
                    ui.choice(destinations,"This device only","Does not sync") { device(request,client,task,null) }
                    return@runOnUiThread
                }
                if (!available && keys.isEmpty()) return@runOnUiThread ui.label("No matching passkey.")
                val accounts = ui.group("Choose a passkey")
                keys.forEachIndexed { index, saved ->
                    ui.choice(accounts,saved.name.ifBlank { "Device passkey ${index + 1}" },"This device") {
                        device(request,client,task,saved)
                    }
                }
                if (available) ui.choice(accounts,"My Pass","Choose a vault passkey") { unlockVault(request,client) }
            }
        }
    }

    private fun problem(message: String) {
        clear()
        busy = false
        ui.label(message)
    }

    private fun prompt(request: Selection, task: String, signature: java.security.Signature?,
                       verified: () -> Unit) {
        if (!live(request)) { finish(); return }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            private var consumed = false
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = finish()
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (consumed || !live(request) ||
                    result.authenticationType != BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC ||
                    result.cryptoObject?.signature !== signature) { finish(); return }
                consumed = true
                verified()
            }
        }
        runCatching {
            val prompt = BiometricPrompt.Builder(this).setTitle(task).setSubtitle(request.options.rp)
                .setAllowedAuthenticators(BIOMETRIC_STRONG).setConfirmationRequired(true)
                .setNegativeButton("Cancel",mainExecutor) { _,_ -> finish() }.build()
            if (signature != null) prompt.authenticate(BiometricPrompt.CryptoObject(signature),cancel,mainExecutor,callback)
            else prompt.authenticate(cancel,mainExecutor,callback)
        }.onFailure { finish() }
    }

    private fun device(request: Selection, client: NativeClient, task: String, saved: SavedKey?) {
        if (!live(request)) { finish(); return }
        busy = true
        clear()
        summary(request,client,saved?.name ?: request.options.account)
        ui.spinner()
        worker.execute {
            val prepared = runCatching {
                verifyClient(client)
                check(Pending.active(request))
                val device = DeviceKey(applicationContext,request.options,client,saved)
                try { device.prepare(); device } catch (e: Exception) { device.close(); throw e }
            }.getOrNull()
            runOnUiThread {
                if (!live(request)) { prepared?.close(); finish(); return@runOnUiThread }
                if (prepared == null) return@runOnUiThread problem("Passkey unavailable or already registered.")
                key = prepared
                prompt(request,task,prepared.operation) {
                    worker.execute {
                        val response = runCatching {
                            verifyClient(client)
                            check(Pending.active(request))
                            prepared.complete(prepared.operation)
                        }.getOrNull()
                        runOnUiThread { finishRequest(request,client,prepared,response) }
                    }
                }
            }
        }
    }

    private fun android.widget.EditText.takePassword() = CharArray(length()).also {
        android.text.TextUtils.getChars(text,0,it.size,it,0)
        text.clear()
    }

    private fun unlockVault(request: Selection, client: NativeClient) {
        clear()
        ui.heading("Unlock My Pass")
        summary(request,client)
        val field = ui.password("My Pass vault password")
        ui.action("Unlock My Pass") {
            if (!live(request) || field.length() == 0) return@action
            val password = field.takePassword()
            busy = true
            clear()
            summary(request,client)
            ui.spinner()
            worker.execute {
                val choices = runCatching {
                    verifyClient(client)
                    if (request.options.create && request.options.ids.isNotEmpty()) {
                        check(SavedKey.load(applicationContext,request.options,client).none { it.record.id in request.options.ids })
                    }
                    val actor = VaultPasskeys(applicationContext)
                    vault = actor
                    if (!Pending.active(request)) { actor.close(); error("Expired") }
                    if (request.options.create) {
                        actor.prepare(password,VaultRegistration(request.options,client))
                        emptyList()
                    } else actor.discover(password,VaultRequest(request.options,client))
                }.also { password.fill('\u0000') }.getOrNull()
                runOnUiThread {
                    if (!live(request)) { finish(); return@runOnUiThread }
                    if (request.options.create) {
                        if (choices != null) return@runOnUiThread createVaultKey(request,client)
                        vault?.close()
                        return@runOnUiThread problem("Could not open My Pass or this passkey is already registered.")
                    }
                    if (choices.isNullOrEmpty()) {
                        vault?.close()
                        problem(if (choices == null) "Could not open My Pass." else "No matching passkey in My Pass.")
                        return@runOnUiThread
                    }
                    clear()
                    busy = false
                    ui.heading("Choose a passkey")
                    summary(request,client)
                    val accounts = ui.group("My Pass")
                    choices.forEachIndexed { index, choice ->
                        ui.choice(accounts,choice.name.ifBlank { "Passkey ${index + 1}" },"My Pass") {
                            selectVault(request,client,choice)
                        }
                    }
                }
            }
        }
    }

    private fun createVaultKey(request: Selection, client: NativeClient) {
        val actor = vault ?: return finish()
        ui.heading("Save passkey in My Pass")
        prompt(request,"Save passkey in My Pass",null) {
            worker.execute {
                val response = runCatching {
                    verifyClient(client)
                    check(Pending.active(request) && actor === vault && !cancel.isCanceled)
                    actor.publishAfterVerification()
                }.also { actor.close() }.getOrNull()
                runOnUiThread {
                    if (response == null && live(request))
                        problem("Could not save this passkey. Reopen My Pass and try again.")
                    else finishRequest(request,client,null,response)
                }
            }
        }
    }

    private fun selectVault(request: Selection, client: NativeClient, choice: VaultChoice) {
        clear()
        ui.heading("Sign in with a passkey")
        summary(request,client,choice.name)
        val proof = if (choice.reprompt) ui.password("My Pass vault password") else null
        fun sign() {
            if (!live(request) || proof?.length() == 0) return
            busy = true
            // The exact selected request and actor are captured here. No UV flag
            // travels over IPC and no other code path can issue this assertion.
            val actor = vault ?: return finish()
            prompt(request,"Sign in with a passkey",null) {
                val password = proof?.takePassword()
                worker.execute {
                    val response = runCatching {
                        verifyClient(client)
                        check(Pending.active(request) && actor === vault)
                        actor.assertAfterVerification(choice,password)
                    }.also { password?.fill('\u0000'); actor.close() }.getOrNull()
                    runOnUiThread { finishRequest(request,client,null,response) }
                }
            }
        }
        if (proof == null) sign() else ui.action("Verify and sign in",::sign)
    }

    private fun finishRequest(request: Selection, client: NativeClient, device: DeviceKey?, json: String?) {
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
                if (request.options.create) device?.publish()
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
        vault?.close()
        clear()
        finish()
        super.onPause()
    }
    override fun onDestroy() {
        cancel.cancel()
        pending?.let { Pending.cancel(it) }
        key?.close()
        vault?.close()
        clock.removeCallbacksAndMessages(null)
        clear()
        worker.shutdown()
        super.onDestroy()
    }
}
