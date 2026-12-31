package dev.mypass.passkeys

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.os.SystemClock
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.exceptions.*
import androidx.credentials.provider.*
import java.util.UUID
import java.lang.ref.WeakReference

// Stable Chrome release only, from Google's published provider allowlist.
// https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
// Updates require review. No downloads, userdebug signatures or wildcard packages.
private const val CHROME = "com.android.chrome"
private const val RELEASE = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
private const val PRIVILEGED = """{"apps":[{"type":"android","info":{"package_name":"$CHROME",
    "signatures":[{"build":"release","cert_fingerprint_sha256":"$RELEASE"}]}}]}"""

internal fun CallingAppInfo.checkedClient(options: Options, hash: ByteArray?): NativeClient {
    val signer = signingInfo.apkContentsSigners.single().toByteArray().digest()
    if (!isOriginPopulated()) {
        require(hash == null)
        return NativeClient(packageName,signer.encode())
    }
    // Never fall back to app association when a delegated request is refused.
    val origin = requireNotNull(getOrigin(PRIVILEGED))
    require(packageName == CHROME && signer.toHexString().equals(RELEASE.replace(":",""),ignoreCase=true))
    return NativeClient(packageName,signer.encode(),WebRequest(options.rp,origin,requireNotNull(hash).encode()))
}

internal fun Context.verifyClient(client: NativeClient) {
    val info = packageManager.getPackageInfo(client.pkg,PackageManager.GET_SIGNING_CERTIFICATES)
    check(info.sharedUserId == null && info.applicationInfo?.enabled == true)
    val cert = requireNotNull(info.signingInfo).apkContentsSigners.single()
    check(cert.toByteArray().digest().encode() == client.signer)
}

internal class Selection(
    val options: Options,
    private val source: NativeClient?,
    private val signal: CancellationSignal,
    candidateHash: ByteArray? = null
) {
    // Android can omit caller information during query. A generic entry grants
    // nothing. Bind any hash seen now and always verify the final system request.
    private val offeredHash = candidateHash?.also { require(it.size == 32) }?.encode()
    val token = UUID.randomUUID().toString()
    val deadline = SystemClock.elapsedRealtime() + 90_000
    fun valid() = !signal.isCanceled && SystemClock.elapsedRealtime() < deadline
    fun retireOnCancellation() {
        // The platform may retain its query signal after a replacement;
        // don't retain an obsolete approval or clear a listener in-flight.
        val exact = WeakReference(this)
        signal.setOnCancelListener { exact.get()?.let { Pending.cancel(it) } }
    }
    fun verify(intent: Intent): NativeClient {
        val client = if (options.create) {
            val request = requireNotNull(PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent))
            val input = request.callingRequest as CreatePublicKeyCredentialRequest
            require(Options.parse(input.requestJson,true) == options)
            request.callingAppInfo.checkedClient(options,input.clientDataHash).also {
                require(input.origin == null || input.origin == it.web?.origin)
            }
        } else {
            val request = requireNotNull(PendingIntentHandler.retrieveProviderGetCredentialRequest(intent))
            val input = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().single()
            require(Options.parse(input.requestJson,false) == options)
            request.callingAppInfo.checkedClient(options,input.clientDataHash)
        }
        require(offeredHash == null || offeredHash == client.web?.hash)
        require(source == null || source == client)
        return client
    }
}

/** Mutable only for Android's final provider request. Never read app-supplied extras. */
internal object Pending {
    private var selected: Selection? = null
    private var selectedSender: PendingIntent? = null
    private var claimed = false
    fun offer(context: Context, request: Selection): PendingIntent {
        check(request.valid())
        // Android can wait for a running cancel callback while registering a
        // listener. Arm outside the owner monitor, then repeat admission.
        request.retireOnCancellation()
        return synchronized(this) {
            check(request.valid())
            val intent = Intent(context,PasskeyApproval::class.java).setAction(request.token)
            val sender = PendingIntent.getActivity(context,0,intent,
                PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_MUTABLE)
            // Cancellation before publication must not retire the prior approval.
            if (!request.valid()) {
                sender.cancel()
                error("Passkey request unavailable")
            }
            val previous = selectedSender
            selected = request
            selectedSender = sender
            claimed = false
            previous?.let { runCatching { it.cancel() } }
            sender
        }
    }
    @Synchronized fun take(token: String?): Selection? {
        val s = selected ?: return null
        if (claimed || s.token != token || !s.valid()) return null
        claimed = true
        return s
    }
    @Synchronized fun active(s: Selection) = selected === s && claimed && s.valid()
    @Synchronized fun cancel(s: Selection? = null) {
        if (s == null || s === selected) {
            val sender = selectedSender
            selected = null
            selectedSender = null
            claimed = false
            sender?.let { runCatching { it.cancel() } }
        }
    }
}

class NativePasskeys : CredentialProviderService() {
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse,CreateCredentialException>
    ) {
        if (cancellationSignal.isCanceled) return
        var offered: Selection? = null
        val result = runCatching {
            require(request is BeginCreatePublicKeyCredentialRequest)
            val options = Options.parse(request.requestJson,true)
            val client = request.callingAppInfo?.checkedClient(options,request.clientDataHash)
            val ticket = Selection(options,client,cancellationSignal,request.clientDataHash)
            val sender = Pending.offer(this,ticket)
            offered = ticket
            val entry = CreateEntry.Builder("My Pass",sender).build()
            BeginCreateCredentialResponse(listOf(entry))
        }.getOrNull()
        if (result == null || cancellationSignal.isCanceled) offered?.let { Pending.cancel(it) }
        if (!cancellationSignal.isCanceled) {
            if (result == null) callback.onError(CreateCredentialUnknownException())
            else callback.onResult(result)
        }
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse,GetCredentialException>
    ) {
        if (cancellationSignal.isCanceled) return
        var offered: Selection? = null
        val result = runCatching {
            val input = request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>().single()
            val options = Options.parse(input.requestJson,false)
            val client = request.callingAppInfo?.checkedClient(options,input.clientDataHash)
            val prefs = getSharedPreferences("passkeys",MODE_PRIVATE)
            val scope = client?.let(options::scope)
            require(hasVault() || prefs.all.keys.any { scope == null || it == scope || it.startsWith("$scope.") })
            val ticket = Selection(options,client,cancellationSignal,input.clientDataHash)
            val sender = Pending.offer(this,ticket)
            offered = ticket
            val entry = PublicKeyCredentialEntry.Builder(this,"MyPass",sender,input).build()
            BeginGetCredentialResponse(listOf(entry))
        }.getOrNull()
        if (result == null || cancellationSignal.isCanceled) offered?.let { Pending.cancel(it) }
        if (!cancellationSignal.isCanceled) callback.onResult(result ?: BeginGetCredentialResponse())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?,ClearCredentialException>
    ) {
        if (cancellationSignal.isCanceled) return
        Pending.cancel()
        if (!cancellationSignal.isCanceled) callback.onResult(null)
    }
}
