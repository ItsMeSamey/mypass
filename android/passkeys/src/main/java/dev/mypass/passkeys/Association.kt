package dev.mypass.passkeys

import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetAddress
import java.net.Inet4Address
import java.net.Proxy
import java.util.concurrent.TimeUnit

internal object Association {
    private const val RELATION = "delegate_permission/common.get_login_creds"
    private const val MAX = 256 * 1024
    internal fun allowed(address: InetAddress): Boolean {
        if (address !is Inet4Address || address.isLoopbackAddress || address.isSiteLocalAddress ||
            address.isLinkLocalAddress || address.isMulticastAddress) return false
        val (a,b) = address.address.map { it.toInt() and 255 }
        return a in 1..223 && !(a == 100 && b in 64..127) &&
            !(a == 192 && b in setOf(0,88)) && !(a == 198 && b in setOf(18,19,51)) &&
            !(a == 203 && b == 0)
    }
    private val http = OkHttpClient.Builder().proxy(Proxy.NO_PROXY)
        .dns(object : Dns {
            override fun lookup(hostname: String) = Dns.SYSTEM.lookup(hostname).filter(::allowed)
        }).callTimeout(7,TimeUnit.SECONDS).followRedirects(false).followSslRedirects(false)
        .retryOnConnectionFailure(false).build()

    fun verify(options: Options, client: NativeClient): Boolean {
        val request = Request.Builder().url("https://${options.rp}/.well-known/assetlinks.json").build()
        return http.newCall(request).execute().use { response ->
            val body = response.body ?: return false
            if (response.code != 200 || body.contentType()?.let { it.type == "application" && it.subtype == "json" } != true ||
                body.contentLength() > MAX || body.source().request(MAX+1L)) return false
            matches(body.bytes(),client)
        }
    }

    fun matches(bytes: ByteArray, client: NativeClient): Boolean {
        if (bytes.size > MAX) return false
        val statements = json.readTree(bytes)
        val fingerprint = client.signer.decode(32..32).toHexString().uppercase().chunked(2).joinToString(":")
        return statements.isArray && statements.any { statement ->
            val target = statement.path("target")
            val relations = statement.path("relation")
            val pins = target.path("sha256_cert_fingerprints")
            relations.isArray && relations.any { it.textValue() == RELATION } &&
                target.path("namespace").textValue() == "android_app" &&
                target.path("package_name").textValue() == client.pkg &&
                pins.isArray && pins.any { it.textValue() == fingerprint }
        }
    }
}
