package dev.mypass

import java.util.Base64

/** Local Google Authenticator export. No network or storage. Call clear()
 * on cancellation, lock and after confirmation, including partial failures. */
internal class AuthenticatorTransfer {
    class Account(val issuer: String, val account: String, val seed: CharArray, val settings: TotpEnrollment) {
        fun setupUri(): String {
            check(seed.none { it == '\u0000' })
            fun escape(text: String) = java.net.URLEncoder.encode(text, "UTF-8").replace("+", "%20")
            return buildString {
                append("otpauth://totp/").append(escape(issuer)).append(':').append(escape(account))
                append("?secret=").append(seed).append("&issuer=").append(escape(issuer))
                append("&algorithm=").append(settings.algorithm)
                append("&digits=").append(settings.digits).append("&period=").append(settings.period)
            }
        }

        fun clear() = seed.fill('\u0000')
        override fun toString() = "Account(redacted)"
    }

    private class Page {
        val accounts = mutableListOf<Account>()
        var unsupported = 0
        fun clear() = accounts.forEach(Account::clear)
    }

    private val pages = sortedMapOf<Int, Page>()
    private var batch = 0
    var expected = 0
        private set
    val received get() = pages.size
    val complete get() = received > 0 && received == expected
    val unsupported get() = pages.values.sumOf { it.unsupported }
    val entries: List<Account> get() = if (complete) pages.values.flatMap { it.accounts } else emptyList()

    fun clear() {
        pages.values.forEach(Page::clear)
        pages.clear()
        batch = 0
        expected = 0
    }

    companion object {
        /** A login has just one setup key. Never guess among several accounts. */
        fun setupFromQr(text: String): String? {
            val transfer = AuthenticatorTransfer()
            return try {
                transfer.add(text)
                val entry = transfer.entries.singleOrNull() ?: return null
                if (transfer.unsupported != 0) return null
                if (text.startsWith("otpauth://totp/")) text else entry.setupUri()
            } catch (_: IllegalArgumentException) {
                null
            } finally { transfer.clear() }
        }
    }

    fun add(uri: String) {
        if (uri.startsWith("otpauth://", ignoreCase = true)) {
            require(pages.isEmpty())
            val page = Page()
            val entry = try { single(uri) } catch (_: Exception) {
                throw IllegalArgumentException("Invalid setup QR")
            }
            if (entry == null) page.unsupported++ else page.accounts.add(entry)
            pages[0] = page
            expected = 1
            return
        }
        val bytes = payload(uri)
        val page = Page()
        try {
            val message = Reader(bytes)
            var version = 0
            var size = 0
            var index = 0
            var id = 0
            while (message.more) when (message.tag(repeated = 10)) {
                10 -> {
                    require(page.accounts.size + page.unsupported < 64)
                    val account = message.child().account()
                    if (account == null) page.unsupported++ else page.accounts.add(account)
                }
                16 -> version = message.int()
                24 -> size = message.int()
                32 -> index = message.int()
                40 -> id = message.int()
                else -> throw IllegalArgumentException()
            }
            require(version == 1 && size in 1..64 && index in 0 until size)
            require(page.accounts.isNotEmpty() || page.unsupported > 0)
            require(index !in pages && (pages.isEmpty() || size == expected && id == batch))
            batch = id
            expected = size
            pages[index] = page
        } catch (e: Exception) {
            page.clear()
            throw IllegalArgumentException("Invalid or duplicate transfer page")
        } finally { bytes.fill(0) }
    }

    private fun single(raw: String): Account? {
        require(raw.length <= 4096)
        val uri = java.net.URI(raw)
        require(uri.rawFragment == null && uri.rawPath.startsWith('/'))
        if (uri.rawAuthority.equals("hotp", true)) return null
        require(uri.rawAuthority.equals("totp", true))
        fun decode(value: String) = java.net.URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")
        val params = mutableMapOf<String, String>()
        for (pair in requireNotNull(uri.rawQuery).split('&')) {
            val key = pair.substringBefore('=')
            require(key in setOf("issuer", "algorithm", "digits", "period", "secret"))
            require('=' in pair && params.put(key, decode(pair.substringAfter('='))) == null)
        }
        val label = decode(uri.rawPath.drop(1)).trim()
        val prefix = label.substringBefore(':', "").trim()
        val supplied = params["issuer"].orEmpty().trim()
        require(prefix.isEmpty() || supplied.isEmpty() || prefix == supplied)
        val issuer = supplied.ifEmpty { prefix }.ifEmpty { label }
        val account = label.substringAfter(':').trim()
        for (text in listOf(issuer, account)) {
            require(text.isNotBlank() && text.toByteArray().size <= 512)
            require(text.none { it.isISOControl() || it == '�' || it in '‪'..'‮' || it in '⁦'..'⁩' })
        }
        val settings = TotpEnrollment.parse((params["algorithm"] ?: "SHA1").uppercase(),
            params["digits"] ?: "6", params["period"] ?: "30") ?: return null
        val encoded = requireNotNull(params["secret"])
        val seed = encoded.trimEnd('=').uppercase()
        require(seed.length in 16..205 && (encoded.length == seed.length || encoded.length == (seed.length + 7) / 8 * 8))
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        require(seed.all { it in alphabet })
        val unused = seed.length * 5 % 8
        require(unused < 5 && (alphabet.indexOf(seed.last()) and ((1 shl unused) - 1)) == 0)
        return Account(issuer, account, seed.toCharArray(), settings)
    }

    // Google uses standard Base64 in a percent-encoded query value. A literal
    // '+' is data and must not be translated to a space by form decoding.
    private fun payload(uri: String): ByteArray {
        val prefix = "otpauth-migration://offline?data="
        require(uri.length in (prefix.length + 1)..4096 && uri.startsWith(prefix))
        val encoded = ByteArray(uri.length - prefix.length)
        try {
            var pos = prefix.length
            var n = 0
            while (pos < uri.length) {
                val c = uri[pos++]
                val value = if (c == '%') {
                    require(pos + 2 <= uri.length)
                    (uri[pos++].digitToInt(16) shl 4) or uri[pos++].digitToInt(16)
                } else c.code
                require(value in 33..126)
                encoded[n++] = value.toByte()
            }
            val exact = encoded.copyOf(n)
            return try { Base64.getDecoder().decode(exact) } finally { exact.fill(0) }
        } catch (_: Exception) { throw IllegalArgumentException("Invalid transfer QR") }
        finally { encoded.fill(0) }
    }

    /** Strict protobuf subset. Nested fields share the original wiped buffer. */
    private class Reader(private val data: ByteArray, private var pos: Int = 0, private val end: Int = data.size) {
        private var seen = 0
        val more get() = pos < end

        private fun number(): Long {
            var n = 0L
            for (shift in 0..63 step 7) {
                require(more)
                val b = data[pos++].toInt() and 255
                require(shift < 63 || b == 1)
                n = n or ((b and 127).toLong() shl shift)
                if (b < 128) {
                    require(shift == 0 || b != 0)
                    return n
                }
            }
            throw IllegalArgumentException()
        }

        fun int(): Int {
            val value = number()
            require(value == value.toInt().toLong())
            return value.toInt()
        }

        fun tag(repeated: Int = -1): Int {
            val key = int()
            require(key in 8..56)
            val bit = 1 shl (key shr 3)
            require(key == repeated || (seen and bit) == 0)
            seen = seen or bit
            return key
        }

        fun child(): Reader {
            val size = int()
            require(size in 0..(end - pos))
            return Reader(data, pos, pos + size).also { pos += size }
        }

        private fun label(): String {
            require(end - pos <= 512)
            return data.decodeToString(pos, end, throwOnInvalidSequence = true).also {
                require(it.none { c -> c.isISOControl() || c in '\u202a'..'\u202e' || c in '\u2066'..'\u2069' })
            }.trim()
        }

        fun account(): Account? {
            var key: Reader? = null
            var name = ""
            var issuer = ""
            var algorithm = 0
            var digits = 0
            var type = 0
            var counter = 0L
            while (more) when (tag()) {
                10 -> key = child()
                18 -> name = child().label()
                26 -> issuer = child().label()
                32 -> algorithm = int()
                40 -> digits = int()
                48 -> type = int()
                56 -> counter = number()
                else -> throw IllegalArgumentException()
            }
            val secret = requireNotNull(key)
            require(secret.more && name.isNotBlank())
            if (type != 2 || counter != 0L || secret.end - secret.pos !in 10..128) return null
            val hash = when (algorithm) { 0, 1 -> "SHA1"; 2 -> "SHA256"; 3 -> "SHA512"; else -> return null }
            val length = when (digits) { 0, 1 -> "6"; 2 -> "8"; else -> return null }
            val options = requireNotNull(TotpEnrollment.parse(hash, length, "30"))
            if (issuer.isEmpty()) issuer = name.substringBefore(':', "").trim()
            val account = if (issuer.isNotEmpty()) name.removePrefix("$issuer:").trim().ifBlank { name } else name
            return Account(issuer.ifBlank { name }, account, secret.base32(), options)
        }

        private fun base32(): CharArray {
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            val result = CharArray(((end - pos) * 8 + 4) / 5)
            var buffer = 0
            var available = 0
            var output = 0
            while (more) {
                buffer = (buffer shl 8) or (data[pos++].toInt() and 255)
                available += 8
                while (available >= 5) {
                    available -= 5
                    result[output++] = alphabet[(buffer ushr available) and 31]
                }
            }
            if (available > 0) result[output] = alphabet[(buffer shl (5 - available)) and 31]
            return result
        }
    }
}
