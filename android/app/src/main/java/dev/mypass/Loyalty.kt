package dev.mypass

/** Codes are opaque. Compare exact payloads, preserving case and leading zeroes. */
internal object Loyalty {
    fun hasFormat(body: String) = '\n' in body && body.substringBefore('\n') in Barcode.formats
    fun number(body: String) = if (hasFormat(body)) body.substringAfter('\n') else body
    fun type(body: String) = when (body.substringBefore('\n')) {
        "QR_CODE" -> "QR code"
        "EAN_13" -> "EAN-13"
        "CODE_128" -> "Code 128"
        else -> "Barcode"
    }
    fun protected(text: String) = text.trimStart().let {
        it.startsWith("otpauth:", true) || it.startsWith("otpauth-migration:", true)
    }
    fun title(value: String) = value.trim().takeIf { name ->
        name.isNotBlank() && name.toByteArray().size <= 500 &&
            name.none { it.isISOControl() || it in '\u202a'..'\u202e' || it in '\u2066'..'\u2069' }
    }
    fun brand(name: String): String? = when (name.lowercase().filter { it.isLetterOrDigit() }) {
        "everydayrewards", "woolworthsrewards" -> "www.everydayrewards.com.au"
        "flybuys" -> "www.flybuys.com.au"
        "uqu", "uqumatesrates", "universityofqueenslandunion" -> "www.uqu.com.au"
        else -> null
    }
}
