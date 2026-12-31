package dev.mypass

import java.security.SecureRandom

internal enum class NoteKind(val label: String, val prefix: String) {
    Asset("Secure notes", "[Asset] "), Key("Secure notes", "[Key] "), Barcode("Barcodes", "Barcode: "), Note("Secure notes", "");
}

internal class NoteRow(val id: String, val raw: String, val deleted: Boolean, val conflict: Boolean, val hasFiles: Boolean = false) {
    val kind = NoteKind.entries.first { raw.startsWith(it.prefix) }
    val title = raw.removePrefix(kind.prefix)
}

internal object PasswordGenerator {
    private val random = SecureRandom()
    enum class Alphabet(val label: String, val chars: String) {
        SYMBOLS("With symbols", "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*+-_?"),
        URL_SAFE("URL-safe", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    }

    fun generate(length: Int = 24, alphabet: Alphabet = Alphabet.SYMBOLS): CharArray {
        require(length in 12..64)
        val chars = alphabet.chars
        return CharArray(length) { chars[random.nextInt(chars.length)] }
    }
}
