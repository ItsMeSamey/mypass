package dev.mypass

/** Home searches and cross-category folders need every source. */
internal class CategoryScope(private val folder: String) {
    val all = folder.isEmpty() || folder == "All items" || folder == "Archive" || folder == "Trash"
    val logins = all || folder == "Authenticator" || folder == "Choose login" || folder == "Logins" || folder == "Duplicates"
    val notes = all || folder == "Attach to note" || folder == "Secure notes" || folder == "Barcodes" || folder == "Files"
    val imported = folder != "Barcodes"
    val codes = all || folder == "Authenticator"
    fun includes(kind: LocalKind) = all || kind.plural == folder
    fun wants(type: String, files: Boolean, totp: Boolean) = all || folder == type ||
        folder == "Attach to note" && type == "Secure notes" || folder == "Files" && files || folder == "Authenticator" && totp ||
        (folder == "Duplicates" || folder == "Choose login") && type == "Logins"
}

/** Fingerprints only, scoped to one unlocked actor. Ignore a provider echo of
 * our own committed writer. A changed peer or replaced writer forces a refresh. */
internal class SnapshotChanges {
    private var previous: Map<String, List<Byte>>? = null

    fun publish(writer: ByteArray, frames: List<ByteArray>, reply: ByteArray): Boolean {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        val local = String(writer, Charsets.US_ASCII)
        val next = frames.associateTo(HashMap()) {
            digest.update(it, 64, it.size - 64)
            String(it, 0, 64, Charsets.US_ASCII) to digest.digest().asList()
        }
        val changed = next.isNotEmpty() && previous != next
        next[local] = digest.digest(reply).asList()
        previous = next
        return changed
    }
}
