package dev.mypass

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import org.json.JSONArray
import org.json.JSONObject

internal const val MAX_NOTE_FILE = 1024 * 1024
internal const val FILE_FRAME = 1536 * 1024
internal class NoteFile(val id: String, val name: String, val size: Int) {
    init {
        require(id.matches(Regex("[a-f0-9]{64}")) && validFileName(name) && size in 0..MAX_NOTE_FILE)
    }
}

internal fun validFileName(name: String) = name.isNotBlank() && name != "." && name != ".." &&
    name.length <= 255 && name.toByteArray().size <= 255 &&
    name.none { it == '/' || it == '\\' || it.isISOControl() || it in '\u202a'..'\u202e' || it in '\u2066'..'\u2069' }

internal fun filePicker(save: NoteFile?) =
    Intent(if (save == null) Intent.ACTION_OPEN_DOCUMENT else Intent.ACTION_CREATE_DOCUMENT).apply {
        addCategory(Intent.CATEGORY_OPENABLE)
        type = if (save == null) "*/*" else "application/octet-stream"
        if (save != null) putExtra(Intent.EXTRA_TITLE, save.name)
    }

internal fun mobileCommand(command: JSONObject): ByteArray {
    val attach = command.optString("op") == "attach"
    // Some Android JSON implementations escape every slash, doubling a base64 string of 0xff bytes.
    val line = command.toString().let { if (attach) it.replace("\\/", "/") else it }
    val data = (line + "\n").toByteArray()
    val limit = when (command.optString("op")) {
        "attach" -> FILE_FRAME
        "portable_local", "save", "saveNote" -> LOCAL_REPLY_LIMIT
        "trashBatch", "restoreBatch" -> 300 * 1024
        else -> 65536
    }
    if (data.size > limit) {
        data.fill(0)
        error("Command too large")
    }
    return data
}

internal class FileFailure(val notice: String) : Exception()

internal fun JSONArray.checkedFiles(): JSONArray {
    when (optJSONObject(0)?.optString("error")) {
        null, "" -> return this
        "stale_note", "missing" -> throw FileFailure("Note changed. Open it again.")
        "too_large" -> throw FileFailure("File or vault exceeds the size limit.")
        else -> throw FileFailure("Attachment unavailable.")
    }
}

internal fun JSONArray.fileList(): List<NoteFile> = List(length()) { index ->
    val item = getJSONObject(index)
    NoteFile(item.getString("id"), item.getString("name"), item.getInt("size"))
}

internal fun ContentResolver.attachFrom(uri: Uri, send: (String, ByteArray) -> List<NoteFile>): List<NoteFile> {
    val name = query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
        if (it.moveToFirst()) it.getString(0) else null
    } ?: "attachment"
    if (!validFileName(name)) throw FileFailure("Choose a file with a shorter, valid name.")
    val data = requireNotNull(openInputStream(uri)).use { it.readNBytes(MAX_NOTE_FILE + 1) }
    try {
        if (data.size > MAX_NOTE_FILE) throw FileFailure("Choose a file up to 1 MiB.")
        return send(name, data)
    } finally { data.fill(0) }
}
