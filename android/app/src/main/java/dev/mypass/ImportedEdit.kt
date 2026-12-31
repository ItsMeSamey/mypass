package dev.mypass

import org.json.JSONObject

private val grantPattern = Regex("[A-Za-z0-9_-]{21}[AQgw]")

/** Echo only the selector approved by the native actor. A null here is
 * deliberate removal, never a blank placeholder for a protected value. */
internal class ImportedEdit(val selector: JSONObject, prepared: JSONObject) {
    private val grant = prepared.getString("grant")
    val view = prepared.getJSONObject("view")
    val type = selector.getString("type")
    val concealed = view.getBoolean("concealed")
    val present = view.getBoolean("present")
    val protectedCustom = type == "custom" && present && concealed
    val notes = type == "field" && selector.getInt("kind") == 1
    val initial = if (concealed) "" else view.opt("value") as? String ?: ""
    val match = (view.opt("match_mode") as? Int) ?: if (view.isNull("default_match")) 3 else -1

    init {
        require(grant.matches(grantPattern))
        require(type in setOf("title", "field", "totp", "custom", "website", "favorite"))
    }

    val kind = selector.optInt("kind", 0)
    val name = view.opt("name") as? String ?: ""
    val fieldType = view.optInt("field_type", 0)
    val favorite = view.optBoolean("flag")

    /** Empty protected inputs mean unchanged. Removal always requires an
     * explicit selection. An untouched optional row never creates a field. */
    fun change(value: String, remove: Boolean = false, nextName: String = name,
               nextType: Int = fieldType, nextMatch: Int = match, nextFavorite: Boolean = favorite): JSONObject? {
        if (!remove) {
            if (value == initial && nextName == name && nextType == fieldType &&
                nextMatch == match && nextFavorite == favorite) return null
            if (!present && value.isEmpty() && nextName.isEmpty()) return null
        }
        val keep = protectedCustom && !remove && value.isEmpty()
        // A legacy website can have a null URI. Changing only the matching
        // policy on that row cannot be encoded as uri=null (that deletes it).
        val clear = remove || (present && initial.isNotEmpty() && value.isEmpty() &&
            !concealed && type in setOf("field", "website"))
        return commit("", value, clear, keep, nextName, nextType, nextMatch, nextFavorite).getJSONObject("edit")
    }

    fun commit(id: String, value: String, clear: Boolean = false, keep: Boolean = false,
               name: String = "", fieldType: Int = 0, mode: Int = match, favorite: Boolean = false): JSONObject {
        require(!clear || (present && type != "title" && type != "favorite"))
        require(!keep || (protectedCustom && !clear && fieldType == 1))
        require(clear || keep || !concealed || value.isNotEmpty())
        val change = JSONObject(selector.toString())
        when (type) {
            "favorite" -> change.put("value", favorite)
            "website" -> {
                require(clear || (value.isNotBlank() && value.fitsDeposit(8192) &&
                    (mode in 0..5 || mode == -1 && !view.isNull("default_match"))))
                change.put("uri", if (clear) JSONObject.NULL else value)
                change.put("match_mode", if (clear || mode == -1) JSONObject.NULL else mode)
            }
            "custom" -> {
                require(clear || (fieldType in 0..2 && name.fitsDeposit(4096)))
                change.put("remove", clear).put("preserve_value", keep)
                // Bitwarden distinguishes absent custom data from an empty
                // string. Changing one part must preserve the other exactly.
                val absentName = present && name.isEmpty() && view.isNull("name")
                val absentValue = present && value.isEmpty() && view.isNull("value")
                change.put("name", if (clear || absentName) JSONObject.NULL else name)
                change.put("field_type", if (clear) JSONObject.NULL else fieldType)
                change.put("value", if (clear || keep || absentValue) JSONObject.NULL else value)
            }
            else -> {
                if (type == "title") require(value.isNotBlank() && value.fitsDeposit(512))
                if (type == "totp" && !clear) require(value.isNotBlank() && value.fitsDeposit(8192))
                change.put("value", if (clear) JSONObject.NULL else value)
            }
        }
        return JSONObject().put("id", id).put("grant", grant).put("edit", change)
    }
}

// Reject oversized JSON before writing to the session pipe. An encoding
// error inside LoginSession.request would retire an otherwise healthy actor.
internal fun LoginSession.importedWrite(action: String, args: JSONObject): JSONObject {
    val command = JSONObject().put("op", "portable_local").put("portableLocal", JSONObject().put(action, args))
    try { mobileCommand(command).fill(0) }
    catch (_: IllegalStateException) { return JSONObject().put("error", "frame_limit") }
    return imported(action, args)
}

internal fun importedError(reply: JSONObject) = when (reply.optString("error")) {
    "authentication" -> "Check your master password."
    "too_large", "frame_limit" -> "The change is too large."
    "clock" -> "Check the device clock."
    "invalid" -> "Check the field value."
    "unavailable", "missing" -> "This change is unavailable."
    "stale_portable" -> "Entry changed or edit expired. Reopen the entry."
    else -> "No change made."
}

/** Renew immediately before sending an exact-revision batch. No reads or
 * independent edits may interleave with these two actor commands. */
internal fun LoginSession.saveImported(id: String, grant: String?, password: CharArray?,
                                       edits: org.json.JSONArray): JSONObject =
    importedBatch(id, grant, password, edits) { action, body -> importedWrite(action, body) }

internal fun importedBatch(id: String, grant: String?, password: CharArray?, edits: org.json.JSONArray,
                           send: (String, JSONObject) -> JSONObject): JSONObject {
    val token = grant ?: run {
        val request = JSONObject().put("id", id)
        if (password != null) request.put("proof", String(password))
        val renewed = send("edit_form", request)
        if (!renewed.has("grant")) return renewed
        renewed.getString("grant")
    }
    require(token.matches(grantPattern))
    return send("edit_batch", JSONObject().put("id", id).put("grant", token).put("edits", edits))
}
