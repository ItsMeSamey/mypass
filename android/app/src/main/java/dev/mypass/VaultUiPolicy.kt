package dev.mypass

private val syncAccountPattern = Regex("[0-9a-f]{64}")
internal fun configuredSyncAccount(configured: String?, disabled: Boolean): String? =
    configured?.takeIf { !disabled && syncAccountPattern.matches(it) }
internal data class SyncToggleState(val checked: Boolean, val available: Boolean)
internal fun syncToggleState(configured: String?, verified: String?, disabled: Boolean): SyncToggleState {
    val linked = configuredSyncAccount(configured, disabled)
    val candidate = verified?.takeIf(syncAccountPattern::matches)
    val checked = linked != null && (candidate == null || candidate == linked)
    return SyncToggleState(checked, candidate != null || checked)
}
// Presentation only. A legacy account alone cannot confirm a reviewed device.
internal data class SyncSetting(val toggle: SyncToggleState, val confirmDevice: Boolean)
internal fun syncSetting(linked: String?, local: String?, disabled: Boolean,
                         verifiedAccount: String?, verifiedLocal: String?): SyncSetting {
    val confirm = verifiedLocal != null && linked != null && linked == verifiedAccount && local != verifiedLocal
    return SyncSetting(syncToggleState(if (confirm) null else linked, verifiedAccount, disabled), confirm)
}

// A saved preference is not evidence of a working connection.
internal fun syncGuidance(setting: SyncSetting, linked: String?, verified: String?, active: String?): String? = when {
    verified == null || !syncAccountPattern.matches(verified) ->
        "Sync · Check MySync connection"
    setting.confirmDevice -> "Sync · Enable to confirm device"
    linked != null && linked != verified ->
        "Sync · MySync has a different account"
    setting.toggle.checked && active != verified -> "Sync · Starts on next unlock"
    else -> null
}

// Discovery is only a candidate. Persist the user's exact explicit choice
// only if the provider still reports that same verified account at opt-in.
internal fun confirmedSyncOptIn(expected: String?, observed: String?): String? =
    expected?.takeIf { syncAccountPattern.matches(it) && it == observed }

internal data class SyncLink(val unlocked: Boolean, val active: String?,
                             val configured: String?, val disabled: Boolean) {
    fun permits(account: String) = unlocked && !disabled &&
        active == account && configured == account
}
// Keep the demand until its exact admitted generation succeeds. A new
// change arriving during an exchange cannot be acknowledged by the old reply.
internal data class PendingDemand(val present: Boolean, val generation: Long) {
    fun signal() = PendingDemand(true, generation + 1)
    fun ensure() = if (present) this else signal()
    fun complete(admitted: Long) =
        if (present && generation == admitted) copy(present = false) else this
}
internal enum class SyncAdmission { IGNORE, DEFER, START }
internal fun syncAdmission(link: SyncLink, account: String,
                           busy: Boolean, syncing: Boolean) = when {
    !link.permits(account) -> SyncAdmission.IGNORE
    busy || syncing -> SyncAdmission.DEFER
    else -> SyncAdmission.START
}
internal enum class SyncFailure { IGNORE, RETRY, LOCK }
internal fun syncFailure(link: SyncLink, account: String,
                         admitted: Boolean, active: Boolean) = when {
    !active -> SyncFailure.LOCK
    admitted && link.permits(account) -> SyncFailure.RETRY
    else -> SyncFailure.IGNORE
}
internal data class CreationRecovery(val create: Boolean, val message: String)
internal fun creationRecovery(exists: Boolean) =
    if (exists) CreationRecovery(false, "Vault exists. Unlock to continue.")
    else CreationRecovery(true, "Check storage and try again.")

/** Use username first except where it cannot distinguish two sites.
 * The caller computes this once from the current list, never per row. */
internal fun originFirstLoginKeys(items: Sequence<Triple<String, String, String>>): Set<Pair<String, String>> {
    val first = HashMap<Pair<String, String>, String>()
    val ambiguous = HashSet<Pair<String, String>>()
    for ((title, user, origin) in items) {
        if (user.isBlank() || origin.isBlank()) continue
        val key = title to user
        val original = first.putIfAbsent(key, origin)
        if (original != null && original != origin) ambiguous += key
    }
    return ambiguous
}
internal fun loginIdentitySummary(user: String, origin: String, originFirst: Boolean): String {
    if (user.isBlank()) return origin
    if (origin.isBlank()) return user
    return if (originFirst) "$origin · $user" else "$user · $origin"
}

// The unsealed value is owned here until an admitted operation finishes.
// Even if the generation has retired or the consumer fails, wipe it.
internal inline fun <T> useCurrentSecret(secret: CharArray, captured: Long,
                                         current: () -> Long, use: (CharArray) -> T): T =
    try {
        check(current() == captured)
        use(secret)
    } finally { secret.fill('\u0000') }

internal fun emptyVaultTitle(folder: String, searching: Boolean, hideOlderTrash: Boolean) = when {
    searching -> "No matching items"
    folder == "Duplicates" -> "No duplicate logins"
    folder == "Trash" -> if (hideOlderTrash) "No recent items in Trash" else "Trash is empty"
    folder == "Archive" -> "Archive is empty"
    folder == "Logins" -> "No logins yet"
    folder == "All items" -> "No items yet"
    else -> "No items in this folder"
}
