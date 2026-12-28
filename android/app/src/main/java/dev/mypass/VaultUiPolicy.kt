package dev.mypass

internal const val SYNC_RETRY_MESSAGE = "Open Centeral to sync."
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

// The unsealed value is owned here until an admitted operation finishes.
// Even if the generation has retired or the consumer fails, wipe it.
internal inline fun <T> useCurrentSecret(secret: CharArray, captured: Long,
                                         current: () -> Long, use: (CharArray) -> T): T =
    try {
        check(current() == captured)
        use(secret)
    } finally { secret.fill('\u0000') }
