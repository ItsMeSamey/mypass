package dev.mypass

import java.security.Key

internal data class SessionRetirement(val referenceGone: Boolean, val policyStored: Boolean) {
    fun warning(): String = when {
        !referenceGone -> "Saved session revocation unconfirmed. Lock your device."
        !policyStored -> "Saved session removed, but settings could not be saved."
        else -> ""
    }
}
internal fun retirementResult(prefsCommitted: Boolean, keyAbsent: Boolean, disable: Boolean) =
    SessionRetirement(prefsCommitted || keyAbsent, !disable || prefsCommitted)

/** Only a successful deletion followed by a definite key absence confirms
 * retirement. AndroidKeyStore.containsAlias can hide provider/IPC failures as
 * false; getKey returns null for no usable key and propagates ambiguous errors.
 */
internal inline fun verifiedKeyRetirement(deleteAndRead: () -> Key?): Boolean =
    runCatching { deleteAndRead() == null }.getOrDefault(false)
