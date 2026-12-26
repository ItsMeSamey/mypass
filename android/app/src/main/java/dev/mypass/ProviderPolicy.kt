package dev.mypass

/** A single pre-enrolled package, single current signer, and associated HTTPS site. */
internal data class ProviderBinding(
    val packageName: String,
    val signerSha256Hex: String,
    val origin: String,
    val relyingPartyId: String
)

/**
 * Only a trusted adapter may construct this snapshot, from independent platform and
 * association checks for this exact tuple. Never deserialize verification flags from IPC.
 * This offline predicate cannot verify evidence or authorize a vault operation.
 */
internal data class ProviderEvidence(
    val observed: ProviderBinding,
    val platformCallerVerified: Boolean = false,
    val currentSingleSignerVerified: Boolean = false,
    val originVerified: Boolean = false,
    val associationVerified: Boolean = false,
    val relyingPartyVerified: Boolean = false
)

internal object ProviderPolicy {
    private val packagePattern = Regex("[A-Za-z][A-Za-z0-9_]*(?:[.][A-Za-z][A-Za-z0-9_]*)+")
    private val fingerprint = Regex("[0-9a-f]{64}")
    private val label = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")

    // Restricted subset: canonical ASCII hosts, exact RP host, default HTTPS port only.
    fun matches(enrolled: ProviderBinding?, evidence: ProviderEvidence?): Boolean {
        if (enrolled == null || evidence == null || evidence.observed != enrolled) return false
        if (!evidence.platformCallerVerified || !evidence.currentSingleSignerVerified ||
            !evidence.originVerified || !evidence.associationVerified ||
            !evidence.relyingPartyVerified) return false
        if (enrolled.packageName.length !in 3..255 ||
            !packagePattern.matches(enrolled.packageName) ||
            !fingerprint.matches(enrolled.signerSha256Hex)) return false

        val rp = enrolled.relyingPartyId
        if (rp.length !in 3..253 || enrolled.origin != "https://$rp") return false
        val labels = rp.split('.')
        return labels.size > 1 && labels.last().any { it in 'a'..'z' } &&
            labels.all { label.matches(it) }
    }
}
