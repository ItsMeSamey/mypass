package dev.mypass

fun main() {
    val pin = ProviderBinding("dev.example.test", "ab".repeat(32), "https://example.test", "example.test")
    val fixture = ProviderEvidence(pin, true, true, true, true, true)
    var count = 0
    fun expect(expected: Boolean, binding: ProviderBinding?, evidence: ProviderEvidence?) {
        count++
        check(ProviderPolicy.matches(binding, evidence) == expected) { "Policy case $count" }
    }
    expect(true, pin, fixture)
    expect(false, null, fixture)
    expect(false, pin, null)
    listOf(
        ProviderEvidence(pin),
        fixture.copy(platformCallerVerified = false),
        fixture.copy(currentSingleSignerVerified = false),
        fixture.copy(originVerified = false),
        fixture.copy(associationVerified = false),
        fixture.copy(relyingPartyVerified = false)
    ).forEach { expect(false, pin, it) }
    listOf(
        pin.copy(packageName = "dev.example.Test"),
        pin.copy(packageName = "dev.example.test.extra"),
        pin.copy(signerSha256Hex = "cd".repeat(32)),
        pin.copy(origin = "https://alternate.test"),
        pin.copy(relyingPartyId = "alternate.test"),
        pin.copy(origin = "https://alternate.test", relyingPartyId = "alternate.test")
    ).forEach { expect(false, pin, fixture.copy(observed = it)) }
    val badHosts = listOf("", "localhost", "127.0.0.1", "example..test", "example.test.",
        "-bad.test", "example.test:443", "a".repeat(64) + ".test", "а.test")
    val badOrigins = listOf("http://example.test", "https://example.test:8443", "https://example.test/",
        "https://example.test@other.test", "https://example.test.other.test", "https://sub.example.test")
    val invalid = badHosts.map { pin.copy(origin = "https://$it", relyingPartyId = it) } +
        badOrigins.map { pin.copy(origin = it) } +
        listOf(pin.copy(packageName = ""), pin.copy(signerSha256Hex = "x".repeat(64)),
            pin.copy(signerSha256Hex = "aa"))
    invalid.forEach { expect(false, it, fixture.copy(observed = it)) }
    println("PASS: $count synthetic provider binding checks")
}
