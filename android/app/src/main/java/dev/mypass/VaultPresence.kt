package dev.mypass

import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

internal enum class VaultEntry { Unlock, Create, Recovery }
internal fun vaultEntry(exists: Boolean, knownVault: Boolean) = when {
    exists -> VaultEntry.Unlock
    knownVault -> VaultEntry.Recovery
    else -> VaultEntry.Create
}

/** Verified absence is necessary, but not sufficient, for first-use creation.
 * This is metadata-only; the native core still owns exclusive create and
 * no-follow authenticated open, including changes after this observation. */
internal fun personalVaultExists(root: Path): Boolean {
    fun attributes(path: Path) = Files.readAttributes(path, BasicFileAttributes::class.java, NOFOLLOW_LINKS)
    val before = attributes(root)
    val identity = before.fileKey()
    if (!before.isDirectory || identity == null) throw IOException("Vault storage unavailable")
    val present = try {
        val target = attributes(root.resolve("personal.mypass"))
        if (!target.isRegularFile) throw IOException("Vault storage unavailable")
        true
    } catch (_: NoSuchFileException) {
        false
    }
    val after = attributes(root)
    if (!after.isDirectory || after.fileKey() != identity) throw IOException("Vault storage changed")
    return present
}
