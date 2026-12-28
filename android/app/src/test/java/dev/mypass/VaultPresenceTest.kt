package dev.mypass

import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path

class VaultPresenceTest {
    private fun owned(body: (Path) -> Unit) {
        val root = Files.createTempDirectory("mypass-presence-test")
        try { body(root) }
        finally {
            // walk() does not follow links. Delete only owned synthetic fixture names.
            Files.walk(root).use { paths ->
                paths.sorted(Comparator.reverseOrder()).forEach { Files.deleteIfExists(it) }
            }
        }
    }

    @Test fun onlyVerifiedAbsenceAndRegularFileAreAccepted() = owned { root ->
        assertFalse(personalVaultExists(root))
        val target = root.resolve("personal.mypass")
        Files.createFile(target)
        assertTrue(personalVaultExists(root))
        assertEquals(0L, Files.size(target)) // Metadata-only, no mutation.
    }

    @Test fun directoriesAndLinksAreNotVaultsOrFirstUse() = owned { root ->
        val target = root.resolve("personal.mypass")
        Files.createDirectory(target)
        assertThrows(IOException::class.java) { personalVaultExists(root) }
        Files.delete(target)
        val other = Files.createFile(root.resolve("owned-other"))
        Files.createSymbolicLink(target, other)
        assertThrows(IOException::class.java) { personalVaultExists(root) }
        assertTrue(Files.isSymbolicLink(target))
        Files.delete(target)
        Files.createSymbolicLink(target, root.resolve("not-created"))
        assertThrows(IOException::class.java) { personalVaultExists(root) }
        assertTrue(Files.isSymbolicLink(target))
        assertFalse(Files.exists(root.resolve("not-created")))
    }

    @Test fun missingNonDirectoryAndLinkedRootCannotOfferCreation() = owned { parent ->
        val actual = Files.createDirectory(parent.resolve("owned-root"))
        val absent = parent.resolve("not-created")
        val nonDirectory = Files.createFile(parent.resolve("not-directory"))
        val link = Files.createSymbolicLink(parent.resolve("linked-root"), actual)
        for (root in listOf(absent, nonDirectory, link)) {
            assertThrows(IOException::class.java) { personalVaultExists(root) }
        }
        assertFalse(Files.exists(absent))
        assertTrue(Files.isSymbolicLink(link))
        assertFalse(personalVaultExists(actual))
    }
}
