package dev.homedroid

import java.io.File

/** Pure symlink maintenance helpers for [Paths], kept Android-free for JVM tests. */
object PathsCore {
    /**
     * Ensures [link] points to [target], leaving matching symlinks untouched and replacing missing
     * or mismatched symlinks atomically via a temporary sibling symlink.
     *
     * @return `true` if [link] was created or replaced, `false` if it already matched [target].
     */
    fun ensureSymlink(
        link: File,
        target: String,
        readLink: (String) -> String? = ::defaultReadLink,
        createLink: (String, String) -> Unit = ::defaultCreateLink,
        rename: (String, String) -> Unit = ::defaultRename,
    ): Boolean {
        if (readLink(link.path) == target) return false
        val parent = link.parentFile ?: throw IllegalArgumentException("Symlink must have parent directory: ${link.path}")
        val temp = File(parent, ".${link.name}.tmp")
        temp.delete()
        try {
            createLink(target, temp.path)
            rename(temp.path, link.path)
            return true
        } catch (t: Throwable) {
            temp.delete()
            throw t
        }
    }

    private fun defaultReadLink(path: String): String? = NioCore.readSymlink(File(path))

    private fun defaultCreateLink(target: String, linkPath: String) {
        NioCore.createSymlink(File(target), File(linkPath))
    }

    private fun defaultRename(from: String, to: String) {
        NioCore.move(File(from), File(to), replaceExisting = true)
    }
}
