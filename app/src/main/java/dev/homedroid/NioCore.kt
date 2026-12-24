package dev.homedroid

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermission

/**
 * The java.io.File workalikes for the java.nio.file calls the app makes, which only exist
 * since API 26 (and would still lack NOFOLLOW semantics for these uses). Everything here runs
 * through [Os] and plain streams, so it works on Android 5.
 *
 * On the JVM, where the unit tests run, the stub android.jar makes every [Os] call throw
 * "Stub!", so the same calls go through java.nio.file there instead: it has exactly the
 * NOFOLLOW semantics these uses need. [onAndroid] decides once, on the first probe.
 */
object NioCore {

    /** True on a device, where [Os] works; false in the JVM unit tests, where it is a stub. */
    private val onAndroid: Boolean = try {
        Os.lstat("/")
        true
    } catch (_: ErrnoException) {
        true
    } catch (_: RuntimeException) {
        false
    }

    /** True for a symlink, without following it; false for anything missing or regular. */
    fun isSymlink(f: File): Boolean = if (onAndroid) osStatKind(f) == OsConstants.S_IFLNK else jvmIsSymlink(f)

    /** [Files.isRegularFile] with NOFOLLOW_LINKS: the file itself must be regular. */
    fun isRegularFile(f: File): Boolean = if (onAndroid) osStatKind(f) == OsConstants.S_IFREG else jvmIsRegularFile(f)

    /** [Files.isDirectory] without following symlinks. */
    fun isDirectory(f: File): Boolean = if (onAndroid) osStatKind(f) == OsConstants.S_IFDIR else jvmIsDirectory(f)

    /** [Files.exists] with NOFOLLOW_LINKS: true for anything stat-able, links included. */
    fun existsNoFollow(f: File): Boolean = if (onAndroid) lstat(f) != null else jvmAttrs(f) != null

    /** [Files.readSymbolicLink]. */
    fun readSymlink(f: File): String? = if (onAndroid) {
        try {
            Os.readlink(f.path)
        } catch (_: ErrnoException) {
            null
        }
    } else {
        jvmReadSymlink(f)
    }

    /** [Files.createSymbolicLink]. */
    fun createSymlink(target: File, link: File) {
        link.delete()
        if (onAndroid) Os.symlink(target.path, link.path)
        else jvmCreateSymlink(target, link)
    }

    /** The POSIX permission bits (rwxrwxrwx) of the file itself, or null when it can't be read. */
    fun posixMode(f: File): Int? = if (onAndroid) lstat(f)?.let { it.st_mode and 0x1ff } else jvmPosixMode(f)

    /** Applies the POSIX permission bits [mode], best effort. */
    fun setPosixMode(f: File, mode: Int) {
        if (onAndroid) {
            try {
                Os.chmod(f.path, mode)
            } catch (_: ErrnoException) {
            }
        } else {
            jvmSetPosixMode(f, mode)
        }
    }

    /** True when [child] is [parent] or lives somewhere under it, by canonical paths. */
    fun isInside(child: File, parent: File): Boolean {
        val c = child.canonicalPath.trimEnd('/') + "/"
        val p = parent.canonicalPath.trimEnd('/') + "/"
        return c.startsWith(p)
    }

    /** [Files.move]: same-directory rename with a copy fallback for cross-device moves. */
    fun move(from: File, to: File, replaceExisting: Boolean = false) {
        if (replaceExisting) to.delete()
        if (from.renameTo(to)) return
        copy(from, to)
        from.delete()
    }

    /** [Files.copy] with REPLACE_EXISTING. */
    fun copy(src: File, dst: File) {
        dst.parentFile?.mkdirs()
        FileInputStream(src).use { input ->
            FileOutputStream(dst).use { output ->
                input.copyTo(output, bufferSize = 64 * 1024)
            }
        }
    }

    private fun osStatKind(f: File): Int = lstat(f)?.let { it.st_mode and OsConstants.S_IFMT.toInt() } ?: 0

    private fun lstat(f: File): android.system.StructStat? = try {
        Os.lstat(f.path)
    } catch (_: ErrnoException) {
        null
    }

    // The java.nio.file implementations below only ever run on the JVM, where the unit tests
    // live; a device always takes the Os branches above. Lint flags them for API 26 all the
    // same (it cannot see the runtime probe), hence the per-function suppressions.

    @Suppress("NewApi")
    private fun jvmIsSymlink(f: File): Boolean = jvmAttrs(f)?.isSymbolicLink == true

    @Suppress("NewApi")
    private fun jvmIsRegularFile(f: File): Boolean = jvmAttrs(f)?.isRegularFile == true

    @Suppress("NewApi")
    private fun jvmIsDirectory(f: File): Boolean = jvmAttrs(f)?.isDirectory == true

    @Suppress("NewApi")
    private fun jvmAttrs(f: File): java.nio.file.attribute.BasicFileAttributes? = try {
        Files.readAttributes(f.toPath(), java.nio.file.attribute.BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
    } catch (_: Exception) {
        null
    }

    @Suppress("NewApi")
    private fun jvmCreateSymlink(target: File, link: File) {
        Files.createSymbolicLink(link.toPath(), Paths.get(target.path))
    }

    @Suppress("NewApi")
    private fun jvmReadSymlink(f: File): String? = try {
        Files.readSymbolicLink(f.toPath()).toString()
    } catch (_: Exception) {
        null
    }

    @Suppress("NewApi")
    private fun jvmPosixMode(f: File): Int? = try {
        val perms = Files.getPosixFilePermissions(f.toPath(), LinkOption.NOFOLLOW_LINKS)
        PosixFilePermission.values().sumOf { if (it in perms) 1 shl (8 - it.ordinal) else 0 }
    } catch (_: Exception) {
        null
    }

    @Suppress("NewApi")
    private fun jvmSetPosixMode(f: File, mode: Int) {
        try {
            Files.setPosixFilePermissions(f.toPath(), PosixFilePermission.values().filter { mode and (1 shl (8 - it.ordinal)) != 0 }.toSet())
        } catch (_: Exception) {
        }
    }
}
