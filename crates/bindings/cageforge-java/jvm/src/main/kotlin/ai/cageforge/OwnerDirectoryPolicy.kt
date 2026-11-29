// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

import java.nio.file.FileSystems
import java.nio.file.Path

/** Access required on a host-owned directory at inspection time. */
enum class OwnerDirectoryPolicy {
    /** Other accounts may read or traverse the directory. */
    EXCLUSIVE_WRITE,

    /** Only trusted principals may access the directory. */
    EXCLUSIVE_ACCESS,
    ;

    /** Checks an absolute path in the local filesystem using native directory permissions. */
    fun verify(path: Path) {
        if (!path.isAbsolute || path.fileSystem != FileSystems.getDefault()) {
            throw CageforgeOwnerDirectoryException("an absolute local directory path is required")
        }
        val text = path.toString()
        if (Path.of(text) != path) {
            throw CageforgeOwnerDirectoryException("directory path cannot be represented by the JVM binding")
        }
        NativeLoader.load()
        NativeBridge.nativeVerifyOwnerDirectory(text, this == EXCLUSIVE_ACCESS)
    }
}

/** The native directory could not be verified under the requested owner policy. */
class CageforgeOwnerDirectoryException(message: String) : CageforgePermissionException(message)
