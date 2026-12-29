// SPDX-License-Identifier: Apache-2.0

package ai.cageforge

/** Base exception raised by the Cageforge JVM binding. */
open class CageforgeException
    @JvmOverloads
    constructor(
        message: String,
        cause: Throwable? = null,
    ) : RuntimeException(message, cause) {
        /** Classified failure, stage, OS facts and nested causes when the native owner supplies them. */
        var diagnostic: Diagnostic? = null
            private set

        /** Stable failure code, if available. */
        open val code: String?
            get() = diagnostic?.code

        /** Failure category, if available. */
        open val category: String?
            get() = diagnostic?.category

        /** Complete versioned JSON report when the native operation supplies one. */
        var diagnosticJson: String? = null
            private set

        /** Supplies a packaged report when JNI is not yet available. */
        @JvmSynthetic
        internal fun attachDiagnosticJson(report: String?): CageforgeException {
            diagnosticJson = report
            return this
        }
    }

/** Raised when an explicitly OS-specific Cageforge operation targets another host OS. */
class UnsupportedPlatformException(message: String) : CageforgeException(message)

/**
 * Raised when TOML configuration cannot be parsed or resolved.
 * When [diagnostic] is present, [code] and [category] match the report.
 */
class CageforgeConfigurationException
    @JvmOverloads
    constructor(
        message: String,
        override val code: String,
        val configPath: String?,
        val profile: String?,
        val platform: String?,
        val field: String?,
        val line: Int?,
        val column: Int?,
        val command: String? = null,
        override val category: String? = null,
        val hint: String? = null,
    ) : CageforgeException(message) {
        /** Creates a category-only configuration failure for host-side validation. */
        constructor(message: String) : this(message, "configuration_error", null, null, null, null, null, null)
    }

/** Raised when the native Cageforge runtime cannot be initialized. */
class CageforgeInitializationException(message: String) : CageforgeException(message)

/**
 * Raised when a sandbox command fails to launch or times out.
 * When [diagnostic] is present, [code] and [category] match the report.
 */
class CageforgeLaunchException
    @JvmOverloads
    constructor(
        message: String,
        override val code: String,
        val configPath: String?,
        val profile: String?,
        val platform: String?,
        val field: String?,
        val line: Int?,
        val column: Int?,
        val command: String?,
        override val category: String? = null,
        val hint: String? = null,
    ) : CageforgeException(message) {
        constructor(message: String) : this(message, "native_launch_error", null, null, null, null, null, null, null)
    }

/** Raised when a trusted preflight grant is missing, invalid, or insufficient. */
open class CageforgePermissionException(message: String) : CageforgeException(message)

/** Raised when an additional permission request cannot be approved or relaunched. */
class CageforgeEscalationException(message: String) : CageforgePermissionException(message)

/** Raised when persistent permission-store I/O or format validation fails. */
open class CageforgePermissionStoreException(message: String) : CageforgePermissionException(message)

/** Raised when the persistent permission store path is not absolute. */
class CageforgeStorePathException(message: String) : CageforgePermissionStoreException(message)

/** Raised when a persistent grant ID is not present in the store. */
class CageforgeGrantNotFoundException(message: String) : CageforgePermissionStoreException(message)

/** Raised when a page cursor refers to an old store snapshot. */
class CageforgeListingSnapshotExpiredException(message: String) : CageforgePermissionStoreException(message)

/** Raised when a grant ID is malformed. */
class CageforgeInvalidGrantIdException(message: String) : CageforgePermissionStoreException(message)

/** Raised when a persistent grant page cursor is malformed. */
class CageforgeInvalidCursorException(message: String) : CageforgePermissionStoreException(message)

/** Raised when a persistent grant page size is invalid. */
class CageforgeInvalidPageSizeException(message: String) : CageforgePermissionStoreException(message)

/** Raised when the persistent permission store lock fails. */
class CageforgeStoreLockedException(message: String) : CageforgePermissionStoreException(message)

/** Raised when the persistent permission store cannot be read. */
class CageforgeStoreReadException(message: String) : CageforgePermissionStoreException(message)

/** Raised when the persistent permission store cannot be written. */
class CageforgeStoreWriteException(message: String) : CageforgePermissionStoreException(message)

/** Raised when the persistent permission store format is invalid. */
class CageforgeStoreFormatException(message: String) : CageforgePermissionStoreException(message)

/** Raised when a native process lifecycle operation fails. */
class CageforgeProcessException
    @JvmOverloads
    constructor(
        message: String,
        cause: Throwable? = null,
    ) : CageforgeException(message, cause)

/** Raised when a native standard-stream operation fails. */
class CageforgeStreamException(message: String) : CageforgeException(message)

/** Raised when Windows setup or its verification fails. */
class CageforgeWindowsSetupException(message: String) : CageforgeException(message)

/** A path or string cannot cross the JVM boundary without losing information. */
class CageforgeEncodingException(message: String) : CageforgeException(message)
