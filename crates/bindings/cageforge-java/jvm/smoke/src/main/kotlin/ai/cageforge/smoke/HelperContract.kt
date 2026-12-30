// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke

import ai.cageforge.Cageforge
import ai.cageforge.CageforgeInitializationException
import ai.cageforge.CageforgeWindowsSetupException
import ai.cageforge.HelperSource
import ai.cageforge.NativeHelpers
import ai.cageforge.RuntimeContext
import ai.cageforge.UnsupportedPlatformException
import ai.cageforge.WindowsSetup
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions

/** Exercise a second selection without modifying the JAR cache or its release pins. */
object HelperContract {
    @JvmStatic
    fun open(context: RuntimeContext): NativeHelpers {
        val windows = WindowsSetup.isSupported()
        val target = Cageforge.nativeTarget()
        val names = when {
            windows -> listOf("cageforge-windows-setup.exe", "cageforge-windows-command-runner.exe")
            target.startsWith("linux-") -> listOf("cageforge-linux-helper", "bwrap", "bwrap.sha256")
            else -> listOf("cageforge-macos-helper")
        }
        // CI owns this cache even when Windows gives newly created files to Administrators.
        val base = System.getProperty("cageforge.native.cache")?.let { Path.of(it) }
            ?: context.currentDirectory
        val directory = Files.createTempDirectory(base.toRealPath(), "explicit-")
        val owner = if (windows) Files.getOwner(base) else null
        if (owner != null) Files.setOwner(directory, owner)
        for (name in names) {
            val path = directory.resolve(name)
            val stream = javaClass.getResourceAsStream("/META-INF/native/$target/$name")
            checkNotNull(stream).use { Files.copy(it, path) }
            if (owner != null) {
                Files.setOwner(path, owner)
            } else {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"))
            }
        }
        val manager = Cageforge.helpers().directory(directory)
        val set = manager.trustedManifest(checkNotNull(manager.releaseManifest())).resolve()
        check(set.source == HelperSource.CUSTOM)
        check(set.files.map { it.name } == names)
        if (target.startsWith("linux-")) {
            val expected = set.files.single { it.name == "bwrap" }.sha256.toByteArray(Charsets.US_ASCII)
            check(expected.size == 64 && set.verifiedBytes("bwrap.sha256").contentEquals(expected))
        }
        manager.trustedManifest(set.manifest()).resolve().use { reopened ->
            check(reopened.files == set.files)
            manager.validate(reopened)
        }
        if (!windows) {
            unsupported { WindowsSetup.install(helpers = set) }
            unsupported { WindowsSetup.status(helpers = set) }
            unsupported { WindowsSetup.verify(set) }
            unsupported { WindowsSetup.stats(set) }
            unsupported { WindowsSetup.maintenance(set) }
            unsupported { WindowsSetup.prune("project", dryRun = true, helpers = set) }
            unsupported { WindowsSetup.pruneAll(dryRun = true, helpers = set) }
            unsupported { WindowsSetup.uninstall(set) }
        }
        for (name in names) {
            val path = directory.resolve(name)
            val length = Files.size(path)
            Files.write(path, byteArrayOf(1), StandardOpenOption.APPEND)
            try {
                try {
                    set.verifiedBytes(name)
                    error("Read ignored the changed $name")
                } catch (failure: CageforgeInitializationException) {
                    check(failure.code == "helper_checksum_mismatch") { failure }
                }
                if (windows) {
                    try {
                        WindowsSetup.status(helpers = set)
                        error("Setup ignored the changed $name")
                    } catch (failure: CageforgeWindowsSetupException) {
                        check(failure.code == "helper_checksum_mismatch") { failure }
                    }
                }
                try {
                    Cageforge.builder().helpers(set).build(context).use { sandbox ->
                        sandbox.start().use { error("Launch ignored the changed $name") }
                    }
                } catch (failure: CageforgeInitializationException) {
                    check(failure.code == "helper_checksum_mismatch") { failure }
                }
            } finally {
                FileChannel.open(path, StandardOpenOption.WRITE).use { it.truncate(length) }
            }
        }
        set.verify()
        return set
    }

    @JvmStatic
    fun close(set: NativeHelpers) {
        set.close()
        if (WindowsSetup.isSupported()) {
            try {
                WindowsSetup.status(helpers = set)
                error("Setup accepted a closed helper set")
            } catch (_: CageforgeInitializationException) {
                // A closed selection must never silently switch to the packaged pair.
            }
        }
        for (file in set.files) Files.delete(set.directory.resolve(file.name))
        Files.delete(set.directory)
        println("explicit-helpers=ok")
    }

    private fun unsupported(operation: () -> Unit) {
        try {
            operation()
            error("Windows setup unexpectedly succeeded on this platform")
        } catch (_: UnsupportedPlatformException) {
            // Check the platform before accessing setup state.
        }
    }
}
