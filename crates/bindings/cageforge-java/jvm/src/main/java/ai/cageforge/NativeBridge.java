// SPDX-License-Identifier: Apache-2.0

package ai.cageforge;

final class NativeBridge {
    private NativeBridge() {}

    record Options(String[] argv, String cwd, String[] names, String[] values,
                   String stdin, String stdout, String stderr, String timeoutMode, long timeoutMillis,
                   String base, String[] filters) {}

    static native long nativeManageHelpers(
            String operation, String directory, String source, boolean replace, byte[] manifest, String manifestFile,
            String[] missingDirectory);

    static native String[] nativeHelperInfo(long helpers);

    static native byte[] nativeHelperManifest(long helpers);

    static native void nativeVerifyHelpers(long helpers);

    static native String nativeReleaseUrl();

    static native byte[] nativeReleaseManifest();

    static native boolean nativeHasEmbedded();

    static native void nativeValidateHelpers(long helpers);

    static native byte[] nativeVerifiedHelperBytes(long helpers, String name);

    static native void nativeCheckHelperDigest(long helpers, String name, String digest);

    static native void nativeCloseHelpers(long helpers);

    static native long nativeReadCeiling(String source, boolean file, String name, String base);

    static native long nativeBuildCeiling(
            String[] paths, String[] domains, boolean offline, long[] limits,
            String system, String[] custom, String temp,
            boolean pipes, boolean sockets, String base);

    static native long nativeIntersectCeilings(long[] ceilings);

    static native String[] nativeCeilingLayers(long ceiling);

    static native String[] nativeCeilingRoots(long ceiling);

    static native String[] nativeCeilingNetworkLimits(long ceiling);

    static native String nativeLinuxGui(long runtime);

    static native String nativeNetworkRoute(long runtime);

    static native String[] nativeNetworkLimits(long runtime);

    static native String[] nativeNetworkUsage(long runtime);

    static native String[] nativeGateway(long runtime);

    static native String nativeExplain(long runtime);

    static native long nativeCreate(
            String source, boolean file,
            String profile,
            String currentDirectory,
            String nativeDirectory,
            String minimalDirectory, long ceiling, long helpers);

    static native String[] nativeTemplateNames();

    static native String nativeTemplateToml(String name);

    static native String nativeProfileDescription(String toml, String profile);

    static native String nativeConfigToml(
            String[] paths, String[] accesses, String system, String[] systemPaths,
            String currentDirectory, String[] environment,
            String temp, String description, String linuxGui, String backend, boolean osPipes, boolean osSockets,
            String[] domains, boolean offline, long[] limits, String approval, long timeoutMillis, String persistence);

    static native String[] nativeProfileNames(String toml);

    static native void nativeCheckToml(
            String toml, boolean file,
            String profile,
            String currentDirectory,
            String minimalDirectory, long ceiling);

    static native long nativePermissionRequest(
            String toml,
            String profile,
            String currentDirectory,
            String minimalDirectory,
            String toolId,
            String toolVersion,
            String manifestDigest,
            String configDigest, long ceiling);

    static native String nativeTraceSupportJson();

    static native String nativePermissionRequestJson(long request);

    static native String nativePermissionRequestToolId(long request);

    static native String nativePermissionRequestToolVersion(long request);

    static native String nativePermissionRequestPlatform(long request);

    static native String nativePermissionRequestLinuxGui(long request);

    static native String nativePermissionRequestArchitecture(long request);

    static native String nativePermissionRequestManifestDigest(long request);

    static native String nativePermissionRequestConfigDigest(long request);

    static native String nativePermissionRequestDigest(long request);

    static native String nativePermissionRequestGrantId(long request);

    static native String[] nativePermissionRequestFilesystem(long request);

    static native String[] nativePermissionRequestNetwork(long request);

    static native void nativeClosePermissionRequest(long request);

    static native long nativeApprovePermissionRequest(long request, String scope);

    static native long nativeAccessRequest(
            long runtime, Options command, String[] filesystem, String[] network, boolean offline, long[] limits, String reason);

    static native void nativeCheckRequest(long request);

    static native String[] nativeAccessFields(long request, int field);

    static native boolean nativeCanRemember(long request);

    static native long nativeLaunchExpiry(long grant);

    static native boolean nativeGrantValidAt(long grant, long timestamp);

    static native String nativeLaunchScope(long grant);

    static native long nativeNarrow(long request, String[] filesystem, String[] network);

    static native long nativeWithExpiry(long request, long expiresAt);

    static native long nativeApproveAccess(long request, String scope);

    static native void nativeApply(long runtime, long grant);

    static native long nativeSpawn(long request, long grant, String log);

    static native Output nativeRun(long request, long grant, String log);

    static native boolean nativeSessionIdle(long runtime, long timeoutMillis);

    static native void nativeSessionClose(long runtime, long timeoutMillis);

    static native void nativeFreeAccess(long handle);

    static native long nativeGetAccess(long store, long request);

    static native void nativePutAccess(long store, long grant, long request);

    static native String nativePermissionGrantRequestDigest(long grant);

    static native String nativePermissionGrantScope(long grant);

    static native long nativePermissionGrantIssuedAt(long grant);

    static native String[] nativePermissionGrantApproved(long grant);

    static native boolean nativePermissionGrantMatches(long grant, long request);

    static native long nativePermissionGrantExpiresAt(long grant);

    static native void nativeClosePermissionGrant(long grant);

    static native void nativeVerifyOwnerDirectory(String path, boolean exclusiveAccess);

    static native long nativeOpenPermissionStore(String path);

    static native long nativePermissionStoreGet(long store, long request);

    static native void nativePermissionStorePut(long store, long grant, long request);

    static native String[] nativePermissionStoreListPage(long store, int pageSize, String cursor);

    static native String nativePermissionStoreRevoke(long store, String grantId);

    static native void nativePermissionStoreRevokeAll(long store);

    static native void nativeClosePermissionStore(long store);

    static native long nativeStartSession(long runtime);

    static native void nativeShutdownSession(long runtime);

    static native String[] nativeEnvironmentOverrides(String[] names, String[] values);

    static native String[] nativeEnvironmentFilters(String[] filters);

    static native void nativeCheckCommand(long runtime, Options command);

    static native long nativeLaunch(long runtime, Options command, String diagnosticLog);

    static native Output nativeOutput(long runtime, Options command, String diagnosticLog);

    static native ProcessResult nativeStatus(long runtime, Options command, String diagnosticLog);

    static native void nativeClosedProcessError();

    static native String[] nativeWarnings(long process);

    static native int nativeId(long process);

    static native boolean nativeHasStdin(long process);

    static native boolean nativeHasStdout(long process);

    static native boolean nativeHasStderr(long process);

    static native ProcessResult nativeTryWait(long process);

    static native ProcessResult nativeWait(long process);

    static native ProcessResult nativeWaitTimeout(long process, long millis);

    static native void nativeKill(long process);

    static native byte[] nativeReadStdout(long process, int size);

    static native byte[] nativeReadStderr(long process, int size);

    static native int nativeWriteStdin(long process, byte[] data);

    static native void nativeCloseStdin(long process);

    static native void nativeCloseRuntime(long runtime);

    static native void nativeCloseProcess(long process);

    static native void nativeWindowsInstall(String nativeDirectory, long helpers, String target);

    static native String[] nativeWindowsSetupStatus(
            String nativeDirectory, long helpers, String backend, boolean usesProxy);

    static native void nativeWindowsVerify(String nativeDirectory, long helpers);

    static native String[] nativeWindowsMaintenance(String nativeDirectory, long helpers);

    static native String[] nativeWindowsUpdateMaintenance(
            String nativeDirectory, long helpers, String revision, boolean enabled,
            long checkIntervalHours, long unusedDays, long maxDatabaseMib,
            long targetDatabaseMib, long idleSeconds);

    static native String[] nativeWindowsStats(String nativeDirectory, long helpers);

    static native String[] nativeWindowsPrune(
            String nativeDirectory, long helpers, String project, boolean all, boolean dryRun);

    static native String[] nativeWindowsUninstall(String nativeDirectory, long helpers);

    static native String[] nativeWindowsPruneRecovery(boolean discard, boolean dryRun);
}
