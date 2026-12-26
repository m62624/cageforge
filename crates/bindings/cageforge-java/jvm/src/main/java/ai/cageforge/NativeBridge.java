// SPDX-License-Identifier: Apache-2.0

package ai.cageforge;

final class NativeBridge {
    private NativeBridge() {}

    static native long nativeCreate(
            String toml,
            String profile,
            String currentDirectory,
            String nativeDirectory,
            String minimalDirectory);

    static native String nativeTemplateToml(String name);

    static native String nativeProfileDescription(String toml, String profile);

    static native String nativeConfigToml(
            String[] paths, String[] accesses, String system, String[] systemPaths,
            String temp, String description, String backend, boolean osPipes, boolean osSockets);

    static native String[] nativeProfileNames(String toml);

    static native void nativeCheckToml(
            String toml,
            String profile,
            String currentDirectory,
            String minimalDirectory);

    static native long nativePermissionRequest(
            String toml,
            String profile,
            String currentDirectory,
            String minimalDirectory,
            String toolId,
            String toolVersion,
            String manifestDigest,
            String configDigest);

    static native String nativeTraceSupportJson();

    static native String nativePermissionRequestJson(long request);

    static native String nativePermissionRequestToolId(long request);

    static native String nativePermissionRequestToolVersion(long request);

    static native String nativePermissionRequestPlatform(long request);

    static native String nativePermissionRequestDigest(long request);

    static native String nativePermissionRequestGrantId(long request);

    static native String[] nativePermissionRequestFilesystem(long request);

    static native String[] nativePermissionRequestNetwork(long request);

    static native void nativeClosePermissionRequest(long request);

    static native long nativeApprovePermissionRequest(long request, String scope);

    static native long nativeAccessRequest(
            long runtime, String[] argv, String[] filesystem, String[] network, String reason);

    static native String[] nativeAccessFields(long request, int field);

    static native boolean nativeCanRemember(long request);

    static native String nativeLaunchScope(long grant);

    static native long nativeNarrow(long request, String[] filesystem, String[] network);

    static native long nativeWithExpiry(long request, long expiresAt);

    static native long nativeApproveAccess(long request, String scope);

    static native void nativeExtend(long runtime, long grant);

    static native long nativeSpawn(long request, long grant, String log);

    static native Output nativeRun(long request, long grant);

    static native boolean nativeSessionIdle(long runtime, long timeoutMillis);

    static native void nativeSessionClose(long runtime, long timeoutMillis);

    static native void nativeFreeAccess(long handle);

    static native long nativeGetAccess(long store, long request);

    static native void nativePutAccess(long store, long grant, long request);

    static native String nativePermissionGrantRequestDigest(long grant);

    static native String nativePermissionGrantScope(long grant);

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

    static native long nativeLaunch(long runtime, String[] argv, String diagnosticLog);

    static native void nativeClosedProcessError();

    static native String[] nativeWarnings(long process);

    static native int nativeId(long process);

    static native boolean nativeHasStdin(long process);

    static native boolean nativeHasStdout(long process);

    static native boolean nativeHasStderr(long process);

    static native int nativeTryWait(long process);

    static native int nativeWait(long process);

    static native void nativeKill(long process);

    static native byte[] nativeReadStdout(long process, int size);

    static native byte[] nativeReadStderr(long process, int size);

    static native int nativeWriteStdin(long process, byte[] data);

    static native void nativeCloseStdin(long process);

    static native void nativeCloseRuntime(long runtime);

    static native void nativeCloseProcess(long process);

    static native void nativeWindowsInstall(String nativeDirectory, String target);

    static native String[] nativeWindowsSetupStatus(
            String nativeDirectory, String backend, boolean usesProxy);

    static native void nativeWindowsVerify(String nativeDirectory);

    static native String[] nativeWindowsStats(String nativeDirectory);

    static native String[] nativeWindowsPrune(String nativeDirectory, String project, boolean all, boolean dryRun);

    static native void nativeWindowsUninstall(String nativeDirectory);
}
