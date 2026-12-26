package ai.cageforge

/** Trusted host capability that issues an opaque grant for a request. */
class PermissionApprover {
    /** Approves the complete request with the selected lifetime. */
    fun approve(
        request: PermissionRequest,
        scope: PermissionScope,
    ): PermissionGrant {
        val grant =
            request.useNative { handle ->
                NativeBridge.nativeApprovePermissionRequest(handle, scope.name.lowercase())
            }
        if (grant == 0L) throw CageforgePermissionException("Cageforge permission approval failed")
        return try {
            PermissionGrant(
                handle = grant,
                requestDigest = NativeBridge.nativePermissionGrantRequestDigest(grant),
                scope = NativeBridge.nativePermissionGrantScope(grant),
                expiresAt = NativeBridge.nativePermissionGrantExpiresAt(grant).takeUnless { it < 0 },
            )
        } catch (error: Throwable) {
            NativeBridge.nativeClosePermissionGrant(grant)
            throw error
        }
    }

    /** Approve the exact command the host reviewed. */
    fun approve(
        request: LaunchRequest,
        scope: PermissionScope,
    ): LaunchGrant = request.useNative { LaunchGrant.fromHandle(NativeBridge.nativeApproveAccess(it, scope.name.lowercase())) }

    /** Approve access for future commands in one open session. */
    fun approve(
        request: SessionRequest,
        scope: PermissionScope,
    ): SessionGrant = request.useNative { SessionGrant.fromHandle(NativeBridge.nativeApproveAccess(it, scope.name.lowercase())) }
}
