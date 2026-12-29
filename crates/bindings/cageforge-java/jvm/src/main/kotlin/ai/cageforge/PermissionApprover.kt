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
        return PermissionGrant.fromHandle(grant)
    }

    /** Approve the exact command the host reviewed. */
    fun approve(
        request: LaunchRequest,
        scope: PermissionScope,
    ): LaunchGrant = request.useNative { LaunchGrant.fromHandle(NativeBridge.nativeApproveAccess(it, scope.name.lowercase())) }

    /**
     * Issue a grant for the reviewed session change. The policy stays unchanged
     * until [Session.apply] consumes the grant for future commands.
     */
    fun approve(
        request: SessionRequest,
        scope: PermissionScope,
    ): SessionGrant = request.useNative { SessionGrant.fromHandle(NativeBridge.nativeApproveAccess(it, scope.name.lowercase())) }
}
