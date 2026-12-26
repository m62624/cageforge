"""Python facade for the Cageforge cross-platform sandbox."""

import asyncio
from enum import Enum

from ._cageforge import (
    Cageforge,
    CageforgeConfigurationError,
    CageforgeError,
    CageforgeEscalationError,
    CageforgeGrantNotFoundError,
    CageforgeInitializationError,
    CageforgeInvalidCursorError,
    CageforgeInvalidGrantIdError,
    CageforgeInvalidPageSizeError,
    CageforgeLaunchError,
    CageforgeListingSnapshotExpiredError,
    CageforgeOwnerDirectoryError,
    CageforgePermissionError,
    CageforgeProcessError,
    CageforgeStoreError,
    CageforgeStoreFormatError,
    CageforgeStoreLockedError,
    CageforgeStorePathError,
    CageforgeStoreReadError,
    CageforgeStoreWriteError,
    CageforgeStreamError,
    CageforgeWindowsSetupError,
    GrantId,
    GrantPage,
    GrantPageCursor,
    GrantSummary,
    LaunchWarning,
    LocalIpcEndpoint,
    OneShot,
    OwnerDirectoryPolicy,
    PermissionApprover,
    PermissionEscalationRequest,
    PermissionGrant,
    PermissionRequest,
    PermissionStore,
    ProcessResult,
    RevokeResult,
    RuntimeContext,
    SandboxProcess,
    Session,
    UnsupportedPlatformError,
    WindowsSetup,
    WindowsSetupStatus,
    native_target,
    verify_owner_directory,
)


class Access(str, Enum):
    """Access for one file or directory."""

    READ = "read"
    READ_WRITE = "read-write"
    DENY = "deny"


class SystemPaths(str, Enum):
    """Read-only system sets. Pass system_paths for a custom set."""

    STANDARD = "standard"
    MINIMAL = "minimal"


class Temp(str, Enum):
    """Private storage lasts for one session or one standalone command."""

    DISABLED = "disabled"
    PRIVATE = "private"


__all__ = [
    "Access",
    "Cageforge",
    "CageforgeConfigurationError",
    "CageforgeError",
    "CageforgeEscalationError",
    "CageforgeGrantNotFoundError",
    "CageforgeInitializationError",
    "CageforgeInvalidCursorError",
    "CageforgeInvalidGrantIdError",
    "CageforgeInvalidPageSizeError",
    "CageforgeLaunchError",
    "CageforgeListingSnapshotExpiredError",
    "CageforgeOwnerDirectoryError",
    "CageforgePermissionError",
    "CageforgeProcessError",
    "CageforgeStoreError",
    "CageforgeStoreFormatError",
    "CageforgeStoreLockedError",
    "CageforgeStorePathError",
    "CageforgeStoreReadError",
    "CageforgeStoreWriteError",
    "CageforgeStreamError",
    "CageforgeWindowsSetupError",
    "GrantId",
    "GrantPage",
    "GrantPageCursor",
    "GrantSummary",
    "LaunchWarning",
    "LocalIpcEndpoint",
    "OneShot",
    "OwnerDirectoryPolicy",
    "PermissionApprover",
    "PermissionEscalationRequest",
    "PermissionGrant",
    "PermissionRequest",
    "PermissionStore",
    "ProcessResult",
    "RevokeResult",
    "RuntimeContext",
    "SandboxProcess",
    "Session",
    "SystemPaths",
    "Temp",
    "UnsupportedPlatformError",
    "WindowsSetup",
    "WindowsSetupStatus",
    "native_target",
    "verify_owner_directory",
    "wait_for_async",
]


async def wait_for_async(process: SandboxProcess) -> ProcessResult:
    """Wait for a process without blocking the current asyncio event loop."""

    wait_task = asyncio.create_task(asyncio.to_thread(process.wait))
    try:
        return await wait_task
    except asyncio.CancelledError:
        try:
            await asyncio.to_thread(process.kill)
        except CageforgeError:
            pass
        raise
