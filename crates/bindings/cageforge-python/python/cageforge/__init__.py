"""Python facade for the Cageforge cross-platform sandbox."""

from __future__ import annotations

import asyncio
from enum import Enum
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, overload

if TYPE_CHECKING:
    from typing_extensions import Self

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
    LaunchBuilder,
    LaunchGrant,
    LaunchRequest,
    LaunchWarning,
    LocalIpcEndpoint,
    OneShot,
    Output,
    OwnerDirectoryPolicy,
    PermissionGrant,
    PermissionRequest,
    ProcessResult,
    RevokeResult,
    RuntimeContext,
    SandboxProcess,
    Session,
    SessionBuilder,
    SessionGrant,
    SessionRequest,
    UnsupportedPlatformError,
    WindowsSetup,
    WindowsSetupStatus,
    native_target,
    verify_owner_directory,
)
from ._cageforge import (
    PermissionStore as _Store,
)


class _StringOption(str, Enum):
    """Each option takes one text value on all supported Python versions."""

    def __new__(cls, value: str) -> Self:
        return str.__new__(cls, value)


class Access(_StringOption):
    """Access for one file or directory."""

    READ = "read"
    READ_WRITE = "read-write"
    DENY = "deny"


class PermissionScope(Enum):
    """Select the lifetime explicitly when the host approves a request."""

    LAUNCH = "launch"
    SESSION = "session"
    PERSISTENT = "persistent"


class PermissionApprover:
    """Record a trusted host decision. Call approve only after confirmation."""

    @overload
    def approve(self, request: LaunchRequest, scope: PermissionScope) -> LaunchGrant: ...

    @overload
    def approve(self, request: SessionRequest, scope: PermissionScope) -> SessionGrant: ...

    @overload
    def approve(self, request: PermissionRequest, scope: PermissionScope) -> PermissionGrant: ...

    def approve(
        self,
        request: LaunchRequest | SessionRequest | PermissionRequest,
        scope: PermissionScope,
    ) -> LaunchGrant | SessionGrant | PermissionGrant:
        if not isinstance(scope, PermissionScope):
            raise TypeError("Select a PermissionScope")
        if not isinstance(request, (LaunchRequest, SessionRequest, PermissionRequest)):
            raise TypeError("Expected a Cageforge request")
        return request._approve(scope.value)


class PermissionStore:
    """The host explicitly selects a private path and saves approved decisions."""

    def __init__(self, path: str | Path) -> None:
        self._store = _Store.open(path)

    @classmethod
    def open(cls, path: str | Path) -> PermissionStore:
        return cls(path)

    def path(self) -> Path:
        return self._store.path()

    @overload
    def get(self, request: LaunchRequest) -> LaunchGrant | None: ...

    @overload
    def get(self, request: PermissionRequest) -> PermissionGrant | None: ...

    def get(
        self, request: LaunchRequest | PermissionRequest
    ) -> LaunchGrant | PermissionGrant | None:
        if isinstance(request, LaunchRequest):
            return self._store._get_launch(request)
        return self._store.get(request)

    @overload
    def put(self, grant: LaunchGrant, request: LaunchRequest) -> None: ...

    @overload
    def put(self, grant: PermissionGrant, request: PermissionRequest) -> None: ...

    def put(
        self,
        grant: LaunchGrant | PermissionGrant,
        request: LaunchRequest | PermissionRequest,
    ) -> None:
        if isinstance(grant, LaunchGrant) and isinstance(request, LaunchRequest):
            self._store._put_launch(grant, request)
        elif isinstance(grant, PermissionGrant) and isinstance(request, PermissionRequest):
            self._store.put(grant, request)
        else:
            raise TypeError("Select the grant for this request")

    def list_page(self, page_size: int = 50, cursor: GrantPageCursor | None = None) -> GrantPage:
        return self._store.list_page(page_size, cursor)

    def revoke(self, id: GrantId) -> RevokeResult:
        return self._store.revoke(id)

    def revoke_all(self) -> None:
        self._store.revoke_all()

    def close(self) -> None:
        self._store.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        error: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()


class SystemPaths(_StringOption):
    """Read-only system sets. Pass system_paths for a custom set."""

    STANDARD = "standard"
    MINIMAL = "minimal"


class Temp(_StringOption):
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
    "LaunchBuilder",
    "LaunchGrant",
    "LaunchRequest",
    "LaunchWarning",
    "LocalIpcEndpoint",
    "OneShot",
    "Output",
    "OwnerDirectoryPolicy",
    "PermissionApprover",
    "PermissionGrant",
    "PermissionRequest",
    "PermissionScope",
    "PermissionStore",
    "ProcessResult",
    "RevokeResult",
    "RuntimeContext",
    "SandboxProcess",
    "Session",
    "SessionBuilder",
    "SessionGrant",
    "SessionRequest",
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
