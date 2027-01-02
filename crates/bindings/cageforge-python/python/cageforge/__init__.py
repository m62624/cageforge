"""Python facade for the Cageforge cross-platform sandbox."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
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
    CeilingLayer,
    CeilingSource,
    Command,
    CommandRequest,
    DomainChange,
    GatewayConfig,
    GrantId,
    GrantPage,
    GrantPageCursor,
    GrantSummary,
    HelperManager,
    HelperStatus,
    LaunchBuilder,
    LaunchGrant,
    LaunchRequest,
    LaunchWarning,
    LocalIpcEndpoint,
    NativeHelpers,
    NetworkLimits,
    NetworkLimitsChange,
    NetworkUsage,
    OneShot,
    Output,
    OwnerDirectoryPolicy,
    PathChange,
    PermissionChanges,
    PermissionGrant,
    PermissionRequest,
    PermissionSet,
    PolicyCeiling,
    PolicyCeilingBuilder,
    PolicyReview,
    ProcessResult,
    RevokeResult,
    RuntimeContext,
    SandboxBuilder,
    SandboxProcess,
    Session,
    SessionBuilder,
    SessionGrant,
    SessionRequest,
    UnsupportedPlatformError,
    WindowsMaintenanceSettings,
    WindowsMaintenanceStatus,
    WindowsProject,
    WindowsPruneReport,
    WindowsSetup,
    WindowsSetupStats,
    WindowsSetupStatus,
    WindowsUninstallReport,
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


class DomainAccess(_StringOption):
    """Access to a domain or domain and port."""

    ALLOW = "allow"
    DENY = "deny"


class PermissionMode(_StringOption):
    """Choose when the trusted host must review a command or change.

    PREFLIGHT requires command approval. ON_DEMAND requires approval for
    permission changes. PREFLIGHT_AND_ON_DEMAND enables both checks.
    """

    DISABLED = "disabled"
    PREFLIGHT = "preflight"
    ON_DEMAND = "on-demand"
    PREFLIGHT_AND_ON_DEMAND = "preflight-and-on-demand"


class StdioMode(_StringOption):
    """Routing for one standard stream."""

    NULL = "null"
    PIPE = "pipe"
    INHERIT = "inherit"


class LinuxGuiMode(_StringOption):
    """Private display protocols for Linux commands running offline or through the proxy."""

    DISABLED = "disabled"
    AUTO = "auto"
    WAYLAND = "wayland"
    X11 = "x11"


class WindowsBackend(_StringOption):
    """Select an execution engine before checking the policy."""

    AUTO = "auto"
    ACL = "acl"
    MXC = "mxc"


class NetworkMode(_StringOption):
    """Ownership of IP networking in a reviewed policy."""

    DISABLED = "disabled"
    ENABLED = "enabled"
    EXTERNAL = "external"


class HelperSource(_StringOption):
    """Source of a verified selection of native helpers."""

    EMBEDDED = "embedded"
    DOWNLOADED = "downloaded"
    BUILT = "built"
    CUSTOM = "custom"


class NetworkRoute(_StringOption):
    """IP network route for the current or proposed policy."""

    OFFLINE = "offline"
    DIRECT = "direct"
    PROXY = "proxy"
    EXTERNAL = "external"


class DomainMode(_StringOption):
    """Default policy for destinations outside the listed domain rules."""

    DISABLED = "disabled"
    ENABLED = "enabled"
    RESTRICTED = "restricted"


class FilesystemOperation(_StringOption):
    """A capability in a resolved permission set."""

    READ = "read"
    WRITE = "write"
    DENY = "deny"


class RequestTarget(_StringOption):
    """The invocation or future commands under review."""

    COMMAND = "command"
    FUTURE_COMMANDS = "future-commands"


class TimeoutMode(_StringOption):
    """Process lifetime after the configured command starts."""

    BACKEND_DEFAULT = "backend-default"
    LIMIT = "limit"
    DISABLED = "disabled"


class ApprovalPersistence(_StringOption):
    """Maximum lifetime the host may select for an approval."""

    LAUNCH = "launch"
    SESSION = "session"
    PERSISTENT = "persistent"


class EnvironmentBase(_StringOption):
    """Variables inherited before command filters and overrides apply."""

    ALL = "all"
    CORE = "core"
    NONE = "none"


class EnvironmentFilterAction(_StringOption):
    """Include or exclude environment names matching a pattern."""

    INCLUDE = "include"
    EXCLUDE = "exclude"


class FilesystemMode(_StringOption):
    """Enforcement mode of one filesystem declaration."""

    RESTRICTED = "restricted"
    UNRESTRICTED = "unrestricted"
    EXTERNAL = "external"


class LocalNetworkAccess(_StringOption):
    """Whether the policy permits non-public IP destinations."""

    ALLOW = "allow"
    DENY = "deny"


class UnixSocketMode(_StringOption):
    """Treatment of Unix sockets outside explicit rules."""

    DISABLED = "disabled"
    ENABLED = "enabled"
    RESTRICTED = "restricted"


class WindowsNamedPipeMode(_StringOption):
    """Whether to accept Windows process and pipe permissions."""

    STRICT = "strict"
    OS_POLICY = "os_policy"


class PermissionScope(_StringOption):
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
        """Return a grant after the host confirms the request.

        For a session change, call session.apply(grant) to update future commands.
        """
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
    "ApprovalPersistence",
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
    "CeilingLayer",
    "CeilingSource",
    "Command",
    "CommandRequest",
    "DomainAccess",
    "DomainChange",
    "DomainMode",
    "EnvironmentBase",
    "EnvironmentFilterAction",
    "FilesystemMode",
    "FilesystemOperation",
    "GatewayConfig",
    "GrantId",
    "GrantPage",
    "GrantPageCursor",
    "GrantSummary",
    "HelperManager",
    "HelperSource",
    "HelperStatus",
    "LaunchBuilder",
    "LaunchGrant",
    "LaunchRequest",
    "LaunchWarning",
    "LinuxGuiMode",
    "LocalIpcEndpoint",
    "LocalNetworkAccess",
    "NativeHelpers",
    "NetworkLimits",
    "NetworkLimitsChange",
    "NetworkMode",
    "NetworkRoute",
    "NetworkUsage",
    "OneShot",
    "Output",
    "OwnerDirectoryPolicy",
    "PathChange",
    "PermissionApprover",
    "PermissionChanges",
    "PermissionGrant",
    "PermissionMode",
    "PermissionRequest",
    "PermissionScope",
    "PermissionSet",
    "PermissionStore",
    "PolicyCeiling",
    "PolicyCeilingBuilder",
    "PolicyReview",
    "ProcessResult",
    "RequestTarget",
    "RevokeResult",
    "RuntimeContext",
    "SandboxBuilder",
    "SandboxProcess",
    "Session",
    "SessionBuilder",
    "SessionGrant",
    "SessionRequest",
    "StdioMode",
    "SystemPaths",
    "Temp",
    "TimeoutMode",
    "UnixSocketMode",
    "UnsupportedPlatformError",
    "WindowsBackend",
    "WindowsMaintenanceSettings",
    "WindowsMaintenanceStatus",
    "WindowsNamedPipeMode",
    "WindowsProject",
    "WindowsPruneReport",
    "WindowsSetup",
    "WindowsSetupStats",
    "WindowsSetupStatus",
    "WindowsUninstallReport",
    "native_target",
    "verify_owner_directory",
    "wait_for_async",
]


async def wait_for_async(process: SandboxProcess) -> ProcessResult:
    """Wait off the event loop. Cancellation asks the process tree to stop."""

    try:
        return await asyncio.to_thread(process.wait)
    except asyncio.CancelledError:
        # Every worker in the default executor may be waiting on a child.
        # Start one independent worker only when cancellation needs it.
        stop = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cageforge-stop")
        try:
            await asyncio.get_running_loop().run_in_executor(stop, process.kill)
        except CageforgeError:
            pass
        finally:
            stop.shutdown(wait=False)
        raise
