// SPDX-License-Identifier: Apache-2.0

//! Filesystem lowering, namespace and executable diagnostics.

use std::{fmt, io, path::PathBuf};
use thiserror::Error;

/// A typed failure while translating a portable filesystem rule to Bubblewrap
/// mounts. Each variant identifies the failed operation without requiring a
/// caller to parse an implementation-specific reason string.
#[derive(Debug, Error)]
pub enum FilesystemLoweringError {
    /// Metadata for a native path could not be inspected.
    #[error("cannot inspect {operation} metadata: {source}")]
    Metadata {
        /// Operation being performed.
        operation: FilesystemMetadataOperation,
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// A mount target was empty or relative.
    #[error("mount target must be an absolute non-empty path")]
    InvalidMountTarget,
    /// The requested target overlaps a backend-reserved path.
    #[error("the Linux backend reserves /proc and its private runtime/state mounts")]
    ReservedRuntimePath,
    /// The fixed in-sandbox gateway socket has no parent directory.
    #[error("gateway socket has no parent directory")]
    GatewaySocketParentMissing,
    /// A mount source could not be canonicalized before Bubblewrap lowering.
    #[error("cannot canonicalize the mount source: {source}")]
    Canonicalize {
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// A deny target was incorrectly passed to a canonical bind-mount operation.
    #[error("deny access cannot be lowered as a canonical bind mount")]
    DenyCanonicalBind,
    /// A deny target was incorrectly passed to a descriptor bind-mount operation.
    #[error("deny access cannot be lowered as a descriptor bind mount")]
    DenyDescriptorBind,
    /// An immutable executable snapshot could not be opened for Bubblewrap.
    #[error("cannot open the immutable executable snapshot: {source}")]
    OpenExecutableSnapshot {
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// A mount source contained an embedded NUL byte.
    #[error("mount source contains NUL")]
    SourceContainsNul,
    /// A mount source descriptor could not be opened.
    #[error("cannot open the mount source: {source}")]
    OpenSource {
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
    /// A generated Bubblewrap argument did not refer to a retained mount descriptor.
    #[error("Bubblewrap mount descriptor {descriptor} was not retained for launch")]
    UnretainedMountDescriptor {
        /// Descriptor named by the generated Bubblewrap argument.
        descriptor: i32,
    },
    /// The filesystem root cannot be replaced with a deny mask.
    #[error("the filesystem root cannot be masked")]
    RootCannotBeMasked,
    /// An attempted protected mask crosses a writable symbolic link.
    #[error("protected path crosses writable symbolic link {symlink:?}")]
    WritableSymlink {
        /// Symbolic link that would make the mask escape its writable root.
        symlink: PathBuf,
    },
    /// A bind mount source or destination crosses a writable symbolic link.
    #[error("bind mount crosses writable symbolic link {symlink:?}")]
    WritableSymlinkMount {
        /// Symbolic link that would make the bind mount escape its writable root.
        symlink: PathBuf,
    },
    /// The shared empty mask source could not be opened.
    #[error("cannot open the empty mask source: {source}")]
    EmptyMaskSource {
        /// Operating-system failure.
        #[source]
        source: io::Error,
    },
}

/// The filesystem operation whose native lowering failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemMetadataOperation {
    /// Inspecting a requested scope.
    Scope,
    /// Inspecting a mask target.
    Mask,
    /// Inspecting an ancestor while checking a writable symlink boundary.
    WritableSymlinkAncestor,
    /// Inspecting a descendant mount target.
    DescendantMount,
}

/// A Bubblewrap command-line option required by the Linux backend.
///
/// Values identify missing executable support, not options that an application
/// or end user must pass manually. [`Self::purpose`] explains why Cageforge
/// requires each flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BubblewrapFlag {
    /// `--as-pid-1` support.
    AsPidOne,
    /// `--bind` support.
    Bind,
    /// `--bind-fd` support.
    BindFd,
    /// `--bind-try` support.
    BindTry,
    /// `--cap-drop` support.
    CapabilityDrop,
    /// `--chdir` support.
    ChangeDirectory,
    /// `--disable-userns` support.
    DisableUserNamespace,
    /// `--dir` support.
    Directory,
    /// `--dev` support.
    Devices,
    /// `--die-with-parent` support.
    DieWithParent,
    /// `--new-session` support.
    NewSession,
    /// `--perms` support.
    Permissions,
    /// `--proc` support.
    Proc,
    /// `--remount-ro` support.
    RemountReadOnly,
    /// `--ro-bind` support.
    ReadOnlyBind,
    /// `--ro-bind-data` support.
    ReadOnlyBindData,
    /// `--ro-bind-fd` support.
    ReadOnlyBindFd,
    /// `--tmpfs` support.
    Tmpfs,
    /// `--unshare-ipc` support.
    UnshareIpc,
    /// `--unshare-net` support.
    UnshareNetwork,
    /// `--unshare-pid` support.
    UnsharePid,
    /// `--unshare-user` support.
    UnshareUser,
}

/// A Linux namespace required by the Bubblewrap process boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxNamespace {
    /// User and mount privilege isolation established by `--unshare-user`.
    User,
    /// Process-tree isolation established by `--unshare-pid`.
    Pid,
    /// System V IPC isolation established by `--unshare-ipc`.
    Ipc,
    /// Network-stack isolation established by `--unshare-net`.
    Network,
}

/// Trusted executable captured into an immutable Linux launch snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxExecutable {
    /// Bubblewrap namespace launcher.
    Bubblewrap,
    /// Cageforge process-hardening helper.
    HardeningHelper,
}

/// Operation used while creating an immutable executable snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutableSnapshotOperation {
    /// Creating the anonymous executable file.
    Create,
    /// Cloning the validated source descriptor.
    CloneSource,
    /// Rewinding the validated source descriptor.
    RewindSource,
    /// Copying the executable bytes.
    Copy,
    /// Applying executable-only permissions.
    Permissions,
    /// Sealing the bytes against later mutation.
    Seal,
    /// Reopening the sealed snapshot through a read-only launch descriptor.
    OpenSnapshot,
}

/// The expected invariant when portable and native filesystem decisions
/// disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyLoweringExpectation {
    /// A directly matched deny glob must lower to a denied path.
    DenyGlobMatch,
}

impl fmt::Display for FilesystemMetadataOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let operation = match self {
            Self::Scope => "scope",
            Self::Mask => "mask",
            Self::WritableSymlinkAncestor => "writable symlink ancestor",
            Self::DescendantMount => "descendant mount",
        };
        formatter.write_str(operation)
    }
}

impl BubblewrapFlag {
    /// Every Bubblewrap flag required by the current Linux backend.
    pub const ALL: [Self; 22] = [
        Self::AsPidOne,
        Self::Bind,
        Self::BindFd,
        Self::BindTry,
        Self::CapabilityDrop,
        Self::ChangeDirectory,
        Self::DisableUserNamespace,
        Self::Directory,
        Self::Devices,
        Self::DieWithParent,
        Self::NewSession,
        Self::Permissions,
        Self::Proc,
        Self::RemountReadOnly,
        Self::ReadOnlyBind,
        Self::ReadOnlyBindData,
        Self::ReadOnlyBindFd,
        Self::Tmpfs,
        Self::UnshareIpc,
        Self::UnshareNetwork,
        Self::UnsharePid,
        Self::UnshareUser,
    ];

    /// Returns the exact Bubblewrap command-line flag.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AsPidOne => "--as-pid-1",
            Self::Bind => "--bind",
            Self::BindFd => "--bind-fd",
            Self::BindTry => "--bind-try",
            Self::CapabilityDrop => "--cap-drop",
            Self::ChangeDirectory => "--chdir",
            Self::DisableUserNamespace => "--disable-userns",
            Self::Directory => "--dir",
            Self::Devices => "--dev",
            Self::DieWithParent => "--die-with-parent",
            Self::NewSession => "--new-session",
            Self::Permissions => "--perms",
            Self::Proc => "--proc",
            Self::RemountReadOnly => "--remount-ro",
            Self::ReadOnlyBind => "--ro-bind",
            Self::ReadOnlyBindData => "--ro-bind-data",
            Self::ReadOnlyBindFd => "--ro-bind-fd",
            Self::Tmpfs => "--tmpfs",
            Self::UnshareIpc => "--unshare-ipc",
            Self::UnshareNetwork => "--unshare-net",
            Self::UnsharePid => "--unshare-pid",
            Self::UnshareUser => "--unshare-user",
        }
    }

    /// Explains the security or launch operation that needs this flag.
    pub const fn purpose(self) -> &'static str {
        match self {
            Self::AsPidOne => {
                "runs the Cageforge hardening helper as PID 1 without a separate Bubblewrap reaper"
            }
            Self::Bind => "mounts explicitly writable host paths into the sandbox",
            Self::BindFd => {
                "mounts writable paths from descriptors pinned before the sandbox starts"
            }
            Self::BindTry => "restores optional host shared memory only when that path exists",
            Self::CapabilityDrop => "removes every Linux capability from the sandboxed command",
            Self::ChangeDirectory => "enters the validated working directory before execution",
            Self::DisableUserNamespace => {
                "prevents the command from creating nested user namespaces"
            }
            Self::Directory => "creates required in-sandbox mount-point directories",
            Self::Devices => "creates the isolated /dev filesystem",
            Self::DieWithParent => "kills the sandbox boundary if Bubblewrap or its parent dies",
            Self::NewSession => "starts the sandbox in a separate terminal session",
            Self::Permissions => {
                "sets exact modes on synthetic mount targets, mask files, and the hardening helper"
            }
            Self::Proc => "mounts procfs for the sandbox PID namespace",
            Self::RemountReadOnly => "makes completed mount targets read-only",
            Self::ReadOnlyBind => "mounts explicitly readable host paths without write access",
            Self::ReadOnlyBindData => {
                "materializes immutable file masks and the hardening helper from Cageforge descriptors"
            }
            Self::ReadOnlyBindFd => {
                "mounts read-only paths from descriptors pinned before the sandbox starts"
            }
            Self::Tmpfs => "creates isolated filesystem roots and in-memory deny masks",
            Self::UnshareIpc => "isolates System V IPC and POSIX message queues",
            Self::UnshareNetwork => "isolates the network stack when direct networking is denied",
            Self::UnsharePid => "isolates process identifiers and the process tree",
            Self::UnshareUser => "creates the user and mount privilege boundary",
        }
    }
}

impl fmt::Display for BubblewrapFlag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl LinuxNamespace {
    pub(crate) const fn bubblewrap_flag(self) -> &'static str {
        match self {
            Self::User => "--unshare-user",
            Self::Pid => "--unshare-pid",
            Self::Ipc => "--unshare-ipc",
            Self::Network => "--unshare-net",
        }
    }

    pub(crate) const fn host_guidance(self) -> &'static str {
        match self {
            Self::User => {
                "Enable unprivileged user namespaces and permit them in the host security policy"
            }
            Self::Pid => {
                "Ensure the kernel and any outer container permit CLONE_NEWPID/PID namespaces"
            }
            Self::Ipc => {
                "Ensure the kernel and any outer container permit CLONE_NEWIPC/IPC namespaces"
            }
            Self::Network => {
                "Ensure the kernel and any outer container permit CLONE_NEWNET/network namespaces"
            }
        }
    }

    pub(crate) const fn probe_stage(self) -> &'static str {
        match self {
            Self::User => "user namespace",
            Self::Pid => "PID namespace",
            Self::Ipc => "IPC namespace",
            Self::Network => "network namespace",
        }
    }
}

impl fmt::Display for LinuxNamespace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::User => "user",
            Self::Pid => "PID",
            Self::Ipc => "IPC",
            Self::Network => "network",
        })
    }
}

impl fmt::Display for LinuxExecutable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bubblewrap => formatter.write_str("Bubblewrap executable"),
            Self::HardeningHelper => formatter.write_str("Linux hardening helper"),
        }
    }
}

impl fmt::Display for ExecutableSnapshotOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Create => formatter.write_str("anonymous snapshot creation"),
            Self::CloneSource => formatter.write_str("source descriptor cloning"),
            Self::RewindSource => formatter.write_str("source descriptor rewind"),
            Self::Copy => formatter.write_str("snapshot byte copy"),
            Self::Permissions => formatter.write_str("snapshot permission setup"),
            Self::Seal => formatter.write_str("snapshot sealing"),
            Self::OpenSnapshot => formatter.write_str("read-only snapshot open"),
        }
    }
}

impl fmt::Display for PolicyLoweringExpectation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DenyGlobMatch => formatter.write_str("deny-glob match"),
        }
    }
}
