// SPDX-License-Identifier: Apache-2.0

//! Convert the package's public enums and nonnegative integer values.
//! Matching an enum class before extracting its value keeps options with
//! the same spelling (for example, the two DENY variants) distinct.

use pyo3::{
    Borrowed, Bound, FromPyObject, IntoPyObject, PyAny, PyErr, PyResult, Python,
    exceptions::PyTypeError,
    types::{PyAnyMethods, PyBool, PyInt},
};
use pyo3_stub_gen::{PyStubType, TypeInfo};

#[derive(Clone, Copy)]
pub(super) struct Integer(pub u64);

#[derive(Clone, Copy)]
pub(super) enum Builtin {
    Standard,
    Minimal,
}

#[derive(Clone, Copy)]
pub(super) enum Target {
    Command,
    FutureCommands,
}

#[derive(Clone, Copy)]
pub(super) enum Timeout {
    BackendDefault,
    Disabled,
    Limit,
}

macro_rules! option_type {
    ($name:ident, $value:ty, {$($key:literal => $variant:path),+ $(,)?}) => {
        #[derive(Clone, Copy)]
        pub(super) struct $name(pub $value);

        impl $name {
            pub(super) fn value(self) -> &'static str {
                match self.0 { $($variant => $key,)+ }
            }
        }

        impl PyStubType for $name {
            fn type_output() -> TypeInfo {
                TypeInfo::with_module(concat!("cageforge.", stringify!($name)), "cageforge".into())
            }
        }

        impl FromPyObject<'_, '_> for $name {
            type Error = PyErr;
            fn extract(obj: Borrowed<'_, '_, PyAny>) -> PyResult<Self> {
                let class = obj.py().import("cageforge")?.getattr(stringify!($name))?;
                let invalid = || PyTypeError::new_err(concat!("Expected ", stringify!($name)));
                if !obj.is_instance(&class)? {
                    return Err(invalid());
                }
                match obj.getattr("value")?.extract::<String>()?.as_str() {
                    $($key => Ok(Self($variant)),)+
                    _ => Err(invalid()),
                }
            }
        }

        impl<'py> IntoPyObject<'py> for $name {
            type Target = PyAny;
            type Output = Bound<'py, PyAny>;
            type Error = PyErr;

            fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
                let key = self.value();
                py.import("cageforge")?.getattr(stringify!($name))?.call1((key,))
            }
        }
    };
}

option_type!(Access, cageforge::Access, {
    "read" => cageforge::Access::Read,
    "read-write" => cageforge::Access::ReadWrite,
    "deny" => cageforge::Access::Deny,
});
option_type!(DomainAccess, cageforge::DomainAccess, {
    "allow" => cageforge::DomainAccess::Allow,
    "deny" => cageforge::DomainAccess::Deny,
});
option_type!(PermissionMode, cageforge::PermissionMode, {
    "disabled" => cageforge::PermissionMode::Disabled,
    "preflight" => cageforge::PermissionMode::Preflight,
    "on-demand" => cageforge::PermissionMode::OnDemand,
    "preflight-and-on-demand" => cageforge::PermissionMode::PreflightAndOnDemand,
});
option_type!(ApprovalPersistence, cageforge::ApprovalPersistence, {
    "launch" => cageforge::ApprovalPersistence::Launch,
    "session" => cageforge::ApprovalPersistence::Session,
    "persistent" => cageforge::ApprovalPersistence::Persistent,
});
option_type!(EnvironmentBase, cageforge::EnvironmentBase, {
    "all" => cageforge::EnvironmentBase::All,
    "core" => cageforge::EnvironmentBase::Core,
    "none" => cageforge::EnvironmentBase::None,
});
option_type!(EnvironmentFilterAction, cageforge::EnvironmentFilterAction, {
    "include" => cageforge::EnvironmentFilterAction::Include,
    "exclude" => cageforge::EnvironmentFilterAction::Exclude,
});
option_type!(FilesystemMode, cageforge::FilesystemMode, {
    "restricted" => cageforge::FilesystemMode::Restricted,
    "unrestricted" => cageforge::FilesystemMode::Unrestricted,
    "external" => cageforge::FilesystemMode::External,
});
option_type!(LocalNetworkAccess, cageforge::LocalNetworkAccess, {
    "allow" => cageforge::LocalNetworkAccess::Allow,
    "deny" => cageforge::LocalNetworkAccess::Deny,
});
option_type!(UnixSocketMode, cageforge::UnixSocketMode, {
    "disabled" => cageforge::UnixSocketMode::Disabled,
    "enabled" => cageforge::UnixSocketMode::Enabled,
    "restricted" => cageforge::UnixSocketMode::Restricted,
});
option_type!(WindowsNamedPipeMode, cageforge::WindowsNamedPipeMode, {
    "strict" => cageforge::WindowsNamedPipeMode::Strict,
    "os_policy" => cageforge::WindowsNamedPipeMode::OsPolicy,
});
option_type!(PermissionScope, cageforge::PermissionScope, {
    "launch" => cageforge::PermissionScope::Launch,
    "session" => cageforge::PermissionScope::Session,
    "persistent" => cageforge::PermissionScope::Persistent,
});
option_type!(StdioMode, cageforge::StdioMode, {
    "null" => cageforge::StdioMode::Null,
    "pipe" => cageforge::StdioMode::Pipe,
    "inherit" => cageforge::StdioMode::Inherit,
});
option_type!(LinuxGuiMode, cageforge::LinuxGuiMode, {
    "disabled" => cageforge::LinuxGuiMode::Disabled,
    "auto" => cageforge::LinuxGuiMode::Auto,
    "wayland" => cageforge::LinuxGuiMode::Wayland,
    "x11" => cageforge::LinuxGuiMode::X11,
});
option_type!(WindowsBackend, cageforge::WindowsBackendMode, {
    "auto" => cageforge::WindowsBackendMode::Auto,
    "acl" => cageforge::WindowsBackendMode::Acl,
    "mxc" => cageforge::WindowsBackendMode::Mxc,
});
option_type!(Temp, cageforge::Temp, {
    "disabled" => cageforge::Temp::Disabled,
    "private" => cageforge::Temp::Private,
});

option_type!(NetworkMode, cageforge::NetworkMode, {
    "disabled" => cageforge::NetworkMode::Disabled,
    "enabled" => cageforge::NetworkMode::Enabled,
    "external" => cageforge::NetworkMode::External,
});
option_type!(HelperSource, cageforge::HelperSource, {
    "embedded" => cageforge::HelperSource::Embedded,
    "downloaded" => cageforge::HelperSource::Downloaded,
    "built" => cageforge::HelperSource::Built,
    "custom" => cageforge::HelperSource::Custom,
});
option_type!(NetworkRoute, cageforge::NetworkRoute, {
    "offline" => cageforge::NetworkRoute::Offline,
    "direct" => cageforge::NetworkRoute::Direct,
    "proxy" => cageforge::NetworkRoute::Proxy,
    "external" => cageforge::NetworkRoute::External,
});
option_type!(DomainMode, cageforge::DomainMode, {
    "disabled" => cageforge::DomainMode::Disabled,
    "enabled" => cageforge::DomainMode::Enabled,
    "restricted" => cageforge::DomainMode::Restricted,
});
option_type!(FilesystemOperation, cageforge::FilesystemOperation, {
    "read" => cageforge::FilesystemOperation::Read,
    "write" => cageforge::FilesystemOperation::Write,
    "deny" => cageforge::FilesystemOperation::Deny,
});

option_type!(SystemPaths, Builtin, {
    "standard" => Builtin::Standard,
    "minimal" => Builtin::Minimal,
});

option_type!(RequestTarget, Target, {
    "command" => Target::Command,
    "future-commands" => Target::FutureCommands,
});

option_type!(TimeoutMode, Timeout, {
    "backend-default" => Timeout::BackendDefault,
    "disabled" => Timeout::Disabled,
    "limit" => Timeout::Limit,
});

impl PyStubType for Integer {
    fn type_output() -> TypeInfo {
        u64::type_output()
    }
}

impl FromPyObject<'_, '_> for Integer {
    type Error = PyErr;

    fn extract(obj: Borrowed<'_, '_, PyAny>) -> PyResult<Self> {
        if !obj.is_instance_of::<PyInt>() || obj.is_instance_of::<PyBool>() {
            return Err(PyTypeError::new_err("Expected an integer"));
        }
        Ok(Self(obj.extract()?))
    }
}
