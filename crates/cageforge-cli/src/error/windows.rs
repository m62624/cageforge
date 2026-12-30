// SPDX-License-Identifier: Apache-2.0

//! Command-line alternatives for Windows launch and setup errors.

use super::DiagnosticReport;

// Keep command-line switches out of native errors and the language bindings.
pub(super) fn advise(report: &mut DiagnosticReport) {
    let configured = report.profile.is_some() || report.config_path.is_some();
    let hint = match (report.code.as_str(), configured) {
        ("windows_mxc_streams_unsupported", true) => {
            "In command.stdio, inherit all three streams or use only null and pipe. For closed input and visible output, use null / pipe / pipe. With ACL installed, --windows-backend acl keeps the selected modes."
        }
        ("windows_mxc_streams_unsupported", false) => {
            "Inherit all three streams or use only null and pipe. For closed input and visible output, use --stdin null --stdout pipe --stderr pipe. With ACL installed, --windows-backend acl keeps the selected modes."
        }
        ("windows_setup_acl_missing", _) => {
            "Stop active sandboxes and run cageforge-cli setup install --windows-backend acl"
        }
        ("windows_setup_mxc_missing", _) => {
            "Stop active sandboxes and run cageforge-cli setup install --windows-backend mxc"
        }
        ("windows_mxc_private_temp_proxy", false) => {
            "Use --windows-backend acl (slower) to keep both. Or use --temp disabled or remove --net for offline use."
        }
        ("windows_mxc_private_temp_proxy", true) => {
            "Use --windows-backend acl (slower) to keep both. Or set temp = \"disabled\" or disable networking in the profile."
        }
        ("windows_mxc_private_temp_sockets", false) => {
            "Use --windows-backend acl (slower) for offline use. Or allow OS socket access with --windows-os-sockets. To keep MXC and block sockets, use --temp disabled and remove all writable paths."
        }
        ("windows_mxc_private_temp_sockets", true) => {
            "Use --windows-backend acl (slower) for offline use. Or set unix_socket_mode = \"enabled\" to allow OS socket access. To keep MXC and block sockets, disable private temp and remove all writable paths."
        }
        _ => return,
    };
    report.hint = Some(hint.to_owned());
}
