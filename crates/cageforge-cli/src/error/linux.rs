// SPDX-License-Identifier: Apache-2.0

//! Recovery suggestions for the local Linux launcher.

use super::DiagnosticReport;

pub(super) fn advise(report: &mut DiagnosticReport) {
    let hint = match report.code.as_str() {
        "linux_bubblewrap_incompatible" => {
            "Check the selected Bubblewrap version and its supported options."
        }
        "linux_gui_network_conflict" => {
            "Use offline networking or allow specific destinations through the proxy."
        }
        "linux_gui_ipc_conflict" => "Remove external socket access or disable the private display.",
        "linux_gui_incompatible" => {
            "Use offline or proxy networking without external sockets, or disable the private display."
        }
        "linux_gui_unavailable" => {
            "Check SDL2 and XKB data. A Wayland desktop needs software rendering (e.g. Mesa). Check Xvfb and xkbcomp for private X11, or libxkbcommon for private Wayland."
        }
        "linux_gui_helper_incompatible" => {
            "Use the Linux helpers for this Cageforge version. Check the selected helper directory."
        }
        "linux_gui_isolation" => {
            "Check kernel support and the installed helpers with cageforge-cli doctor."
        }
        "linux_gui_channel_lost" => "Check the local desktop before launching another command.",
        _ => return,
    };
    report.hint = Some(hint.to_owned());
}
