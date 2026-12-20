// SPDX-License-Identifier: Apache-2.0

use crate::HelperManager;

/// Manage the native binaries for this exact crate version and compilation target.
pub fn helpers() -> HelperManager {
    #[cfg(native_assets)]
    const PINS: Option<&[u8]> = Some(include_bytes!(concat!(
        "../native-assets/",
        env!("CAGEFORGE_TARGET"),
        "/manifest.json"
    )));
    #[cfg(not(native_assets))]
    const PINS: Option<&[u8]> = None;
    #[cfg(all(native_assets, feature = "embedded-helpers"))]
    let files: Vec<&[u8]> = vec![
        include_bytes!(concat!(
            "../native-assets/",
            env!("CAGEFORGE_TARGET"),
            "/cageforge-linux-helper"
        )),
        cageforge_bwrap::bundled_bubblewrap(),
        cageforge_bwrap::bundled_bubblewrap_sha256().as_bytes(),
    ];
    #[cfg(not(all(native_assets, feature = "embedded-helpers")))]
    let files: Vec<&[u8]> = vec![];
    HelperManager::new(
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_REPOSITORY"),
        env!("CAGEFORGE_TARGET"),
        &["cageforge-linux-helper"],
        files,
        PINS,
    )
}
