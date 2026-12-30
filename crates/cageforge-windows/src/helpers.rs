// SPDX-License-Identifier: Apache-2.0

use crate::HelperManager;
use cageforge_backend_api::HelperResource;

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
    HelperManager::for_platform(
        env!("CARGO_PKG_VERSION"),
        env!("CARGO_PKG_REPOSITORY"),
        env!("CAGEFORGE_TARGET"),
        vec![
            HelperResource::cargo_binary(
                "cageforge-windows-setup.exe",
                #[cfg(all(native_assets, feature = "embedded-helpers"))]
                Some(include_bytes!(concat!(
                    "../native-assets/",
                    env!("CAGEFORGE_TARGET"),
                    "/cageforge-windows-setup.exe"
                ))),
                #[cfg(not(all(native_assets, feature = "embedded-helpers")))]
                None,
            ),
            HelperResource::cargo_binary(
                "cageforge-windows-command-runner.exe",
                #[cfg(all(native_assets, feature = "embedded-helpers"))]
                Some(include_bytes!(concat!(
                    "../native-assets/",
                    env!("CAGEFORGE_TARGET"),
                    "/cageforge-windows-command-runner.exe"
                ))),
                #[cfg(not(all(native_assets, feature = "embedded-helpers")))]
                None,
            ),
        ],
        PINS,
    )
}
