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
                "cageforge-linux-helper",
                #[cfg(all(native_assets, feature = "embedded-helpers"))]
                Some(include_bytes!(concat!(
                    "../native-assets/",
                    env!("CAGEFORGE_TARGET"),
                    "/cageforge-linux-helper"
                ))),
                #[cfg(not(all(native_assets, feature = "embedded-helpers")))]
                None,
            ),
            HelperResource::executable(
                "bwrap",
                #[cfg(all(native_assets, feature = "embedded-helpers"))]
                Some(cageforge_bwrap::bundled_bubblewrap()),
                #[cfg(not(all(native_assets, feature = "embedded-helpers")))]
                None,
            ),
            HelperResource::sha256(
                "bwrap.sha256",
                "bwrap",
                #[cfg(all(native_assets, feature = "embedded-helpers"))]
                Some(cageforge_bwrap::bundled_bubblewrap_sha256().as_bytes()),
                #[cfg(not(all(native_assets, feature = "embedded-helpers")))]
                None,
            ),
        ],
        PINS,
    )
}
