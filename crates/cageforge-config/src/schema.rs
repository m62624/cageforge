// SPDX-License-Identifier: Apache-2.0

//! JSON Schema generation for the private TOML model.
//!
//! [`crate::config_schema_json`] describes document structure for tooling; it
//! does not replace semantic validation performed by [`crate::Config`].

use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::model::RawConfig;

/// Generates the JSON Schema for the Cageforge TOML data model.
///
/// JSON Schema describes the shape of the document for editor completion and
/// structural validation. Semantic checks such as inheritance cycles and
/// filesystem safety remain in [`crate::Config::from_toml`] and resolution.
fn config_schema() -> schemars::Schema {
    schemars::schema_for!(RawConfig)
}

/// Generates a pretty-printed JSON Schema document.
pub fn config_schema_json() -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&config_schema())
}

/// Fixed property names of the generated schema, never names supplied in a
/// configuration document. Used to validate diagnostic suggestions.
pub(crate) fn public_field_names() -> &'static BTreeSet<String> {
    static NAMES: OnceLock<BTreeSet<String>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let mut names = BTreeSet::new();
        let schema = config_schema();
        collect_properties(schema.as_value(), &mut names);
        names
    })
}

fn collect_properties(value: &serde_json::Value, names: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(object) => {
            if let Some(properties) = object
                .get("properties")
                .and_then(serde_json::Value::as_object)
            {
                names.extend(properties.keys().cloned());
            }
            for child in object.values() {
                collect_properties(child, names);
            }
        }
        serde_json::Value::Array(array) => {
            for child in array {
                collect_properties(child, names);
            }
        }
        _ => {}
    }
}
