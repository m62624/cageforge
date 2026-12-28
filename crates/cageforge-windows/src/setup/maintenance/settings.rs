// SPDX-License-Identifier: Apache-2.0

//! The installation's TOML schema is separate from project policy.

use toml_edit::{DocumentMut, InlineTable, Item, Table, TableLike, Value};

use super::files::TEMPLATE;

pub(super) const MAX_BYTES: usize = 64 * 1024;

/// Automatic cleanup settings shared by every project in this Windows ACL installation.
///
/// Start with [`super::WindowsMaintenanceStatus::settings`]. Each `with_*` method
/// keeps the revision and returns the changed value. [`crate::WindowsSetup::update_maintenance`]
/// validates all fields together so the two database thresholds can change in one edit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct WindowsMaintenanceSettings {
    revision: String,
    enabled: bool,
    check_interval_hours: u32,
    unused_days: u32,
    max_database_mib: u32,
    target_database_mib: u32,
    idle_seconds: u32,
}

impl WindowsMaintenanceSettings {
    /// Start with built-in defaults for a previously read revision.
    ///
    /// Adapters restoring a snapshot must also copy all six setting values.
    /// Prefer cloning the current settings to retain other users' edits.
    pub fn from_revision(revision: &str) -> Self {
        Self {
            revision: revision.to_owned(),
            enabled: true,
            check_interval_hours: 24,
            unused_days: 30,
            max_database_mib: 512,
            target_database_mib: 384,
            idle_seconds: 60,
        }
    }

    /// Opaque version of the settings read from this installation.
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Whether automatic cleanup is enabled. Manual pruning remains available.
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Hours between maintenance checks, at least one.
    pub const fn check_interval_hours(&self) -> u32 {
        self.check_interval_hours
    }

    /// Days to retain unused permissions before age-based cleanup, at least one.
    pub const fn unused_days(&self) -> u32 {
        self.unused_days
    }

    /// Soft limit for the main database, in MiB.
    pub const fn max_database_mib(&self) -> u32 {
        self.max_database_mib
    }

    /// Size goal for cleanup, in MiB. Must be positive and below the limit.
    pub const fn target_database_mib(&self) -> u32 {
        self.target_database_mib
    }

    /// Preferred quiet period in seconds. Zero requests no delay.
    pub const fn idle_seconds(&self) -> u32 {
        self.idle_seconds
    }

    /// Enable or disable automatic cleanup.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Set the number of hours between checks.
    pub fn with_check_interval_hours(mut self, hours: u32) -> Self {
        self.check_interval_hours = hours;
        self
    }

    /// Set the retention period in days.
    pub fn with_unused_days(mut self, days: u32) -> Self {
        self.unused_days = days;
        self
    }

    /// Set the soft limit for the main database in MiB.
    pub fn with_max_database_mib(mut self, mib: u32) -> Self {
        self.max_database_mib = mib;
        self
    }

    /// Set the cleanup goal in MiB.
    pub fn with_target_database_mib(mut self, mib: u32) -> Self {
        self.target_database_mib = mib;
        self
    }

    /// Set the preferred quiet period in seconds.
    pub fn with_idle_seconds(mut self, seconds: u32) -> Self {
        self.idle_seconds = seconds;
        self
    }

    fn validate(&self) -> Result<(), String> {
        for (key, value) in [
            ("check_interval_hours", self.check_interval_hours),
            ("unused_days", self.unused_days),
            ("max_database_mib", self.max_database_mib),
            ("target_database_mib", self.target_database_mib),
        ] {
            if value == 0 {
                return Err(invalid(key, "a positive integer"));
            }
        }
        if self.target_database_mib >= self.max_database_mib {
            return Err(invalid(
                "target_database_mib",
                "a value below max_database_mib",
            ));
        }
        Ok(())
    }

    pub(super) fn parse(bytes: &[u8], revision: &str) -> Result<Self, String> {
        let mut settings = Self::from_revision(revision);
        let doc = document(bytes)?;
        let Some(acl) = section(doc.as_table(), "acl")? else {
            return Ok(settings);
        };
        let Some(cleanup) = section(acl, "cleanup")? else {
            return Ok(settings);
        };
        for (key, item) in cleanup.iter() {
            let number = || {
                item.as_integer()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| invalid(key, "an integer from 0 to 4294967295"))
            };
            match key {
                "enabled" => {
                    settings.enabled = item
                        .as_bool()
                        .ok_or_else(|| invalid(key, "true or false"))?
                }
                "check_interval_hours" => settings.check_interval_hours = number()?,
                "unused_days" => settings.unused_days = number()?,
                "max_database_mib" => settings.max_database_mib = number()?,
                "target_database_mib" => settings.target_database_mib = number()?,
                "idle_seconds" => settings.idle_seconds = number()?,
                _ => return Err(unknown(key)),
            }
        }
        settings.validate()?;
        Ok(settings)
    }

    /// Valid documents retain comments and omitted defaults. A caller repairing
    /// an invalid document supplies a complete snapshot against its revision.
    pub(super) fn render(&self, previous: Option<&[u8]>) -> Result<String, String> {
        self.validate()?;
        let mut doc = document(previous.unwrap_or(TEMPLATE))?;
        let mut item = doc.as_item_mut();
        for key in ["acl", "cleanup"] {
            let inline = item.is_inline_table();
            let table = item
                .as_table_like_mut()
                .ok_or_else(|| invalid(key, "a table"))?;
            item = table.entry(key).or_insert_with(|| {
                if inline {
                    Item::Value(Value::InlineTable(InlineTable::new()))
                } else {
                    Item::Table(Table::new())
                }
            });
        }
        let table = item
            .as_table_like_mut()
            .ok_or_else(|| invalid("cleanup", "a table"))?;
        let defaults = Self::from_revision("");
        if table
            .get("enabled")
            .and_then(Item::as_bool)
            .unwrap_or(defaults.enabled)
            != self.enabled
        {
            set(table, "enabled", Value::from(self.enabled));
        }
        for (key, value, default) in [
            (
                "check_interval_hours",
                self.check_interval_hours,
                defaults.check_interval_hours,
            ),
            ("unused_days", self.unused_days, defaults.unused_days),
            (
                "max_database_mib",
                self.max_database_mib,
                defaults.max_database_mib,
            ),
            (
                "target_database_mib",
                self.target_database_mib,
                defaults.target_database_mib,
            ),
            ("idle_seconds", self.idle_seconds, defaults.idle_seconds),
        ] {
            if table
                .get(key)
                .and_then(Item::as_integer)
                .unwrap_or(i64::from(default))
                != i64::from(value)
            {
                set(table, key, Value::from(i64::from(value)));
            }
        }
        let output = doc.to_string();
        if Self::parse(output.as_bytes(), self.revision())? != *self {
            return Err("Could not verify the edited maintenance.toml.".into());
        }
        Ok(output)
    }
}

fn set(table: &mut dyn TableLike, key: &str, mut value: Value) {
    if let Some(old) = table.get_mut(key).and_then(Item::as_value_mut) {
        *value.decor_mut() = old.decor().clone();
        *old = value;
    } else {
        table.insert(key, Item::Value(value));
    }
}

fn document(bytes: &[u8]) -> Result<DocumentMut, String> {
    if bytes.len() > MAX_BYTES {
        return Err("maintenance.toml exceeds 64 KiB.".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "Expected UTF-8 in maintenance.toml.")?;
    text.parse::<DocumentMut>().map_err(|error| {
        let offset = error.span().map_or(0, |span| span.start);
        let line = bytes.iter().take(offset).filter(|&&ch| ch == b'\n').count() + 1;
        format!("Invalid TOML on line {line} of maintenance.toml.")
    })
}

fn section<'a>(table: &'a dyn TableLike, name: &str) -> Result<Option<&'a dyn TableLike>, String> {
    if let Some((key, _)) = table.iter().find(|(key, _)| *key != name) {
        return Err(unknown(key));
    }
    table
        .get(name)
        .map(|item| item.as_table_like().ok_or_else(|| invalid(name, "a table")))
        .transpose()
}

fn unknown(key: &str) -> String {
    format!("Unknown setting in maintenance.toml: {key:?}.")
}

fn invalid(key: &str, expected: &str) -> String {
    format!("Invalid setting: {key}\nExpected {expected}.")
}

#[cfg(test)]
mod tests {
    use super::{MAX_BYTES, TEMPLATE, WindowsMaintenanceSettings as Settings};

    #[test]
    fn example_and_missing_fields_match_built_in_values() {
        let defaults = Settings::from_revision("current");
        assert_eq!(Settings::parse(TEMPLATE, "current").unwrap(), defaults);
        assert_eq!(Settings::parse(b"", "current").unwrap(), defaults);
        assert_eq!(defaults.render(None).unwrap().as_bytes(), TEMPLATE);
        assert!(defaults.enabled());
        assert_eq!(defaults.check_interval_hours(), 24);
        assert_eq!(defaults.unused_days(), 30);
        assert_eq!(defaults.max_database_mib(), 512);
        assert_eq!(defaults.target_database_mib(), 384);
        assert_eq!(defaults.idle_seconds(), 60);
        assert_eq!(
            Settings::parse(b"[acl.cleanup]\nenabled = false", "current").unwrap(),
            defaults.with_enabled(false)
        );
    }

    #[test]
    fn reject_wrong_scope_type_unit_range_and_duplicate_fields() {
        for input in [
            "[acl",
            "acl = 1",
            "[[acl.cleanup]]",
            "acl.cleanup = false",
            "acl.enabled = true",
            "[project]",
            "[other.cleanup]",
            "acl.cleanup.days = 30",
            "acl.cleanup.idle_seconds = -1",
            "acl.cleanup.unused_days = 0",
            "acl.cleanup.unused_days = 4294967296",
            "acl.cleanup.max_database_mib = 0",
            "acl.cleanup.check_interval_hours = 0",
            "acl.cleanup.target_database_mib = 0",
            "acl.cleanup.enabled = 1",
            "acl.cleanup.unused_days = 1.5",
            "acl.cleanup.max_database_mib = '512 MB'",
            "acl.cleanup.check_interval_hours = '24h'",
            "acl.cleanup.idle_seconds = 18446744073709551616",
            "acl.cleanup.enabled = false\nacl.cleanup.enabled = true",
        ] {
            assert!(
                Settings::parse(input.as_bytes(), "current").is_err(),
                "{input}"
            );
        }
        assert!(Settings::parse(&[0xff], "current").is_err());
        assert!(Settings::parse(&vec![b' '; MAX_BYTES + 1], "current").is_err());
    }

    #[test]
    fn both_thresholds_change_together_and_adapters_retain_revision() {
        let initial = Settings::from_revision("saved");
        for threshold in [512, 513] {
            let error = initial
                .clone()
                .with_target_database_mib(threshold)
                .render(None)
                .unwrap_err();
            assert_eq!(
                error,
                "Invalid setting: target_database_mib\nExpected a value below max_database_mib."
            );
        }
        let updated = initial
            .with_target_database_mib(768)
            .with_max_database_mib(1024)
            .with_enabled(false)
            .with_check_interval_hours(1)
            .with_unused_days(u32::MAX)
            .with_idle_seconds(0);
        let encoded = updated.render(None).unwrap();
        assert_eq!(
            Settings::parse(encoded.as_bytes(), "saved").unwrap(),
            updated
        );
    }

    #[test]
    fn updates_keep_comments_omitted_defaults_and_numeric_formatting() {
        let input =
            b"# site policy\n[acl.cleanup]\nunused_days = 30  # retention\nidle_seconds = 3_600\n";
        let settings = Settings::parse(input, "saved").unwrap().with_unused_days(7);
        assert_eq!(
            settings.render(Some(input)).unwrap(),
            "# site policy\n[acl.cleanup]\nunused_days = 7  # retention\nidle_seconds = 3_600\n"
        );
        for input in [
            "",
            "acl = {}",
            "acl = { cleanup = { enabled = false } }",
            "acl.cleanup.unused_days = 9",
        ] {
            let settings = Settings::parse(input.as_bytes(), "current")
                .unwrap()
                .with_unused_days(7);
            let output = settings.render(Some(input.as_bytes())).unwrap();
            assert_eq!(
                Settings::parse(output.as_bytes(), "current").unwrap(),
                settings
            );
        }
    }
}
