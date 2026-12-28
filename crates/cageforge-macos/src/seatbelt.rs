// SPDX-License-Identifier: Apache-2.0

//! Re-authored Seatbelt profile construction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use cageforge_path::{NativePathKey, is_within};

use crate::error::SeatbeltProfileError;
use crate::filesystem::MacosFilesystemPlan;
use crate::network::{MacosNetworkPlan, MacosUnixSocketPlan};
use crate::runtime::FIXED_EXECUTABLE_ROOTS;

const SEATBELT_BASE_POLICY: &str = concat!("\n\n", include_str!("../assets/seatbelt/base.sbpl"));

const SEATBELT_NETWORK_SERVICE_POLICY: &str = concat!(
    "\n",
    include_str!("../assets/seatbelt/network-service.sbpl")
);

const SEATBELT_PREFERENCES_POLICY: &str =
    concat!("\n", include_str!("../assets/seatbelt/preferences.sbpl"));

/// Complete policy text and safe path definitions for one launch.
#[derive(Debug)]
pub(crate) struct SeatbeltProfile {
    policy: String,
    definitions: Vec<SeatbeltDefinition>,
}

struct ProfileBuilder {
    denial_modifier: String,
    policy: String,
    definitions: Vec<SeatbeltDefinition>,
}

/// One trusted path passed to Seatbelt as a separate `-D` argument.
#[derive(Debug)]
pub(crate) struct SeatbeltDefinition {
    name: String,
    value: PathBuf,
}

struct Exclusions<'a> {
    paths: &'a [PathBuf],
    index: Option<BTreeMap<NativePathKey, Vec<usize>>>,
}

struct GlobExpressions<'a> {
    patterns: Vec<(&'a str, String)>,
    exclusions: String,
}

#[derive(Clone, Copy)]
enum SeatbeltPathMatch {
    Literal,
    Subpath,
}

impl SeatbeltProfile {
    /// Builds a closed-by-default profile from the complete native plans.
    #[cfg(test)]
    pub(crate) fn build(
        filesystem: &MacosFilesystemPlan,
        network: &MacosNetworkPlan,
    ) -> Result<Self, SeatbeltProfileError> {
        Self::for_launch(filesystem, network, None)
    }

    pub(crate) fn for_launch(
        filesystem: &MacosFilesystemPlan,
        network: &MacosNetworkPlan,
        trace_tag: Option<u128>,
    ) -> Result<Self, SeatbeltProfileError> {
        let mut builder = ProfileBuilder::new(trace_tag);
        builder.push_raw("(version 1)");
        builder.deny("default");
        builder.deny("file-map-executable");
        builder.push_raw(SEATBELT_BASE_POLICY);
        builder.add_fixed_system_executable_roots();
        builder.add_filesystem(filesystem)?;
        if filesystem.unrestricted() {
            builder.push_raw(SEATBELT_PREFERENCES_POLICY);
        }
        builder.add_network(network)?;
        if !filesystem.unrestricted() {
            // F_MAKECOMPRESSED and F_TRANSFEREXTENTS have their own Seatbelt
            // operation even when the caller opened the file read-only.
            builder.deny("system-fcntl (fcntl-command 80 110)");
        }
        Ok(builder.finish())
    }

    pub(crate) fn policy(&self) -> &str {
        &self.policy
    }

    pub(crate) fn definitions(&self) -> &[SeatbeltDefinition] {
        &self.definitions
    }
}

impl ProfileBuilder {
    fn new(trace_tag: Option<u128>) -> Self {
        Self {
            denial_modifier: trace_tag
                .map(|id| format!(r#" (with message "cageforge-{id:032x}")"#))
                .unwrap_or_default(),
            policy: String::new(),
            definitions: Vec::new(),
        }
    }

    fn deny(&mut self, rule: &str) {
        self.policy.push_str("(deny ");
        self.policy.push_str(rule);
        self.policy.push_str(&self.denial_modifier);
        self.policy.push_str(")\n");
    }

    fn push_raw(&mut self, value: &str) {
        self.policy.push_str(value);
        self.policy.push('\n');
    }

    fn add_fixed_system_executable_roots(&mut self) {
        for root in FIXED_EXECUTABLE_ROOTS {
            self.policy
                .push_str(&format!("(allow file-read-data (subpath \"{root}\"))\n"));
            self.policy.push_str(&format!(
                "(allow file-read-metadata (subpath \"{root}\"))\n"
            ));
        }
    }

    fn add_filesystem(&mut self, plan: &MacosFilesystemPlan) -> Result<(), SeatbeltProfileError> {
        let expressions = GlobExpressions::new(plan.denied_globs())?;
        let denied = Exclusions::new(
            plan.denied_paths(),
            plan.read_roots().len() + plan.write_roots().len() + plan.executable_roots().len(),
        );
        let write_exclusions = write_exclusions(plan);
        let write_denied = Exclusions::new(&write_exclusions, plan.write_roots().len());
        for (index, path) in plan.denied_paths().iter().enumerate() {
            self.add_definition(format!("DENIED_PATH_{index}"), path.clone())?;
        }
        for (index, path) in write_exclusions.iter().enumerate() {
            self.add_definition(format!("WRITE_DENIED_PATH_{index}"), path.clone())?;
        }
        if plan.unrestricted() {
            self.add_full_root("file-read*", plan.denied_paths(), &[])?;
            self.add_full_root(
                "file-write*",
                plan.denied_paths(),
                plan.write_denied_paths(),
            )?;
        } else {
            self.add_roots(
                "file-read*",
                "READ_ROOT",
                plan.read_roots(),
                &denied,
                &expressions,
                &write_denied,
            )?;
            self.add_roots(
                "file-write*",
                "WRITE_ROOT",
                plan.write_roots(),
                &denied,
                &expressions,
                &write_denied,
            )?;
            self.add_root_metadata_ancestors(
                plan.read_roots()
                    .iter()
                    .map(PathBuf::as_path)
                    .chain(plan.executable_roots().iter().map(PathBuf::as_path)),
            )?;
        }
        self.add_executable_roots(plan.executable_roots(), &denied, &expressions)?;
        self.add_denied_glob_rules(&expressions);
        self.add_writable_root_anchor_denies(plan.write_roots());
        self.add_protected_ancestor_denies(plan, &write_exclusions)?;
        for (index, _path) in plan.denied_paths().iter().enumerate() {
            let name = format!("DENIED_PATH_{index}");
            self.deny(&format!("file-read* (subpath (param \"{name}\"))"));
            self.deny(&format!("file-write* (subpath (param \"{name}\"))"));
            self.deny(&format!("file-write-unlink (subpath (param \"{name}\"))"));
        }
        for (index, _) in plan.write_denied_paths().iter().enumerate() {
            let name = format!("WRITE_DENIED_PATH_{index}");
            self.deny(&format!("file-write* (subpath (param \"{name}\"))"));
            self.deny(&format!("file-write-unlink (subpath (param \"{name}\"))"));
        }
        Ok(())
    }

    fn add_executable_roots(
        &mut self,
        roots: &[PathBuf],
        denied_paths: &Exclusions<'_>,
        expressions: &GlobExpressions<'_>,
    ) -> Result<(), SeatbeltProfileError> {
        if roots.is_empty() {
            return Ok(());
        }
        self.policy.push_str("\n(allow file-map-executable\n");
        for (index, path) in roots.iter().enumerate() {
            let name = format!("EXECUTABLE_ROOT_{index}");
            self.add_definition(name.clone(), path.clone())?;
            let mut requirements = vec![format!("(subpath (param \"{name}\"))")];
            for index in denied_paths.under(path) {
                self.push_path_exclusion(&mut requirements, "DENIED_PATH", index);
            }
            if !expressions.exclusions.is_empty() {
                requirements.push(expressions.exclusions.clone());
            }
            self.policy
                .push_str(&format!("  (require-all {})\n", requirements.join(" ")));
        }
        self.policy.push_str(")\n");
        Ok(())
    }

    fn add_root_metadata_ancestors<'path>(
        &mut self,
        roots: impl IntoIterator<Item = &'path Path>,
    ) -> Result<(), SeatbeltProfileError> {
        let ancestors = roots
            .into_iter()
            .flat_map(Path::ancestors)
            .map(Path::to_path_buf)
            .collect::<BTreeSet<_>>();
        if ancestors.is_empty() {
            return Ok(());
        }

        self.policy
            .push_str("\n(allow file-read-metadata file-test-existence\n");
        for (index, ancestor) in ancestors.into_iter().enumerate() {
            let name = format!("ROOT_METADATA_ANCESTOR_{index}");
            self.add_definition(name.clone(), ancestor)?;
            self.policy
                .push_str(&format!("  (literal (param \"{name}\"))\n"));
        }
        self.policy.push_str(")\n");
        Ok(())
    }

    fn add_denied_glob_rules(&mut self, expressions: &GlobExpressions<'_>) {
        let mut ancestors = BTreeSet::new();
        for (pattern, regex) in &expressions.patterns {
            self.deny(&format!("file-read* (regex #\"{regex}\")"));
            self.deny(&format!("file-write* (regex #\"{regex}\")"));
            self.deny(&format!("file-write-create (regex #\"{regex}\")"));
            self.deny(&format!("file-write-unlink (regex #\"{regex}\")"));
            for ancestor in Path::new(pattern).ancestors().skip(1) {
                if !ancestors.insert(ancestor) {
                    continue;
                }
                let regex = escape_regex_literal(&glob_to_seatbelt_regex_exact(
                    ancestor.to_string_lossy().as_ref(),
                ));
                self.deny(&format!(
                    "file-write-unlink (require-all (vnode-type DIRECTORY) (regex #\"{regex}\"))"
                ));
            }
        }
    }

    fn add_writable_root_anchor_denies(&mut self, roots: &[PathBuf]) {
        for (index, _) in roots.iter().enumerate() {
            let name = format!("WRITE_ROOT_{index}");
            self.deny(&format!("file-write-unlink (require-all (literal (param \"{name}\")) (vnode-type DIRECTORY))"));
        }
    }

    fn add_protected_ancestor_denies(
        &mut self,
        plan: &MacosFilesystemPlan,
        write_exclusions: &[PathBuf],
    ) -> Result<(), SeatbeltProfileError> {
        let mut ancestors = BTreeSet::new();
        let protected_paths = plan.denied_paths().iter().chain(write_exclusions);
        for protected in protected_paths {
            let Some(parent) = protected.parent() else {
                continue;
            };
            for ancestor in parent.ancestors() {
                if plan
                    .write_roots()
                    .iter()
                    .any(|root| is_within(ancestor, root))
                {
                    ancestors.insert(ancestor.to_path_buf());
                }
            }
        }

        for (index, ancestor) in ancestors.into_iter().enumerate() {
            let name = format!("PROTECTED_ANCESTOR_{index}");
            self.add_definition(name.clone(), ancestor)?;
            self.deny(&format!("file-write-unlink (require-all (vnode-type DIRECTORY) (literal (param \"{name}\")))"));
        }
        Ok(())
    }

    fn add_roots(
        &mut self,
        action: &str,
        prefix: &str,
        roots: &[PathBuf],
        denied_paths: &Exclusions<'_>,
        expressions: &GlobExpressions<'_>,
        write_denied_paths: &Exclusions<'_>,
    ) -> Result<(), SeatbeltProfileError> {
        if roots.is_empty() {
            return Ok(());
        }
        self.policy.push_str(&format!("\n(allow {action}\n"));
        for (index, path) in roots.iter().enumerate() {
            let name = format!("{prefix}_{index}");
            self.add_definition(name.clone(), path.clone())?;
            let root_filter = match path_match_for_root(path)? {
                SeatbeltPathMatch::Literal => format!("(literal (param \"{name}\"))"),
                SeatbeltPathMatch::Subpath => format!("(subpath (param \"{name}\"))"),
            };
            let mut requirements = vec![root_filter];
            for index in denied_paths.under(path) {
                self.push_path_exclusion(&mut requirements, "DENIED_PATH", index);
            }
            if !expressions.exclusions.is_empty() {
                requirements.push(expressions.exclusions.clone());
            }
            if action == "file-write*" {
                for index in write_denied_paths.under(path) {
                    self.push_path_exclusion(&mut requirements, "WRITE_DENIED_PATH", index);
                }
            }
            self.policy
                .push_str(&format!("  (require-all {})\n", requirements.join(" ")));
        }
        self.policy.push_str(")\n");
        Ok(())
    }

    fn add_full_root(
        &mut self,
        action: &str,
        denied_paths: &[PathBuf],
        write_denied_paths: &[PathBuf],
    ) -> Result<(), SeatbeltProfileError> {
        let mut requirements = vec!["(subpath \"/\")".to_owned()];
        for (index, _) in denied_paths.iter().enumerate() {
            self.push_path_exclusion(&mut requirements, "DENIED_PATH", index);
        }
        if action == "file-write*" {
            for (index, _) in write_denied_paths.iter().enumerate() {
                self.push_path_exclusion(&mut requirements, "WRITE_DENIED_PATH", index);
            }
        }
        self.policy.push_str(&format!(
            "\n(allow {action} (require-all {}))\n",
            requirements.join(" ")
        ));
        Ok(())
    }

    fn push_path_exclusion(&self, requirements: &mut Vec<String>, prefix: &str, index: usize) {
        let name = format!("{prefix}_{index}");
        requirements.push(format!("(require-not (literal (param \"{name}\")))"));
        requirements.push(format!("(require-not (subpath (param \"{name}\")))"));
    }

    fn add_network(&mut self, network: &MacosNetworkPlan) -> Result<(), SeatbeltProfileError> {
        match network {
            MacosNetworkPlan::Disabled { unix } => {
                self.add_unix_socket_rules(unix, false)?;
            }
            MacosNetworkPlan::Direct { unix } => {
                self.policy.push_str(concat!(
                    "\n",
                    include_str!("../assets/seatbelt/direct.sbpl")
                ));
                self.policy.push_str(SEATBELT_NETWORK_SERVICE_POLICY);
                self.add_unix_socket_rules(unix, true)?;
            }
            MacosNetworkPlan::Proxy { ingress_port, unix } => {
                let Some(ingress_port) = ingress_port else {
                    return Err(SeatbeltProfileError::InvalidFragment {
                        fragment: "proxy ingress port is missing",
                    });
                };
                self.policy.push_str(&format!(
                    "\n(allow network-outbound (remote ip \"localhost:{ingress_port}\"))\n"
                ));
                self.policy.push_str(SEATBELT_NETWORK_SERVICE_POLICY);
                self.add_unix_socket_rules(unix, true)?;
            }
        }
        Ok(())
    }

    fn add_unix_socket_rules(
        &mut self,
        plan: &MacosUnixSocketPlan,
        enabled: bool,
    ) -> Result<(), SeatbeltProfileError> {
        if !plan.allow_all() && plan.allowed().is_empty() {
            return Ok(());
        }
        self.policy
            .push_str("\n(allow system-socket (socket-domain AF_UNIX))\n");

        if plan.allow_all() {
            self.policy
                .push_str("(allow network-bind (local unix-socket))\n");
            self.policy
                .push_str("(allow network-outbound (remote unix-socket))\n");
        }
        for (index, path) in plan.allowed().iter().enumerate() {
            let name = format!("UNIX_SOCKET_PATH_{index}");
            self.add_definition(name.clone(), path.clone())?;
            if !enabled {
                self.policy.push_str(&format!(
                    "(allow network-outbound (remote unix-socket (literal (param \"{name}\"))))\n"
                ));
                continue;
            }
            self.policy.push_str(&format!(
                "(allow network-bind (local unix-socket (subpath (param \"{name}\"))))\n"
            ));
            self.policy.push_str(&format!(
                "(allow network-outbound (remote unix-socket (subpath (param \"{name}\"))))\n"
            ));
        }
        Ok(())
    }

    fn add_definition(&mut self, name: String, value: PathBuf) -> Result<(), SeatbeltProfileError> {
        if value.as_os_str().as_bytes().contains(&0) {
            return Err(SeatbeltProfileError::PathContainsNul { path: value });
        }
        if name.is_empty() || name.contains('\0') {
            return Err(SeatbeltProfileError::InvalidDefinitionName { name });
        }
        self.definitions.push(SeatbeltDefinition { name, value });
        Ok(())
    }

    fn finish(self) -> SeatbeltProfile {
        SeatbeltProfile {
            policy: self.policy,
            definitions: self.definitions,
        }
    }
}

impl SeatbeltDefinition {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn value(&self) -> &Path {
        &self.value
    }
}

// Explicit carve-outs also receive a final deny. An ordinary read rule
// only excludes its subtree from broader write grants, so a more specific
// writable descendant can still use its own grant.
fn write_exclusions(plan: &MacosFilesystemPlan) -> Vec<PathBuf> {
    let mut paths = plan.write_denied_paths().to_vec();
    if plan.write_roots().is_empty() {
        return paths;
    }
    let writable: BTreeSet<_> = plan
        .write_roots()
        .iter()
        .map(|p| NativePathKey::new(p))
        .collect();
    for path in plan.read_roots() {
        let key = NativePathKey::new(path);
        if !writable.contains(&key) && key.ancestor_lookup(|parent| writable.get(parent)).is_some()
        {
            paths.push(path.clone());
        }
    }
    paths
}

impl<'a> Exclusions<'a> {
    fn new(paths: &'a [PathBuf], queries: usize) -> Self {
        let index = (paths.len() > 16 && queries > 8).then(|| {
            let mut map = BTreeMap::<_, Vec<_>>::new();
            for (i, path) in paths.iter().enumerate() {
                map.entry(NativePathKey::new(path)).or_default().push(i);
            }
            map
        });
        Self { paths, index }
    }

    fn under(&self, root: &Path) -> Vec<usize> {
        if let Some(index) = &self.index {
            let key = NativePathKey::new(root);
            let mut ids = key.subtree_in(index).flatten().copied().collect::<Vec<_>>();
            ids.sort_unstable();
            ids
        } else {
            self.paths
                .iter()
                .enumerate()
                .filter_map(|(i, p)| is_within(p, root).then_some(i))
                .collect()
        }
    }
}

impl<'a> GlobExpressions<'a> {
    fn new(globs: &'a [String]) -> Result<Self, SeatbeltProfileError> {
        let mut seen = BTreeSet::new();
        let mut patterns = Vec::new();
        let mut exclusions = String::new();
        for pattern in globs {
            if pattern.as_bytes().contains(&0) {
                return Err(SeatbeltProfileError::GlobContainsNul {
                    pattern: pattern.clone(),
                });
            }
            if !seen.insert(pattern) {
                continue;
            }
            let regex = escape_regex_literal(&glob_to_seatbelt_regex(pattern));
            if !exclusions.is_empty() {
                exclusions.push(' ');
            }
            exclusions.push_str(&format!(r#"(require-not (regex #"{regex}"))"#));
            patterns.push((pattern.as_str(), regex));
        }
        Ok(Self {
            patterns,
            exclusions,
        })
    }
}

fn path_match_for_root(path: &Path) -> Result<SeatbeltPathMatch, SeatbeltProfileError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(SeatbeltProfileError::SymlinkedRoot {
                path: path.to_path_buf(),
            })
        }
        Ok(metadata) if metadata.is_dir() => Ok(SeatbeltPathMatch::Subpath),
        Ok(_) => Ok(SeatbeltPathMatch::Literal),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(SeatbeltPathMatch::Subpath)
        }
        Err(source) => Err(SeatbeltProfileError::PathMetadata {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub(crate) fn glob_to_seatbelt_regex(pattern: &str) -> String {
    glob_to_seatbelt_regex_with_descendants(pattern, true)
}

pub(crate) fn glob_to_seatbelt_regex_exact(pattern: &str) -> String {
    glob_to_seatbelt_regex_with_descendants(pattern, false)
}

fn glob_to_seatbelt_regex_with_descendants(pattern: &str, descendants: bool) -> String {
    let mut regex = String::from("^");
    let characters: Vec<char> = pattern.chars().collect();
    let mut index = 0;
    translate_glob_sequence(&characters, &mut index, None, &mut regex);
    if descendants && !pattern_has_glob_meta(pattern) {
        regex.push_str("(/.*)?");
    }
    regex.push('$');
    regex
}

fn pattern_has_glob_meta(pattern: &str) -> bool {
    pattern
        .chars()
        .any(|character| matches!(character, '*' | '?' | '[' | '{' | '}'))
}

fn translate_glob_sequence(
    characters: &[char],
    index: &mut usize,
    terminator: Option<char>,
    regex: &mut String,
) {
    while *index < characters.len() {
        let character = characters[*index];
        if Some(character) == terminator || (terminator == Some('}') && character == ',') {
            return;
        }
        match character {
            '*' => translate_glob_stars(characters, index, regex),
            '?' => {
                *index += 1;
                regex.push_str("[^/]");
            }
            '[' => {
                translate_glob_class(characters, index, regex);
            }
            '{' => {
                translate_glob_alternation(characters, index, regex);
            }
            ']' | '}' => {
                *index += 1;
                push_regex_literal(regex, character);
            }
            _ => {
                *index += 1;
                push_regex_literal(regex, character);
            }
        }
    }
}

fn translate_glob_class(characters: &[char], index: &mut usize, regex: &mut String) {
    let start = *index;
    let mut class_index = start + 1;
    let negated = matches!(characters.get(class_index), Some('!') | Some('^'));
    if negated {
        class_index += 1;
    }

    let mut first = true;
    let mut in_range = false;
    let mut ranges = Vec::new();
    let Some(content_end) = (loop {
        let Some(&character) = characters.get(class_index) else {
            break None;
        };
        match character {
            ']' if first => {
                ranges.push((']', ']'));
                first = false;
                class_index += 1;
            }
            ']' => {
                break Some(class_index);
            }
            '-' if first => {
                ranges.push(('-', '-'));
                first = false;
                class_index += 1;
            }
            '-' if in_range => {
                if let Some(range) = ranges.last_mut() {
                    range.1 = '-';
                }
                in_range = false;
                first = false;
                class_index += 1;
            }
            '-' => {
                in_range = true;
                first = false;
                class_index += 1;
            }
            character if in_range => {
                if let Some(range) = ranges.last_mut() {
                    range.1 = character;
                }
                in_range = false;
                first = false;
                class_index += 1;
            }
            character => {
                ranges.push((character, character));
                first = false;
                class_index += 1;
            }
        }
    }) else {
        // Valid public PathPattern values cannot reach this branch. Keeping
        // malformed internal input literal prevents a partial class from
        // becoming a different, broader regular expression.
        push_regex_literal(regex, '[');
        *index = start + 1;
        return;
    };

    if in_range {
        ranges.push(('-', '-'));
    }

    regex.push('[');
    if negated {
        regex.push('^');
    }

    for (range_start, range_end) in ranges {
        push_regex_class_character(regex, range_start);
        if range_start != range_end {
            regex.push('-');
            push_regex_class_character(regex, range_end);
        }
    }
    regex.push(']');
    *index = content_end + 1;
}

fn translate_glob_stars(characters: &[char], index: &mut usize, regex: &mut String) {
    let start = *index;
    while characters.get(*index) == Some(&'*') {
        *index += 1;
    }
    let count = *index - start;
    let at_component_boundary = start == 0
        || matches!(
            characters.get(start.wrapping_sub(1)),
            Some('/') | Some('{') | Some(',')
        );

    // This is the globset recursive-prefix form. A longer run such as ***
    // remains a normal component wildcard, just as globset parses it.
    if count == 2 && at_component_boundary && characters.get(*index) == Some(&'/') {
        *index += 1;
        regex.push_str("(.*/)?");
    } else if count == 2
        && at_component_boundary
        && characters
            .get(*index)
            .is_none_or(|character| matches!(character, '}' | ','))
    {
        regex.push_str(".*");
    } else {
        regex.push_str("[^/]*");
    }
}

fn push_regex_class_character(regex: &mut String, character: char) {
    if matches!(character, '\\' | ']' | '[' | '^') {
        regex.push('\\');
    }
    regex.push(character);
}

fn translate_glob_alternation(characters: &[char], index: &mut usize, regex: &mut String) {
    let opening_index = *index;
    *index += 1;
    let mut branches = Vec::new();
    loop {
        let mut branch = String::new();
        translate_glob_sequence(characters, index, Some('}'), &mut branch);
        if *index >= characters.len() {
            // Valid public PathPattern values cannot reach this branch. Keep
            // malformed internal input literal and the generated expression
            // valid instead of leaving an unterminated regular-expression
            // group in the profile.
            push_regex_literal(regex, '{');
            *index = opening_index + 1;
            return;
        }
        match characters[*index] {
            ',' => {
                if !branch.is_empty() {
                    branches.push(branch);
                }
                *index += 1;
            }
            '}' => {
                if !branch.is_empty() {
                    branches.push(branch);
                }
                *index += 1;
                break;
            }
            _ => {
                // Defensive recovery for malformed internal input. Public
                // PathPattern construction rejects unbalanced alternations.
                push_regex_literal(regex, '{');
                *index = opening_index + 1;
                return;
            }
        }
    }

    if branches.len() == 1 {
        regex.push_str(&branches[0]);
    } else if !branches.is_empty() {
        regex.push('(');
        regex.push_str(&branches.join("|"));
        regex.push(')');
    }
}

fn push_regex_literal(regex: &mut String, character: char) {
    if matches!(
        character,
        '[' | ']' | '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '\\'
    ) {
        regex.push('\\');
    }
    regex.push(character);
}

fn escape_regex_literal(value: &str) -> String {
    value
        .chars()
        .flat_map(|character| match character {
            '"' => ['\\', '"'].into_iter().collect::<Vec<_>>(),
            character => [character].into_iter().collect::<Vec<_>>(),
        })
        .collect()
}

#[cfg(test)]
#[path = "seatbelt_tests.rs"]
mod tests;
