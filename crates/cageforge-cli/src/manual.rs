// SPDX-License-Identifier: Apache-2.0

//! Offline reference for the compiled command tree and host platform.
//! Use only static option help. Never print values from the caller's environment.

mod topics;

use std::io::{self, Write};

use clap::CommandFactory;
use clap::builder::{PossibleValue, PossibleValuesParser};

use crate::{CLI_NAME, Cli, CliError, ManualFormat, ManualTopic};

const DEFAULT_COLUMNS: usize = 76;

#[cfg(target_os = "windows")]
pub(crate) const SAVE_EXAMPLE: &str = concat!(
    "cmd.exe /d /c \"",
    env!("CARGO_PKG_NAME"),
    " manual examples read-only > sandbox.toml\""
);
#[cfg(not(target_os = "windows"))]
pub(crate) const SAVE_EXAMPLE: &str = concat!(
    env!("CARGO_PKG_NAME"),
    " manual examples read-only > sandbox.toml"
);

struct Manual<W> {
    out: W,
    format: ManualFormat,
    columns: usize,
}

impl<W: Write> Manual<W> {
    fn section(&mut self, name: &str) -> io::Result<()> {
        match self.format {
            ManualFormat::Text => writeln!(self.out, "\n{name}"),
            ManualFormat::Man => writeln!(self.out, ".SH {name}"),
        }
    }

    fn paragraph(&mut self, text: &str) -> io::Result<()> {
        match self.format {
            ManualFormat::Text
                if self.columns < DEFAULT_COLUMNS
                    && text.lines().any(|line| line.len() > self.columns) =>
            {
                write_wrapped(&mut self.out, text, self.columns, "", "")
            }
            ManualFormat::Text => writeln!(self.out, "{text}"),
            ManualFormat::Man => writeln!(self.out, "\\&{}", escape(text)),
        }
    }

    fn table(&mut self, table: &str, items: &str) -> io::Result<()> {
        let width = table.lines().map(str::len).max().unwrap_or_default();
        match self.format {
            ManualFormat::Text if width <= self.columns => writeln!(self.out, "{table}"),
            ManualFormat::Text => {
                for item in items.split("\n* ") {
                    write_wrapped(&mut self.out, item, self.columns, "* ", "  ")?;
                }
                Ok(())
            }
            ManualFormat::Man => {
                // The reader's line length and indentation can differ from the exporter's.
                writeln!(self.out, ".ie (\\n(.l-\\n(.i>={width}n) \\{{\\")?;
                writeln!(self.out, ".nf\n\\&{}\n.fi", escape(table))?;
                writeln!(self.out, ".\\}}\n.el \\{{\\")?;
                for item in items.split("\n* ") {
                    writeln!(self.out, ".IP * 2\n\\&{}", escape(item))?;
                }
                writeln!(self.out, ".\\}}")
            }
        }
    }

    fn entry(&mut self, term: &str, description: &str) -> io::Result<()> {
        match self.format {
            ManualFormat::Text => {
                write_wrapped(&mut self.out, term, self.columns, "  ", "    ")?;
                write_wrapped(&mut self.out, description, self.columns, "      ", "      ")
            }
            ManualFormat::Man => {
                writeln!(self.out, ".TP\n.B \\&{}", escape(term))?;
                self.paragraph(description)
            }
        }
    }

    fn paragraph_break(&mut self) -> io::Result<()> {
        match self.format {
            ManualFormat::Text => writeln!(self.out),
            ManualFormat::Man => writeln!(self.out, ".PP"),
        }
    }

    fn topic(&mut self, title: &str, body: &str) -> io::Result<()> {
        self.section(title)?;
        for (index, paragraph) in body.trim_end().split("\n\n").enumerate() {
            if index > 0 {
                self.paragraph_break()?;
            }
            // The generator appends each alternative as a single "* " line.
            if let Some((table, items)) = paragraph.split_once("\n* ") {
                self.table(table, items)?;
            } else {
                self.paragraph(&paragraph.replace("{cli}", CLI_NAME))?;
            }
        }
        Ok(())
    }

    fn catalog(&mut self) -> io::Result<()> {
        self.section("TOML EXAMPLES")?;
        if self.format == ManualFormat::Text {
            self.paragraph_break()?;
        }
        let width = cageforge::CONFIG_TEMPLATES
            .iter()
            .map(|(name, _)| name.len())
            .max()
            .unwrap_or_default();
        for (name, description) in examples() {
            match self.format {
                ManualFormat::Text if self.columns >= 40 && width + 4 <= self.columns / 2 => {
                    let label = format!("  {name:<width$}  ");
                    let indent = " ".repeat(label.len());
                    write_wrapped(&mut self.out, description, self.columns, &label, &indent)?;
                }
                _ => self.entry(name, description)?,
            }
        }
        self.paragraph_break()?;
        #[cfg(target_os = "windows")]
        {
            self.paragraph("The read-write example requires Windows ACL setup.")?;
            self.paragraph_break()?;
        }
        self.paragraph("Save an example in a new file")?;
        if self.format == ManualFormat::Man {
            writeln!(self.out, ".nf")?;
        }
        self.paragraph(&format!("  {SAVE_EXAMPLE}"))?;
        #[cfg(feature = "config")]
        self.paragraph(&format!("  {CLI_NAME} explain --config sandbox.toml"))?;
        if self.format == ManualFormat::Man {
            writeln!(self.out, ".fi")?;
        }
        self.paragraph_break()?;
        #[cfg(not(feature = "config"))]
        self.paragraph("To load the file, use a CLI build with the config feature.")?;
        self.paragraph(&format!(
            "Use {CLI_NAME} manual approval for approval modes."
        ))?;
        self.paragraph(&format!(
            "Use {CLI_NAME} manual network for proxy requirements."
        ))
    }

    fn commands(&mut self, parent: &clap::Command, prefix: &str) -> io::Result<()> {
        for command in parent.get_subcommands() {
            if command.is_hide_set() || command.get_name() == "help" {
                continue;
            }
            let name = format!("{prefix}{}", command.get_name());
            if let Some(about) = command.get_about() {
                match self.format {
                    ManualFormat::Text => {
                        writeln!(self.out)?;
                        write_wrapped(
                            &mut self.out,
                            &format!("{name} - {about}"),
                            self.columns,
                            "",
                            "  ",
                        )?;
                    }
                    ManualFormat::Man => {
                        writeln!(self.out, ".SS {}", escape(&name))?;
                        self.paragraph(&about.to_string())?;
                    }
                }
            }
            self.options(command, Some(parent))?;
            self.commands(command, &format!("{name} "))?;
        }
        Ok(())
    }

    fn options(
        &mut self,
        command: &clap::Command,
        parent: Option<&clap::Command>,
    ) -> io::Result<()> {
        for arg in command.get_arguments() {
            // A global flag belongs to the command that declares it, which
            // can itself be a subcommand. Skip only inherited copies.
            let inherited = arg.is_global_set()
                && parent.is_some_and(|parent| {
                    parent
                        .get_arguments()
                        .any(|other| other.is_global_set() && other.get_id() == arg.get_id())
                });
            if arg.is_hide_set() || inherited || (parent.is_some() && arg.get_id() == "help") {
                continue;
            }
            if let Some(help) = arg.get_help() {
                let mut description = help.to_string();
                if !arg.is_hide_possible_values_set()
                    && let Some(values) = arg.get_value_parser().possible_values()
                {
                    let choices = values
                        .filter(|value| !value.is_hide_set())
                        .map(|value| value.get_name().to_owned())
                        .collect::<Vec<_>>();
                    if !choices.is_empty() {
                        description.push_str(&format!(" [{}]", choices.join(", ")));
                    }
                }
                if arg.get_action().takes_values()
                    && let Some(value) = arg.get_default_values().first()
                {
                    description.push_str(&format!(" (default: {})", value.to_string_lossy()));
                }
                self.entry(&arg.to_string(), &description)?;
            }
        }
        Ok(())
    }
}

// Only bundled documents use this header convention. Even a CLI built
// without the TOML parser can display the same summaries.
fn examples() -> impl Iterator<Item = (&'static str, &'static str)> {
    cageforge::CONFIG_TEMPLATES.iter().map(|&(name, source)| {
        let summary = source
            .lines()
            .take_while(|line| !line.starts_with('['))
            .find_map(|line| line.strip_prefix("# "))
            .unwrap_or("Print the TOML document.");
        (name, summary)
    })
}

pub(crate) fn example_parser() -> PossibleValuesParser {
    PossibleValuesParser::new(
        examples()
            .map(|(name, summary)| PossibleValue::new(name).help(summary.trim_end_matches('.'))),
    )
}

pub(crate) fn write(
    mut out: impl Write,
    format: ManualFormat,
    topic: Option<ManualTopic>,
) -> Result<(), CliError> {
    if let Some(ManualTopic::Examples { name: Some(name) }) = topic {
        if format == ManualFormat::Man {
            return Err(CliError::ManualExampleFormat);
        }
        let (_, document) = cageforge::CONFIG_TEMPLATES
            .iter()
            .find(|(key, _)| *key == name)
            .ok_or(CliError::UnknownManualExample)?;
        out.write_all(document.as_bytes())?;
        out.flush()?;
    } else {
        write_page(out, format, topic)?;
    }
    Ok(())
}

fn write_page(out: impl Write, format: ManualFormat, topic: Option<ManualTopic>) -> io::Result<()> {
    let columns = terminal_size::terminal_size_of(io::stdout())
        .map_or(DEFAULT_COLUMNS, |(terminal_size::Width(width), _)| {
            usize::from(width)
        });
    let mut page = Manual {
        out,
        format,
        columns,
    };
    let version = env!("CARGO_PKG_VERSION");
    let title = CLI_NAME.to_ascii_uppercase();
    match format {
        ManualFormat::Text => writeln!(page.out, "{title}(1)  {version}")?,
        ManualFormat::Man => writeln!(page.out, ".TH {title} 1 \"\" \"Cageforge {version}\"")?,
    }
    if let Some(topic) = topic {
        let title = match topic {
            ManualTopic::Network => "NETWORK",
            ManualTopic::Filesystem => "FILESYSTEM",
            ManualTopic::Approval => "APPROVAL",
            ManualTopic::Ceiling => "CEILING",
            ManualTopic::Gateway => "GATEWAY",
            ManualTopic::Examples { .. } => {
                page.catalog()?;
                return page.out.flush();
            }
        };
        let (_, body) = topics::TOPICS
            .iter()
            .find(|(name, _)| *name == title)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing manual topic"))?;
        page.topic(title, body)?;
        return page.out.flush();
    }
    let mut cli = Cli::command();
    cli.build();
    page.section("NAME")?;
    page.paragraph(&format!(
        "{CLI_NAME} - run a command and its descendants in a native sandbox"
    ))?;
    page.section("SYNOPSIS")?;
    page.paragraph(&format!("{CLI_NAME} [OPTIONS] COMMAND [ARGS]"))?;
    if cfg!(feature = "config") {
        page.section("CLI INSTALLATIONS")?;
        page.paragraph("Run cageforge-cli doctor to check the running executable and other copies on PATH. If an older copy starts, run doctor with the full path to the new executable. Keep shared directories when you remove a copy.")?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        page.paragraph("New shell installs use ~/.local/bin. Existing installations may still use ~/.cargo/bin. Check command -v cageforge-cli in a new terminal. For a Cargo or Homebrew install, use the same package manager to uninstall it.")?;
        #[cfg(target_os = "windows")]
        page.paragraph("New PowerShell installs use %LOCALAPPDATA%\\Programs\\Cageforge\\bin. Check Get-Command cageforge-cli -All in a new terminal. Use Installed apps for MSI. The setup uninstall command removes the Windows sandbox setup and keeps the CLI and helper cache.")?;
        page.paragraph("Run cageforge-cli helpers remove --yes to remove just the helper cache for this version and target.")?;
        page.section("EXAMPLES")?;
        #[cfg(target_os = "windows")]
        page.entry(
            &format!("{CLI_NAME} setup status"),
            "Check the Windows setup before the first launch.",
        )?;
        #[cfg(target_os = "windows")]
        page.entry(
            &format!("{CLI_NAME} doctor"),
            "Show the default Windows backend. Use check with your command to see the selected backend.",
        )?;
        #[cfg(target_os = "windows")]
        page.paragraph(
            "Use --acl-warning auto, always or never to control the Legacy ACL notice. Set CAGEFORGE_ACL_WARNING to save your choice. Errors remain visible.",
        )?;
        #[cfg(target_os = "windows")]
        page.entry(
            &crate::cli::example_command(),
            "Run echo only if you accept Windows pipe ACLs as the boundary.",
        )?;
        #[cfg(not(target_os = "windows"))]
        page.entry(
            &crate::cli::example_command(),
            "Start with the default standard policy.",
        )?;
        page.entry(
            &format!("{CLI_NAME} explain --config sandbox.toml"),
            "Preview the default profile from a trusted file.",
        )?;
        page.entry(
            &format!("{CLI_NAME} explain --read-write ./dist -- tool"),
            "Preview the build policy without running the program.",
        )?;
        page.entry(
            &format!("{CLI_NAME} manual examples"),
            "Browse TOML files to use as a starting point.",
        )?;
        page.entry(
            &format!("{CLI_NAME} run --config sandbox.toml -- tool arg"),
            "Run your program with this file. Put its arguments after the program name.",
        )?;
        page.entry(
            &format!("{CLI_NAME} permissions list --page-size 10"),
            "Show up to ten saved approvals.",
        )?;
    } else {
        page.paragraph(
            "This build lacks the config feature. Run, check, explain, doctor, schema and permissions require it.",
        )?;
    }
    page.catalog()?;
    for &(title, body) in topics::TOPICS {
        page.topic(title, body)?;
    }
    if let Some(backend) = cageforge::TraceBackend::current() {
        page.section("TRACE COVERAGE")?;
        page.paragraph(backend.coverage_hint())?;
    }
    page.section("COMMANDS")?;
    page.commands(&cli, "")?;
    page.section("GLOBAL OPTIONS")?;
    page.options(&cli, None)?;
    page.out.flush()
}

fn write_wrapped(
    out: &mut impl Write,
    item: &str,
    columns: usize,
    first: &str,
    indent: &str,
) -> io::Result<()> {
    let mut used = 0;
    for (index, word) in item.split_ascii_whitespace().enumerate() {
        if index == 0 {
            write!(out, "{first}")?;
            used = first.len();
        } else if used + 1 + word.len() > columns {
            write!(out, "\n{indent}")?;
            used = indent.len();
        } else {
            write!(out, " ")?;
            used += 1;
        }
        write!(out, "{word}")?;
        used += word.len();
    }
    writeln!(out)
}

// Roff treats a dot or apostrophe at the start of a line as a request.
// Prefix every line, escape backslashes and keep option hyphens literal.
fn escape(text: &str) -> String {
    text.replace('\\', "\\e")
        .replace('-', "\\-")
        .replace('\n', "\n\\&")
}

#[cfg(test)]
mod tests {
    use super::{Manual, ManualFormat, escape};

    #[test]
    fn catalog_wraps_the_same_guidance_on_narrow_terminals() {
        let mut text = Vec::new();
        for columns in [24, 40, 76] {
            let mut page = Manual {
                out: Vec::new(),
                format: ManualFormat::Text,
                columns,
            };
            page.catalog().unwrap();
            let output = String::from_utf8(page.out).unwrap();
            assert!(output.lines().all(|line| line.len() <= columns), "{output}");
            text.push(
                output
                    .split_ascii_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        assert!(text.windows(2).all(|pair| pair[0] == pair[1]));
    }

    #[test]
    fn raw_toml_does_not_report_success_after_a_short_write() {
        let mut buffer = [0; 4];
        let topic = super::ManualTopic::Examples {
            name: Some("read-only".into()),
        };
        let error = super::write(&mut buffer[..], ManualFormat::Text, Some(topic)).unwrap_err();
        assert!(
            matches!(error, super::CliError::Io(ref e) if e.kind() == std::io::ErrorKind::WriteZero)
        );
    }

    #[test]
    fn unknown_example_from_an_embedded_caller_is_a_usage_error() {
        let topic = super::ManualTopic::Examples {
            name: Some("private-input".into()),
        };
        let mut out = Vec::new();
        let error = super::write(&mut out, ManualFormat::Text, Some(topic)).unwrap_err();
        assert!(matches!(error, super::CliError::UnknownManualExample));
        assert_eq!(error.exit_code(), 2);
        assert_eq!(error.diagnostic_report().code, "cli_usage_error");
        assert!(out.is_empty());
    }

    #[test]
    fn manual_narrow_terminals_wrap_without_splitting_flags_or_losing_text() {
        let example = "cageforge-cli explain --net index.crates.io:443 --network-bytes 104857600";
        for columns in [24, 160] {
            let mut page = Manual {
                out: Vec::new(),
                format: ManualFormat::Text,
                columns,
            };
            page.topic("GATEWAY", example).unwrap();
            let text = String::from_utf8(page.out).unwrap();
            let body = text.strip_prefix("\nGATEWAY\n").unwrap();
            assert!(body.lines().all(|line| line.len() <= columns));
            assert_eq!(body.lines().count() == 1, columns == 160);
            assert_eq!(
                body.split_whitespace().collect::<Vec<_>>().join(" "),
                example
            );
        }
    }

    #[test]
    fn manual_switches_to_wrapped_bullets_below_the_widest_row() {
        let table = "  Event  Result\n  100    File blocked\n  101    File read";
        let items = "100 - File blocked. Check the policy.\n* 101 - File read.";
        let mut page = Manual {
            out: Vec::new(),
            format: ManualFormat::Text,
            columns: "  100    File blocked".len(),
        };
        page.table(table, items).unwrap();
        assert_eq!(page.out, format!("{table}\n").as_bytes());

        page.out.clear();
        page.columns -= 1;
        page.table(table, items).unwrap();
        assert_eq!(
            page.out,
            b"* 100 - File\n  blocked. Check the\n  policy.\n* 101 - File read.\n"
        );
    }

    #[test]
    fn manual_text_cannot_start_a_roff_request_or_interpolate_an_escape() {
        assert_eq!(
            escape("--flag\n.br\n'ft\n\\fB"),
            "\\-\\-flag\n\\&.br\n\\&'ft\n\\&\\efB"
        );
    }
}
