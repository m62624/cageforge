// SPDX-License-Identifier: Apache-2.0

//! Offline reference for the compiled command tree and host platform.
//! Use only static option help. Never print values from the caller's environment.

mod topics;

use std::io::{self, Write};

use clap::CommandFactory;

use crate::{CLI_NAME, Cli, ManualFormat};

struct Manual<W> {
    out: W,
    format: ManualFormat,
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
            ManualFormat::Text => writeln!(self.out, "{text}"),
            ManualFormat::Man => writeln!(self.out, "\\&{}", escape(text)),
        }
    }

    fn table(&mut self, table: &str, items: &str, columns: usize) -> io::Result<()> {
        let width = table.lines().map(str::len).max().unwrap_or_default();
        match self.format {
            ManualFormat::Text if width <= columns => writeln!(self.out, "{table}"),
            ManualFormat::Text => {
                for item in items.split("\n* ") {
                    write_bullet(&mut self.out, item, columns)?;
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
            ManualFormat::Text => writeln!(self.out, "  {term}\n      {description}"),
            ManualFormat::Man => {
                writeln!(self.out, ".TP\n.B \\&{}", escape(term))?;
                self.paragraph(description)
            }
        }
    }

    fn commands(&mut self, parent: &clap::Command, prefix: &str) -> io::Result<()> {
        for command in parent.get_subcommands() {
            if command.is_hide_set() || command.get_name() == "help" {
                continue;
            }
            let name = format!("{prefix}{}", command.get_name());
            if let Some(about) = command.get_about() {
                match self.format {
                    ManualFormat::Text => writeln!(self.out, "\n{name} - {about}")?,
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

pub(crate) fn write(out: impl Write, format: ManualFormat) -> io::Result<()> {
    let mut page = Manual { out, format };
    let version = env!("CARGO_PKG_VERSION");
    let title = CLI_NAME.to_ascii_uppercase();
    let mut cli = Cli::command();
    cli.build();
    match format {
        ManualFormat::Text => writeln!(page.out, "{title}(1)  {version}")?,
        ManualFormat::Man => writeln!(page.out, ".TH {title} 1 \"\" \"Cageforge {version}\"")?,
    }
    page.section("NAME")?;
    page.paragraph(&format!(
        "{CLI_NAME} - run a command and its descendants in a native sandbox"
    ))?;
    page.section("SYNOPSIS")?;
    page.paragraph(&format!("{CLI_NAME} [OPTIONS] COMMAND [ARGS]"))?;
    if cfg!(feature = "config") {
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
            &format!("{CLI_NAME} profile export standard > sandbox.toml"),
            "Save a starting policy for your own tools. Edit it before use.",
        )?;
        page.entry(
            &format!("{CLI_NAME} run --config sandbox.toml -- tool arg"),
            "Run your program under the saved policy. Put its arguments after the program name.",
        )?;
        page.entry(
            &format!("{CLI_NAME} profile save sandbox.toml --name work"),
            "Copy the whole document. Use --replace only to update an existing copy.",
        )?;
        page.entry(
            &format!("{CLI_NAME} explain --saved work"),
            "Preview the copy. Run profile to find its directory.",
        )?;
        page.entry(
            &format!("{CLI_NAME} permissions list --page-size 10"),
            "Show up to ten saved approvals.",
        )?;
    } else {
        page.paragraph(
            "This build lacks the config feature. Run, profile, check, explain, doctor, schema and permissions require it.",
        )?;
    }
    for &(title, body) in topics::TOPICS {
        page.section(title)?;
        for (index, paragraph) in body.trim_end().split("\n\n").enumerate() {
            if index > 0 {
                match format {
                    ManualFormat::Text => writeln!(page.out)?,
                    ManualFormat::Man => writeln!(page.out, ".PP")?,
                }
            }
            // The generator appends each alternative as a single "* " line.
            if let Some((table, items)) = paragraph.split_once("\n* ") {
                let columns = terminal_size::terminal_size_of(io::stdout())
                    .map_or(76, |(terminal_size::Width(width), _)| usize::from(width));
                page.table(table, items, columns)?;
            } else {
                page.paragraph(&paragraph.replace("{cli}", CLI_NAME))?;
            }
        }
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

fn write_bullet(out: &mut impl Write, item: &str, columns: usize) -> io::Result<()> {
    let mut used = 0;
    for word in item.split_ascii_whitespace() {
        if used == 0 {
            write!(out, "* ")?;
            used = 2;
        } else if used + 1 + word.len() > columns {
            write!(out, "\n  ")?;
            used = 2;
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
    fn manual_switches_to_wrapped_bullets_below_the_widest_row() {
        let table = "  Event  Result\n  100    File blocked\n  101    File read";
        let items = "100 - File blocked. Check the policy.\n* 101 - File read.";
        let mut page = Manual {
            out: Vec::new(),
            format: ManualFormat::Text,
        };
        let width = "  100    File blocked".len();
        page.table(table, items, width).unwrap();
        assert_eq!(page.out, format!("{table}\n").as_bytes());

        page.out.clear();
        page.table(table, items, width - 1).unwrap();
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
