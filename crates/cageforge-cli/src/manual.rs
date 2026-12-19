// SPDX-License-Identifier: Apache-2.0

//! Offline reference for the compiled command tree and host platform.
//! Use only static option help. Never print values from the caller's environment.

mod topics;

use std::io::{self, Write};

use clap::CommandFactory;

use crate::{Cli, ManualFormat};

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
            self.options(command, false)?;
            self.commands(command, &format!("{name} "))?;
        }
        Ok(())
    }

    fn options(&mut self, command: &clap::Command, global: bool) -> io::Result<()> {
        for arg in command.get_arguments() {
            if arg.is_hide_set() || (!global && (arg.is_global_set() || arg.get_id() == "help")) {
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
    let mut cli = Cli::command();
    cli.build();
    match format {
        ManualFormat::Text => writeln!(page.out, "CAGEFORGE-CLI(1)  {version}")?,
        ManualFormat::Man => {
            writeln!(page.out, ".TH CAGEFORGE-CLI 1 \"\" \"Cageforge {version}\"")?
        }
    }
    page.section("NAME")?;
    page.paragraph("cageforge-cli - run a command and its descendants in a native sandbox")?;
    page.section("SYNOPSIS")?;
    page.paragraph("cageforge-cli [OPTIONS] COMMAND [ARGS]")?;
    if cfg!(feature = "config") {
        page.section("EXAMPLES")?;
        #[cfg(target_os = "windows")]
        page.entry(
            "cageforge-cli setup status",
            "Check the Windows setup before the first launch.",
        )?;
        #[cfg(target_os = "windows")]
        page.entry(
            crate::cli::example_command(),
            "Run echo only if you accept Windows pipe ACLs as the boundary.",
        )?;
        #[cfg(not(target_os = "windows"))]
        page.entry(
            crate::cli::example_command(),
            "Start with the default read-only policy.",
        )?;
        page.entry(
            "cageforge-cli explain --config sandbox.toml",
            "Preview the default profile from a trusted file.",
        )?;
        page.entry(
            "cageforge-cli explain --preset build -- tool",
            "Preview the build policy without running the program.",
        )?;
        page.entry(
            "cageforge-cli profile export read-only > sandbox.toml",
            "Save a starting policy for your own tools. Edit it before use.",
        )?;
        page.entry(
            "cageforge-cli run --config sandbox.toml -- tool arg",
            "Run your program under the saved policy. Put its arguments after the program name.",
        )?;
        page.entry(
            "cageforge-cli permissions list --page-size 10",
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
            page.paragraph(paragraph)?;
        }
    }
    if let Some(backend) = cageforge::TraceBackend::current() {
        page.section("TRACE COVERAGE")?;
        page.paragraph(backend.coverage_hint())?;
    }
    page.section("COMMANDS")?;
    page.commands(&cli, "")?;
    page.section("GLOBAL OPTIONS")?;
    page.options(&cli, true)?;
    page.out.flush()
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
    use super::escape;

    #[test]
    fn manual_text_cannot_start_a_roff_request_or_interpolate_an_escape() {
        assert_eq!(
            escape("--flag\n.br\n'ft\n\\fB"),
            "\\-\\-flag\n\\&.br\n\\&'ft\n\\&\\efB"
        );
    }
}
