// SPDX-License-Identifier: Apache-2.0

//! Render a literal program invocation inside an explicitly requested cmd.exe.
//! The caller still selects the interpreter, target, arguments and permissions.

use std::ffi::{OsStr, OsString};

/// cmd /s /c removes the outer pair of quotes. The second pair must survive
/// even for a path without spaces on MXC. Never feed a shell expression or
/// an already quoted command through this serializer.
pub(crate) fn literal_tail(program: &OsStr, args: &[OsString]) -> Option<String> {
    let (disable_autorun, args) = take_switch(args, "/d");
    let (_, args) = take_switch(args, "/s");
    let (execute, args) = take_switch(args, "/c");
    let (target, rest) = args.split_first()?;
    let path = target.to_str()?;
    if !execute
        || !matches!(
            path.as_bytes(),
            [b'A'..=b'Z' | b'a'..=b'z', b':', b'\\', ..]
        )
        || !literal(path, true)
        || path[2..].contains([':', '*', '?', '/'])
        || path
            .match_indices(' ')
            .any(|(end, _)| executable_suffix(&path[..end]))
        || !is_cmd(program)
    {
        return None;
    }
    if !executable_suffix(path) {
        return None;
    }
    let batch = !path.as_bytes()[path.len() - 4..].eq_ignore_ascii_case(b".exe");
    let mut tail = String::from(if disable_autorun {
        "/d /s /c "
    } else {
        "/s /c "
    });
    tail.push_str("\"\"");
    tail.push_str(path);
    tail.push('"');
    for arg in rest {
        let value = arg.to_str()?;
        let quoted = value.is_empty() || value.contains(' ');
        if !literal(value, quoted) {
            return None;
        }
        tail.push(' ');
        if quoted {
            tail.push('"');
            tail.push_str(value);
            // A native child's CRT consumes paired trailing slashes before
            // the closing quote. Batch parameters do not use that grammar.
            if !batch {
                tail.extend(value.chars().rev().take_while(|c| *c == '\\'));
            }
            tail.push('"');
        } else {
            tail.push_str(value);
        }
    }
    tail.push('"');
    Some(tail)
}

fn executable_suffix(path: &str) -> bool {
    let suffix = &path.as_bytes()[path.len().saturating_sub(4)..];
    [b".exe", b".cmd", b".bat"]
        .iter()
        .any(|ext| suffix.eq_ignore_ascii_case(*ext))
}

fn take_switch<'a>(args: &'a [OsString], flag: &str) -> (bool, &'a [OsString]) {
    match args {
        [arg, rest @ ..] if arg.eq_ignore_ascii_case(flag) => (true, rest),
        _ => (false, args),
    }
}

// Parentheses in "Program Files (x86)" stay literal inside a quoted
// path. Outside quotes they may delimit a group of shell commands.
fn literal(value: &str, quoted: bool) -> bool {
    !value.chars().any(char::is_control)
        && !value.contains(['"', '&', '|', '<', '>', '^', '%', '!'])
        && (quoted || !value.contains(['(', ')']))
}

fn is_cmd(program: &OsStr) -> bool {
    program.eq_ignore_ascii_case("cmd.exe")
        || system_cmd().is_ok_and(|path| program.eq_ignore_ascii_case(&path))
}

#[allow(unsafe_code)]
pub(crate) fn system_cmd() -> Result<OsString, u32> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut dir = [0u16; 512];
    // SAFETY: the supplied length is the writable buffer size in UTF-16 units.
    let len = unsafe { GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32) } as usize;
    if len == 0 {
        // SAFETY: read the calling thread's error immediately after the failed call.
        return Err(unsafe { GetLastError() });
    }
    if len >= dir.len() {
        return Err(ERROR_INSUFFICIENT_BUFFER);
    }
    let mut expected = OsString::from_wide(&dir[..len]);
    expected.push(r"\cmd.exe");
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(args: &[&str]) -> Option<String> {
        let args: Vec<_> = args.iter().map(OsString::from).collect();
        literal_tail(OsStr::new("cmd.exe"), &args)
    }

    #[test]
    fn quote_the_target_inside_the_shell_delimiters() {
        assert_eq!(
            render(&["/D", "/C", r"C:\tools\curl.exe", "--version"]).as_deref(),
            Some(r#"/d /s /c ""C:\tools\curl.exe" --version""#)
        );
        assert_eq!(
            render(&["/s", "/c", r"C:\a b\app.exe", "", "два слова", r"a b\"]).as_deref(),
            Some(r#"/s /c ""C:\a b\app.exe" "" "два слова" "a b\\"""#)
        );
        assert_eq!(
            render(&["/c", r"C:\a b\test.CMD", r"a b\"]).as_deref(),
            Some(r#"/s /c ""C:\a b\test.CMD" "a b\"""#)
        );
    }

    #[test]
    fn parentheses_are_literal_only_inside_quotes() {
        let program = r"C:\Program Files (x86)\Example\app.exe";
        let input = r"C:\Program Files (x86)\Example\data.txt";
        assert_eq!(
            render(&["/d", "/c", program, input]).as_deref(),
            Some(
                r#"/d /s /c ""C:\Program Files (x86)\Example\app.exe" "C:\Program Files (x86)\Example\data.txt"""#
            )
        );
        assert_eq!(
            render(&["/c", r"C:\tools(x86)\build.bat", "two words"]).as_deref(),
            Some(r#"/s /c ""C:\tools(x86)\build.bat" "two words"""#)
        );
        for op in [
            "(",
            ")",
            "(echo)",
            "(a&b)",
            "a (b) | c",
            "%ProgramFiles(x86)%",
        ] {
            assert!(render(&["/c", program, op]).is_none(), "{op}");
        }
    }

    #[test]
    fn leave_shell_syntax_and_other_programs_alone() {
        for target in [
            "echo",
            "app.exe",
            r".\app.exe",
            r"\\host\share\a.exe",
            r"C:\a.txt",
            r#""C:\a.exe""#,
            r"C:\a.exe --version",
            r"C:\a.exe & C:\b.exe",
            r"C:\a.exe --out another.exe",
            r"C:\a.exe:stream.exe",
        ] {
            assert_eq!(render(&["/c", target]), None, "{target}");
        }
        for arg in [
            "a&b", "x|y", ">x", "<x", "^", "(x)", "%x%", "!x!", "a\"b", "\n", "\t", "\0",
        ] {
            assert_eq!(render(&["/d", "/c", r"C:\a.exe", arg]), None, "{arg:?}");
        }
        assert!(render(&["/k", r"C:\a.exe"]).is_none());
        let args = ["/c", r"C:\a.exe"].map(OsString::from);
        for name in [r"C:\project\cmd.exe", "tool.exe", "pwsh.exe"] {
            assert!(literal_tail(OsStr::new(name), &args).is_none());
        }
    }
}
