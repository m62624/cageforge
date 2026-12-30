# Specification 0024: Loading programs on macOS

## Loading programs

Give a program read access to its executable and libraries. For example,
to run a tool installed in /opt/sdk, use the same read rule as on Linux.

`cageforge-cli run --read /opt/sdk -- /opt/sdk/bin/tool --version`

If the program cannot start, check its execute permission and the paths
of the libraries it loads. A program path on the command line grants
no access.

## Seatbelt rules

Follow the shared [read access policy](0006-policy-model.md#read-access-and-execution).
The [macOS backend](0017-macos-backend-implementation.md#host-and-policy)
allows `file-map-executable` with the same path filters as content reads.
This covers read-only and writable paths, including private temporary
storage. An exact file grant does not cover siblings. Metadata access to
an ancestor never grants permission to load code from it.

Keep the fixed system commands and loader paths available. Apply effective
denials to both reads and executable mappings, including denied paths,
glob matches and owner limits. Never add a path because a command,
an argument or an error mentions it. A program outside the system runtime
without read access fails preparation with `ProgramRequiresRead` when
the host supplies its absolute path.

## Verification

Run a native program that loads a dynamic library and maps another file
as executable. Check access to the directory and to the individual files.
Deny the payload by path and by glob. A sibling or a link to an inaccessible
file must not let the program load it. Verify that an approved read applies
only to the selected launch or future commands in the selected session.
