# cageforge-command

## Ownership

Validate the program, native arguments, working directory, standard streams and
timeouts in `src/command.rs` and `src/request.rs`. Apply environment rules in
`src/environment.rs`.

## Boundaries

Preserve the supplied argument vector. Leave process creation, backend selection and
compatibility of stream combinations to the execution layers. Only Windows decides
which combinations MXC accepts.

## Verification

Run `cargo test -p cageforge-command`. Check empty arguments, invalid NULs, timeout
units, inherited and filtered variables, each stream mode and preservation of
settings when replacing arguments.

Related specifications [0008](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md).
