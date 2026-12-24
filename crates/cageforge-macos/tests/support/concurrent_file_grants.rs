// SPDX-License-Identifier: Apache-2.0

//! Keep all readers alive while checking their file grants, then retire one peer.

use std::io::{Read, Write};
use std::path::Path;
use std::thread;
use std::time::Duration;

use cageforge_backend_api::BackendRequest;
use cageforge_command::{CommandSpec, StdioMode};
use cageforge_macos::{MacosBackend, MacosChild};
use cageforge_policy::{
    AccessMode, FilesystemPolicy, FilesystemRule, NetworkPolicy, PathSelector, SandboxPolicy,
};
use tempfile::TempDir;

use super::{backend, request_for_with_stdin};

const READERS: usize = 20;

// Each input line starts a round. Check access by opening the actual files;
// the host checks the output of every child before it releases any grant.
const READ_FILES: &str = r#"
own=$1
count=$2
directory=$3
while IFS= read -r round; do
    i=0
    while [ "$i" -lt "$count" ]; do
        file=$directory/$i
        if [ "$i" = "$own" ]; then
            IFS= read -r value < "$file" && [ "$value" = "$own" ] || exit 10
            if { true >> "$file"; } 2>/dev/null; then exit 11; fi
        elif { true < "$file"; } 2>/dev/null; then
            exit 12
        fi
        i=$((i + 1))
    done
    printf 'ok\n'
done
"#;

fn launch_reader(
    backend: &MacosBackend,
    workspace: &Path,
    files: &Path,
    index: usize,
) -> MacosChild {
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::runtime(), AccessMode::Read),
        FilesystemRule::new(PathSelector::workspace_root(), AccessMode::Read),
        FilesystemRule::new(
            PathSelector::absolute(files.join(index.to_string())).expect("file selector"),
            AccessMode::Read,
        ),
    ]);
    let command = CommandSpec::new("/bin/sh")
        .expect("shell")
        .with_args([
            "-c",
            READ_FILES,
            "reader",
            &index.to_string(),
            &READERS.to_string(),
        ])
        .expect("reader arguments")
        .with_arg(files)
        .expect("file directory");
    let (command, policy, context) = request_for_with_stdin(
        workspace,
        &SandboxPolicy::new(filesystem, NetworkPolicy::disabled()),
        command,
        StdioMode::Pipe,
    );
    let command = command.with_timeout(Duration::from_secs(90));
    let prepared = backend
        .prepare(BackendRequest::new(&command, &policy), &context)
        .expect("prepare reader");
    backend.spawn(prepared).expect("launch reader")
}

fn check_round(children: &mut [MacosChild]) {
    for child in children.iter_mut() {
        if let Err(error) = child.stdin().expect("stdin").write_all(b"check\n") {
            panic!(
                "cannot start round: {error}; reader status {:?}",
                child.try_wait()
            );
        }
    }
    for (index, child) in children.iter_mut().enumerate() {
        let mut reply = [0; 3];
        if let Err(error) = child.stdout().expect("stdout").read_exact(&mut reply) {
            panic!(
                "reader {index} failed to acknowledge its grants: {error}, status {:?}",
                child.try_wait()
            );
        }
        assert_eq!(&reply, b"ok\n", "reader {index}");
    }
}

fn finish(mut child: MacosChild) {
    drop(child.take_stdin());
    assert!(child.wait().expect("reader exit").success());
}

#[test]
fn twenty_concurrent_readers_keep_distinct_file_grants_after_a_peer_exits() {
    let files = TempDir::new().expect("files");
    let workspace = TempDir::new().expect("workspace separate from files");
    for index in 0..READERS {
        std::fs::write(files.path().join(index.to_string()), format!("{index}\n"))
            .expect("host fixture");
    }
    let backend = backend();
    let mut children = thread::scope(|scope| {
        let launches: Vec<_> = (0..READERS)
            .map(|index| {
                let backend = &backend;
                let files = files.path();
                let workspace = workspace.path();
                scope.spawn(move || launch_reader(backend, workspace, files, index))
            })
            .collect();
        launches
            .into_iter()
            .map(|worker| worker.join().expect("reader launch"))
            .collect::<Vec<_>>()
    });
    check_round(&mut children);
    finish(children.pop().expect("retiring reader"));
    check_round(&mut children);
    for child in children {
        finish(child);
    }
}
