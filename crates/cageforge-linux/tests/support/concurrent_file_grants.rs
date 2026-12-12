// SPDX-License-Identifier: Apache-2.0

//! Keep all readers alive while checking their file grants, then retire one peer.

use std::io::{Read, Write};
use std::path::Path;
use std::thread;
use std::time::Duration;

use cageforge_backend_api::BackendRequest;
use cageforge_command::{CommandSpec, StdioMode, StdioSpec};
use cageforge_linux::{LinuxBackend, LinuxChild};
use cageforge_policy::{
    AccessMode, FilesystemPolicy, FilesystemRule, NetworkPolicy, PathSelector, SandboxPolicy,
};
use tempfile::TempDir;

use super::{backend, request};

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
            if ( : >> "$file" ) 2>/dev/null; then exit 11; fi
        elif ( : < "$file" ) 2>/dev/null; then
            exit 12
        fi
        i=$((i + 1))
    done
    printf 'ok\n'
done
"#;

fn launch_reader(
    backend: &LinuxBackend,
    workspace: &Path,
    files: &Path,
    index: usize,
) -> LinuxChild {
    let filesystem = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::minimal(), AccessMode::Read),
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
    let (command, policy, context) = request(
        workspace,
        SandboxPolicy::new(filesystem, NetworkPolicy::disabled()),
        command,
    );
    let command = command
        .with_stdio(StdioSpec::captured().with_stdin(StdioMode::Pipe))
        .with_timeout(Duration::from_secs(90));
    let prepared = backend
        .prepare(BackendRequest::new(&command, &policy), &context)
        .expect("prepare reader");
    backend.spawn(prepared).expect("launch reader")
}

fn check_round(children: &mut [LinuxChild]) {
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

fn finish(mut child: LinuxChild) {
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
    thread::scope(|scope| {
        let (started, readers) = std::sync::mpsc::channel();
        for index in 0..READERS {
            let started = started.clone();
            let backend = &backend;
            let files = files.path();
            let workspace = workspace.path();
            scope.spawn(move || {
                let child = launch_reader(backend, workspace, files, index);
                let (owner, release) = std::sync::mpsc::channel::<()>();
                started
                    .send((index, child, owner))
                    .expect("host collects readers");
                drop(started);
                // Keep the spawning thread alive while its sandbox is in use.
                let _ = release.recv();
            });
        }
        drop(started);
        let mut live: Vec<_> = readers.iter().take(READERS).collect();
        assert_eq!(live.len(), READERS, "every reader must launch");
        live.sort_by_key(|(index, _, _)| *index);
        let (mut children, mut owners): (Vec<_>, Vec<_>) = live
            .into_iter()
            .map(|(_, child, owner)| (child, owner))
            .unzip();
        check_round(&mut children);
        finish(children.pop().expect("retiring reader"));
        drop(owners.pop().expect("retiring reader's owner"));
        check_round(&mut children);
        for child in children {
            finish(child);
        }
    });
}
