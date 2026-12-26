// SPDX-License-Identifier: Apache-2.0

//! Encode the named-peer and unrestricted Direct PSEC network policies.
//! File access remains subject to the launch's policy capability and filesystem ACLs.

// FlatBuffers vtable offsets for the four tables/fields used from the SDK schema.
mod schema {
    pub const VERSION: u16 = 4;
    pub const CAPABILITIES: u16 = 6;
    pub const NETWORK_POLICY: u16 = 18;
    pub const PROXY: u16 = 4;
    pub const ALLOWED_APPCONTAINER_PEER: u16 = 8;
    pub const EGRESS: u16 = 6;
    pub const INGRESS: u16 = 10;
    pub const DEFAULT_ACTION: u16 = 4;
    pub const HOST_LOOPBACK: u16 = 6;
    pub const PROXY_URL: u16 = 4;
}

use std::num::NonZeroU16;

use flatbuffers::{FlatBufferBuilder, Push};

#[repr(C)]
struct Version {
    major: u16,
    minor: u16,
}

impl Push for Version {
    type Output = Self;

    #[allow(unsafe_code)]
    unsafe fn push(&self, destination: &mut [u8], _: usize) {
        destination[..2].copy_from_slice(&self.major.to_le_bytes());
        destination[2..4].copy_from_slice(&self.minor.to_le_bytes());
    }
}

fn file_names(desktop: &str, files: &[String]) -> Option<String> {
    let valid = |tag: &str| tag.len() == 32 && tag.bytes().all(|b| b.is_ascii_hexdigit());
    if !desktop.strip_prefix("Cageforge-").is_some_and(valid)
        || files.is_empty()
        || files.len() > crate::runner_protocol::MAX_FILE_TAGS
        || !files.iter().all(|file| valid(file))
    {
        return None;
    }
    Some(
        files
            .iter()
            .map(|file| format!("Cageforge-Files-{file}"))
            .collect::<Vec<_>>()
            .join(","),
    )
}

pub(super) fn unrestricted_policy(
    desktop: &str,
    file_tags: &[String],
    volume_sync: &str,
) -> Option<Vec<u8>> {
    let files = file_names(desktop, file_tags)?;
    let mut builder = FlatBufferBuilder::with_capacity(256);
    let caps = builder.create_string(&format!("internetClient,{desktop},{files},{volume_sync}"));
    let table = builder.start_table();
    builder.push_slot(schema::DEFAULT_ACTION, 1i8, 0);
    let egress = builder.end_table(table);
    let table = builder.start_table();
    builder.push_slot(schema::HOST_LOOPBACK, 1i8, 0);
    let ingress = builder.end_table(table);
    let table = builder.start_table();
    builder.push_slot_always(schema::INGRESS, ingress);
    builder.push_slot_always(schema::EGRESS, egress);
    let network = builder.end_table(table);
    let table = builder.start_table();
    builder.push_slot_always(schema::NETWORK_POLICY, network);
    builder.push_slot_always(schema::CAPABILITIES, caps);
    builder.push_slot_always(schema::VERSION, Version { major: 1, minor: 1 });
    let root = builder.end_table(table);
    builder.finish(root, Some("PSEC"));
    Some(builder.finished_data().to_vec())
}

pub(super) fn named_peer_policy(
    peer: &str,
    port: NonZeroU16,
    desktop: &str,
    file_tags: &[String],
    volume_sync: &str,
) -> Option<Vec<u8>> {
    let files = file_names(desktop, file_tags)?;
    if !peer.starts_with("Cageforge.")
        || peer.len() > 64
        || !peer
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let mut builder = FlatBufferBuilder::with_capacity(256);
    let capabilities = builder.create_string(&format!(
        "privateNetworkClientServer,{desktop},{files},{volume_sync}"
    ));
    let name = builder.create_string(peer);
    let address = builder.create_string(&format!("http://127.0.0.1:{port}"));
    let table = builder.start_table();
    builder.push_slot_always(schema::PROXY_URL, address);
    let proxy = builder.end_table(table);
    let table = builder.start_table();
    builder.push_slot_always(schema::ALLOWED_APPCONTAINER_PEER, name);
    builder.push_slot_always(schema::PROXY, proxy);
    let network = builder.end_table(table);
    let table = builder.start_table();
    builder.push_slot_always(schema::NETWORK_POLICY, network);
    builder.push_slot_always(schema::CAPABILITIES, capabilities);
    builder.push_slot_always(schema::VERSION, Version { major: 1, minor: 0 });
    let root = builder.end_table(table);
    builder.finish(root, Some("PSEC"));
    Some(builder.finished_data().to_vec())
}
