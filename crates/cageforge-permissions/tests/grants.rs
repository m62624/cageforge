// SPDX-License-Identifier: Apache-2.0

use std::fs;

use cageforge_permissions::{
    FilesystemCapability, FilesystemOperation, GrantAuthority, GrantId, GrantPageRequest,
    NetworkCapability, PermissionError, PermissionEscalationRequest, PermissionRequest,
    PermissionScope, PermissionSet, PermissionStore, PlatformId, RevokeResult, StoreError,
};
use sha2::{Digest, Sha256};

#[test]
fn scope_labels_round_trip_for_host_bindings() {
    for (scope, label) in [
        (PermissionScope::Launch, "launch"),
        (PermissionScope::Session, "session"),
        (PermissionScope::Persistent, "persistent"),
    ] {
        assert_eq!(scope.as_str(), label);
        assert_eq!(PermissionScope::parse(label).unwrap(), scope);
    }
}

fn request() -> PermissionRequest {
    request_with_id("tool")
}

fn request_with_id(tool_id: &str) -> PermissionRequest {
    request_for_platform(tool_id, PlatformId::Linux)
}

fn request_for_platform(tool_id: &str, platform: PlatformId) -> PermissionRequest {
    PermissionRequest::new(
        tool_id,
        "1.0.0",
        "a".repeat(64),
        "b".repeat(64),
        platform,
        "x86_64",
        PermissionSet::new().with_filesystem(
            FilesystemCapability::new(FilesystemOperation::Read, "/etc/tool").unwrap(),
        ),
    )
    .unwrap()
}

#[test]
fn subset_grants_are_bound_to_request() {
    let request = request();
    let authority = GrantAuthority::new();
    let grant = authority
        .approve(&request, PermissionScope::Session)
        .unwrap();
    assert!(grant.matches(&request));
    let changed = PermissionRequest::new(
        "other",
        "1.0.0",
        "a".repeat(64),
        "b".repeat(64),
        PlatformId::Linux,
        "x86_64",
        request.capabilities().clone(),
    )
    .unwrap();
    assert!(!grant.matches(&changed));
}

#[test]
fn escalation_has_a_new_identity_and_retains_base_capabilities() {
    let base = request();
    let additional =
        PermissionSet::new().with_network(NetworkCapability::new("example.com").unwrap());
    let escalation = PermissionEscalationRequest::new(
        base.clone(),
        additional.clone(),
        Some("download an approved artifact"),
    )
    .unwrap();
    assert_ne!(base.grant_id(), escalation.grant_id());
    assert_eq!(escalation.additional(), &additional);

    let grant = GrantAuthority::new()
        .approve(
            escalation.narrow(additional).unwrap(),
            PermissionScope::Session,
        )
        .unwrap();
    assert!(grant.matches(escalation.request()));
    assert!(
        grant
            .approved()
            .filesystem()
            .contains(&base.capabilities().filesystem()[0])
    );
}

#[test]
fn optional_reason_never_selects_an_authority_or_changes_its_identity() {
    let additional =
        PermissionSet::new().with_network(NetworkCapability::new("example.com").unwrap());
    let build = |text| PermissionEscalationRequest::new(request(), additional.clone(), text);
    let id = build(None).unwrap().grant_id();
    for text in [None, Some(""), Some("   ")] {
        let plan = build(text).unwrap();
        assert_eq!(plan.reason(), None);
        assert_eq!(plan.grant_id(), id);
        assert!(serde_json::to_value(plan).unwrap().get("reason").is_none());
    }
    let limit = "я".repeat(160);
    let padded = format!(" {limit} ");
    let plan = build(Some(&padded)).unwrap();
    assert_eq!(plan.reason(), Some(limit.as_str()));
    assert_eq!(plan.grant_id(), id);
    for bad in [
        "\n",
        "a\r",
        "\t",
        "\0",
        "\u{2028}",
        "\u{202e}",
        "\u{2066}",
        &"я".repeat(161),
    ] {
        assert!(matches!(
            build(Some(bad)),
            Err(PermissionError::InvalidEscalationReason)
        ));
    }
}

#[test]
fn escalation_rejects_a_request_without_new_capabilities() {
    let base = request();
    assert!(matches!(
        PermissionEscalationRequest::new(
            base.clone(),
            base.capabilities().clone(),
            Some("nothing new"),
        ),
        Err(PermissionError::EmptyEscalation)
    ));
}

fn original_digest(request: &PermissionRequest) -> String {
    Sha256::digest(serde_json::to_vec(request).unwrap())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn identical_requests_have_identical_grant_ids_and_identity_changes_do_not() {
    for platform in [PlatformId::Linux, PlatformId::Windows, PlatformId::Macos] {
        let request = request_for_platform("tool", platform);
        assert_eq!(request.grant_id(), request.clone().grant_id());
        assert_eq!(request.grant_id().to_hex(), request.digest());
        assert!(GrantId::from_hex(&request.digest()).is_ok());
        if platform == PlatformId::Macos {
            assert_ne!(request.digest(), original_digest(&request));
        } else {
            assert_eq!(request.digest(), original_digest(&request));
        }
        let changed = request_for_platform("other", platform);
        assert_ne!(request.grant_id(), changed.grant_id());
    }
}

#[test]
fn macos_read_approvals_need_fresh_consent_even_with_the_same_host_digests() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let store = PermissionStore::open(&path).unwrap();
    let authority = GrantAuthority::new();
    let mac = request_for_platform("tool", PlatformId::Macos);
    let linux = request();
    for request in [&mac, &linux] {
        let grant = authority
            .approve(request, PermissionScope::Persistent)
            .unwrap();
        store.put(&grant, request).unwrap();
    }

    // Recreate a store from before macOS reads included executable mappings.
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let grants = document["grants"].as_object_mut().unwrap();
    let old_id = original_digest(&mac);
    let mut entry = grants.remove(&mac.digest()).unwrap();
    entry["request_digest"] = old_id.clone().into();
    grants.insert(old_id.clone(), entry);
    fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();

    let store = PermissionStore::open(&path).unwrap();
    assert!(store.get(&mac).unwrap().is_none());
    assert!(store.get(&linux).unwrap().is_some());
    let fresh = authority
        .approve(&mac, PermissionScope::Persistent)
        .unwrap();
    store.put(&fresh, &mac).unwrap();
    let old_id = GrantId::from_hex(&old_id).unwrap();
    let page = store
        .list_page(GrantPageRequest::new(8, None).unwrap())
        .unwrap();
    assert!(page.entries().iter().any(|entry| entry.id == old_id));
    assert_eq!(store.revoke(old_id).unwrap(), RevokeResult::Revoked);
    assert_eq!(store.get(&mac).unwrap(), Some(fresh));
}

#[test]
fn retired_mapping_records_are_preserved_for_revocation_but_never_granted() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let store = PermissionStore::open(&path).unwrap();
    let authority = GrantAuthority::new();
    let mac = request_for_platform("tool", PlatformId::Macos);
    let grant = authority
        .approve(&mac, PermissionScope::Persistent)
        .unwrap();
    store.put(&grant, &mac).unwrap();

    // Even a matching key cannot make an obsolete operation usable.
    let mut document: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let old = &mut document["grants"][mac.digest()]["approved"]["filesystem"];
    old.as_array_mut().unwrap().push(serde_json::json!({
        "operation": "map-executable", "path": "/etc/tool"
    }));
    assert!(
        serde_json::from_value::<PermissionSet>(
            document["grants"][mac.digest()]["approved"].clone()
        )
        .is_err()
    );
    fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();

    let store = PermissionStore::open(&path).unwrap();
    assert!(store.get(&mac).unwrap().is_none());
    let linux = request();
    let grant = authority
        .approve(&linux, PermissionScope::Persistent)
        .unwrap();
    store.put(&grant, &linux).unwrap();
    let after: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        after["grants"][mac.digest()],
        document["grants"][mac.digest()]
    );
    assert_eq!(store.revoke(mac.grant_id()).unwrap(), RevokeResult::Revoked);
    assert_eq!(store.get(&linux).unwrap(), Some(grant));

    document["grants"][mac.digest()]["approved"]["filesystem"][1]["operation"] = "unknown".into();
    fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(
        PermissionStore::open(&path),
        Err(StoreError::Format { .. })
    ));
}

#[test]
fn store_loads_and_indexes_grants() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let store = PermissionStore::open(&path).unwrap();
    let request = request();
    let grant = GrantAuthority::new()
        .approve(&request, PermissionScope::Persistent)
        .unwrap();
    store.put(&grant, &request).unwrap();
    let reopened = PermissionStore::open(&path).unwrap();
    assert_eq!(reopened.get(&request).unwrap(), Some(grant));
}

#[test]
fn store_rejects_relative_paths_at_the_rust_boundary() {
    assert!(matches!(
        PermissionStore::open("permissions.json"),
        Err(StoreError::PathNotAbsolute { .. })
    ));
}

#[test]
fn store_rejects_nonpersistent_grants_without_creating_a_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let store = PermissionStore::open(&path).unwrap();
    let request = request();
    let grant = GrantAuthority::new()
        .approve(&request, PermissionScope::Session)
        .unwrap();

    assert!(matches!(
        store.put(&grant, &request),
        Err(StoreError::NonPersistentGrant)
    ));
    assert!(!path.exists());
    assert!(!path.with_extension("json.lock").exists());
}

#[test]
fn get_refreshes_a_store_opened_by_another_host_instance() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let writer = PermissionStore::open(&path).unwrap();
    let reader = PermissionStore::open(&path).unwrap();
    let request = request();
    let grant = GrantAuthority::new()
        .approve(&request, PermissionScope::Persistent)
        .unwrap();

    writer.put(&grant, &request).unwrap();

    assert_eq!(reader.get(&request).unwrap(), Some(grant));
}

#[test]
fn concurrent_writers_preserve_a_thousand_indexed_records() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let mut workers = Vec::new();
    for worker in 0..4 {
        let path = path.clone();
        workers.push(std::thread::spawn(move || {
            let store = PermissionStore::open(path).unwrap();
            for offset in 0..250 {
                let request = request_with_id(&format!("tool-{worker}-{offset}"));
                let grant = GrantAuthority::new()
                    .approve(&request, PermissionScope::Persistent)
                    .unwrap();
                store.put(&grant, &request).unwrap();
            }
        }));
    }
    for worker in workers {
        worker.join().unwrap();
    }
    let store = PermissionStore::open(&path).unwrap();
    for worker in 0..4 {
        for offset in 0..250 {
            let request = request_with_id(&format!("tool-{worker}-{offset}"));
            assert!(store.get(&request).unwrap().is_some());
        }
    }
}

#[test]
fn listing_is_bounded_and_cursor_continues_the_same_snapshot() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let store = PermissionStore::open(&path).unwrap();
    for id in ["tool-a", "tool-b", "tool-c"] {
        let request = request_with_id(id);
        let grant = GrantAuthority::new()
            .approve(&request, PermissionScope::Persistent)
            .unwrap();
        store.put(&grant, &request).unwrap();
    }

    let first = store
        .list_page(GrantPageRequest::new(1, None).unwrap())
        .unwrap();
    assert_eq!(first.entries().len(), 1);
    let cursor = first.next_cursor().cloned().unwrap();
    let second = store
        .list_page(GrantPageRequest::new(1, Some(cursor)).unwrap())
        .unwrap();
    assert_eq!(second.entries().len(), 1);
    assert_ne!(first.entries()[0].id, second.entries()[0].id);
}

#[test]
fn changed_store_rejects_an_old_listing_cursor() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let store = PermissionStore::open(&path).unwrap();
    for id in ["tool-a", "tool-b"] {
        let request = request_with_id(id);
        let grant = GrantAuthority::new()
            .approve(&request, PermissionScope::Persistent)
            .unwrap();
        store.put(&grant, &request).unwrap();
    }
    let first = store
        .list_page(GrantPageRequest::new(1, None).unwrap())
        .unwrap();
    let cursor = first.next_cursor().cloned().unwrap();

    let request = request_with_id("tool-c");
    let grant = GrantAuthority::new()
        .approve(&request, PermissionScope::Persistent)
        .unwrap();
    store.put(&grant, &request).unwrap();

    assert!(matches!(
        store.list_page(GrantPageRequest::new(1, Some(cursor)).unwrap()),
        Err(StoreError::ListingSnapshotExpired)
    ));
}

#[test]
fn revoke_removes_one_grant_and_retains_the_store() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let store = PermissionStore::open(&path).unwrap();
    let first_request = request_with_id("tool-a");
    let second_request = request_with_id("tool-b");
    for request in [&first_request, &second_request] {
        let grant = GrantAuthority::new()
            .approve(request, PermissionScope::Persistent)
            .unwrap();
        store.put(&grant, request).unwrap();
    }

    assert_eq!(
        store.revoke(first_request.grant_id()).unwrap(),
        RevokeResult::Revoked
    );
    assert!(path.is_file());
    assert!(store.get(&first_request).unwrap().is_none());
    assert!(store.get(&second_request).unwrap().is_some());
    assert_eq!(
        store.revoke(first_request.grant_id()).unwrap(),
        RevokeResult::NotFound
    );
}

#[test]
fn deleting_the_store_does_not_resurrect_cached_grants() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("permissions.json");
    let store = PermissionStore::open(&path).unwrap();
    let request = request();
    let grant = GrantAuthority::new()
        .approve(&request, PermissionScope::Persistent)
        .unwrap();
    store.put(&grant, &request).unwrap();
    assert!(store.get(&request).unwrap().is_some());

    fs::remove_file(&path).unwrap();

    assert!(store.get(&request).unwrap().is_none());
    assert!(
        store
            .list_page(GrantPageRequest::new(1, None).unwrap())
            .unwrap()
            .entries()
            .is_empty()
    );
}

#[test]
fn batched_network_capabilities_keep_wire_identity_and_exact_scope() {
    let names = [
        "8.8.8.0/24:443",
        "[fd00::/8]:80-90",
        "host.example",
        "host.example",
    ];
    let caps = names.map(|name| NetworkCapability::new(name).unwrap());
    let original = caps
        .iter()
        .cloned()
        .fold(PermissionSet::new(), PermissionSet::with_network);
    let batch = PermissionSet::new().with_network_batch(caps.into_iter().rev());
    assert_eq!(original, batch);
    let bytes = serde_json::to_vec(&batch).unwrap();
    assert_eq!(bytes, serde_json::to_vec(&original).unwrap());
    let read: PermissionSet = serde_json::from_slice(&bytes).unwrap();
    let copy = read.clone();
    assert!(std::ptr::eq(copy.network(), read.network()));
    let different =
        PermissionSet::new().with_network(NetworkCapability::new("8.8.8.8:443").unwrap());
    assert!(!different.is_subset_of(&read));
    let both = copy.with_network_batch(different.network().iter().cloned());
    assert!(read.is_subset_of(&both));
    assert!(different.is_subset_of(&both));
    assert!(!both.is_subset_of(&read));
    assert_eq!(read, batch);
}

#[test]
fn old_console_grants_cannot_authorize_a_private_display() {
    use cageforge_permissions::DisplayCapability::{Wayland, WaylandOrX11, X11};

    let console = request();
    // Serialize exactly the pre-display fields, in their original order.
    let legacy = format!(
        r#"{{"tool_id":"tool","tool_version":"1.0.0","manifest_digest":"{}","config_digest":"{}","platform":"linux","architecture":"x86_64","capabilities":{}}}"#,
        "a".repeat(64),
        "b".repeat(64),
        serde_json::to_string(console.capabilities()).unwrap()
    );
    assert_eq!(serde_json::to_string(&console).unwrap(), legacy);
    assert_eq!(
        serde_json::from_str::<PermissionRequest>(&legacy).unwrap(),
        console
    );

    let path = tempfile::tempdir().unwrap();
    let store = PermissionStore::open(path.path().join("grants.json")).unwrap();
    let authority = GrantAuthority::new();
    for capability in [None, Some(Wayland), Some(X11), Some(WaylandOrX11)] {
        let item = console.clone().with_private_display(capability);
        assert_eq!(item.private_display(), capability);
        assert!(store.get(&item).unwrap().is_none());
        let grant = authority
            .approve(&item, PermissionScope::Persistent)
            .unwrap();
        store.put(&grant, &item).unwrap();
        assert_eq!(store.get(&item).unwrap(), Some(grant));
        let extra = PermissionSet::new().with_filesystem(
            FilesystemCapability::new(FilesystemOperation::Read, "/opt/application").unwrap(),
        );
        let expanded = PermissionEscalationRequest::new(item, extra, None).unwrap();
        assert_eq!(expanded.request().private_display(), capability);
    }
}
