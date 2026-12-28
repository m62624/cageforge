// SPDX-License-Identifier: Apache-2.0

//! Native routes requiring Windows process security environments.

use super::*;
use pretty_assertions::assert_eq;

#[test]
fn approved_network_direct_http() {
    check_fresh_http_route(
        NetworkPolicy::unrestricted(),
        "direct-http",
        Ipv4Addr::LOCALHOST,
    );
}

#[test]
fn unrestricted_loopback_is_scoped_to_the_request() {
    with_network_fixture(|backend, workspace, fixture| {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback origin");
        let target = listener.local_addr().expect("origin address");
        let (request, effective, context) = request_with_environment(
            workspace,
            NetworkPolicy::unrestricted(),
            access_fixture_command(fixture),
            network_environment("gated-direct-http", target),
        );
        // The direct client waits for two other launches before its own HTTP
        // probe. Budget for those probes and setup without relaxing either
        // restricted client's deadline or the socket timeouts.
        let request = request
            .with_timeout(NATIVE_NETWORK_PROBE_TIMEOUT * 4)
            .with_stdio(
                cageforge_command::StdioSpec::captured()
                    .with_stdin(cageforge_command::StdioMode::Pipe),
            );
        let prepared = backend
            .prepare(BackendRequest::new(&request, &effective), &context)
            .expect("prepare unrestricted request");
        let mut direct = backend
            .spawn(prepared)
            .expect("start gated unrestricted client");
        for restricted in [NetworkPolicy::disabled(), allowed_loopback_policy()] {
            run_network_probe(
                backend,
                workspace,
                fixture,
                restricted,
                "direct-denied",
                target,
            );
            assert_no_connection(&listener, "restricted request sharing the workspace");
            assert_eq!(
                direct.try_wait().expect("check gated direct client"),
                None,
                "direct client exited before the host released it"
            );
        }
        direct
            .stdin()
            .expect("gate")
            .write_all(&[1])
            .expect("release unrestricted client");
        direct.close_stdin().expect("close gate");
        let (finished, done) = mpsc::channel();
        thread::scope(|scope| {
            let server = scope.spawn(|| serve_one_http_request(&listener, done));
            let result = probe_result(&mut direct, "gated-direct-http");
            drop(finished);
            result.expect("unrestricted client received HTTP");
            server
                .join()
                .expect("origin worker")
                .expect("origin served HTTP");
        });
    });
}

#[test]
fn approved_network_direct_http_on_guest_interface() {
    check_fresh_http_route(
        NetworkPolicy::unrestricted(),
        "direct-http",
        non_loopback_interface(),
    );
}

#[test]
fn approved_network_http_proxy() {
    check_fresh_http_route(allowed_loopback_policy(), "http-proxy", Ipv4Addr::LOCALHOST);
}

#[test]
fn approved_network_socks5() {
    check_fresh_http_route(allowed_loopback_policy(), "socks5", Ipv4Addr::LOCALHOST);
}

#[test]
fn system_curl_receives_denials_then_reaches_allowed_origin_on_the_same_route() {
    with_network_fixture(|backend, workspace, fixture| {
        let (done, complete) = mpsc::channel();
        let (target, server) =
            start_counting_http_server(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), complete);
        let policy = allowed_loopback_policy()
            .with_local_network_access(cageforge_policy::LocalNetworkAccess::Allow);
        let mut child = spawn_network_probe(
            backend,
            workspace,
            fixture,
            policy,
            "curl-proxy-sequence",
            target,
        );
        let client = probe_result(&mut child, "curl-proxy-sequence");
        drop(done);
        let received = server.join().expect("origin worker");
        client.expect("four consecutive proxy requests");
        assert_eq!(received.expect("origin response count"), 2);
    });
}

#[test]
fn localhost_port_rule_scopes_http_and_socks_to_the_allowed_origin() {
    with_network_fixture(|backend, workspace, fixture| {
        let (done, complete) = mpsc::channel();
        let (target, server) =
            start_counting_http_server((Ipv4Addr::LOCALHOST, 0).into(), complete);
        let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("second live HTTP port");
        let address = other.local_addr().unwrap();
        let control = TcpStream::connect(address).expect("second port reachable from host");
        drop(other.accept().unwrap());
        drop(control);
        let template = include_str!("../../../cageforge-config/examples/network-gateway.toml");
        let source = template.replace("localhost:8080", &format!("localhost:{}", target.port()));
        let profile = Config::from_toml(&source)
            .expect("gateway example")
            .resolve_for_platform("local-tools", PlatformId::Windows)
            .expect("local-tools profile");
        let network = profile.policy().network().clone();
        let command = access_fixture_command(fixture)
            .with_args([address.port().to_string()])
            .unwrap();
        let (req, effective, context) = request_with_environment(
            workspace,
            network,
            command,
            network_environment("curl-proxy-ports", target),
        );
        let prep = backend
            .prepare(BackendRequest::new(&req, &effective), &context)
            .expect("prepare port-scoped network probe");
        let mut child = backend.spawn(prep).expect("spawn port-scoped curl");
        let client = probe_result(&mut child, "curl-proxy-ports");
        drop(done);
        let hits = server.join().expect("HTTP worker");
        assert_no_connection(&other, "unlisted localhost port");
        client.expect("HTTP and SOCKS each deny one port and allow the other");
        assert_eq!(hits.expect("HTTP requests received"), 2);
    });
}

#[test]
fn denied_network_http_proxy() {
    with_network_fixture(|backend, workspace, fixture| {
        check_denied_proxy_route(backend, workspace, fixture, "http-proxy-denied");
    });
}

#[test]
fn denied_network_socks5() {
    with_network_fixture(|backend, workspace, fixture| {
        check_denied_proxy_route(backend, workspace, fixture, "socks5-denied");
    });
}

#[test]
fn direct_internet_capability_matches_network_policy() {
    with_network_fixture(|backend, workspace, fixture| {
        for (policy, mode) in [
            (NetworkPolicy::disabled(), "internet-client-absent"),
            (allowed_loopback_policy(), "internet-client-absent"),
            (NetworkPolicy::unrestricted(), "internet-client-present"),
        ] {
            run_network_probe(
                backend,
                workspace,
                fixture,
                policy,
                mode,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            );
        }
    });
}

#[test]
fn network_modes_support_schannel_client_credentials() {
    with_network_fixture(|backend, workspace, fixture| {
        for policy in [NetworkPolicy::unrestricted(), allowed_loopback_policy()] {
            run_network_probe(
                backend,
                workspace,
                fixture,
                policy,
                "schannel",
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            );
        }
    });
}

#[test]
fn direct_commands_can_start_concurrently() {
    check_concurrent_native_commands(NetworkPolicy::unrestricted());
}

#[test]
fn proxy_commands_share_the_receiver_profile_during_concurrent_launches() {
    check_concurrent_native_commands(allowed_loopback_policy());
}

#[test]
fn twenty_direct_file_policies_remain_distinct() {
    package_reads::check_twenty_readers(NetworkPolicy::unrestricted());
}

#[test]
fn twenty_proxy_file_policies_remain_distinct() {
    package_reads::check_twenty_readers(allowed_loopback_policy());
}

#[test]
fn direct_directory_listing_tracks_grants_with_an_open_reader() {
    check_directory_listing(NetworkPolicy::unrestricted());
}

#[test]
fn proxy_directory_listing_tracks_grants_with_an_open_reader() {
    check_directory_listing(allowed_loopback_policy());
}

#[test]
fn direct_session_allows_cleanup_and_reuse_of_an_independent_project() {
    maintenance::check_session_cleanup(NetworkPolicy::unrestricted());
}

#[test]
fn direct_independent_read_trees_preserve_live_commands() {
    package_reads::check_read_trees(NetworkPolicy::unrestricted());
}

#[test]
fn proxy_independent_read_trees_preserve_live_commands() {
    package_reads::check_read_trees(allowed_loopback_policy());
}

#[test]
fn direct_file_grants_preserve_read_isolation_and_cleanup() {
    check_read_file_root_and_cleanup(NetworkPolicy::unrestricted());
}

#[test]
fn proxy_file_grants_preserve_read_isolation_and_cleanup() {
    check_read_file_root_and_cleanup(allowed_loopback_policy());
}

#[test]
fn concurrent_unrestricted_network_commands_read_only_their_approved_resources() {
    with_test_backend(END_TO_END_PROBE_TIMEOUT, |backend, directory| {
        package_reads::check_reader_lifetimes(backend, directory, NetworkPolicy::unrestricted());
    });
}

#[test]
fn concurrent_proxy_commands_read_only_their_approved_resources() {
    with_test_backend(END_TO_END_PROBE_TIMEOUT, |backend, directory| {
        package_reads::check_reader_lifetimes(backend, directory, super::allowed_loopback_policy());
    });
}

#[test]
fn proxy_routes_remain_scoped_across_parallel_backends_and_release_ingress() {
    with_network_fixture(|backend, workspace, access_fixture| {
        check_allowed_http_route(
            backend,
            workspace,
            access_fixture,
            NetworkPolicy::unrestricted(),
            "direct-http",
            Ipv4Addr::LOCALHOST,
        );
        check_allowed_http_route(
            backend,
            workspace,
            access_fixture,
            allowed_loopback_policy(),
            "http-proxy",
            Ipv4Addr::LOCALHOST,
        );
        check_allowed_http_route(
            backend,
            workspace,
            access_fixture,
            allowed_loopback_policy(),
            "socks5",
            Ipv4Addr::LOCALHOST,
        );

        for mode in ["http-proxy-denied", "socks5-denied"] {
            check_denied_proxy_route(backend, workspace, access_fixture, mode);
        }

        let bypass_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("routed direct-bypass target listener");
        let bypass_address = bypass_target
            .local_addr()
            .expect("routed direct-bypass target address");
        let allowed_network = NetworkPolicy::enabled()
            .with_domain_mode(DomainMode::Restricted)
            .with_unix_socket_mode(UnixSocketMode::Enabled)
            .with_domain("127.0.0.1", DomainAccess::Allow)
            .expect("routed direct-bypass policy");
        run_network_probe(
            backend,
            workspace,
            access_fixture,
            allowed_network,
            "direct-denied",
            bypass_address,
        );
        assert_no_connection(&bypass_target, "proxy-routed Windows sandbox direct bypass");

        // Keep both managed workspaces available through setup.uninstall().
        let parallel_workspace = workspace.with_file_name("parallel-workspace");
        fs::create_dir(&parallel_workspace).expect("parallel sandbox workspace");
        let parallel_fixture = parallel_workspace.join("cageforge-windows-access-fixture.exe");
        fs::copy(access_fixture, &parallel_fixture)
            .expect("copy parallel network fixture into its writable workspace");
        let parallel_backend = WindowsBackend::new(
            WindowsBackendConfig::new()
                .with_backend(cageforge_policy::WindowsBackendMode::Acl)
                .with_setup(backend.config().setup().clone())
                .with_default_timeout(END_TO_END_PROBE_TIMEOUT)
                .expect("bounded parallel probe timeout"),
        )
        .expect("second backend from the same verified setup");
        let (parallel_fixture_complete, parallel_fixture_finished) = mpsc::channel();
        let (first_parallel_target, first_parallel_server) = start_counting_http_server(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            parallel_fixture_finished,
        );
        let first_parallel_policy = NetworkPolicy::enabled()
            .with_domain_mode(DomainMode::Restricted)
            .with_unix_socket_mode(UnixSocketMode::Enabled)
            .with_domain("127.0.0.1", DomainAccess::Allow)
            .expect("first parallel loopback policy");
        let second_parallel_policy = NetworkPolicy::enabled()
            .with_domain_mode(DomainMode::Restricted)
            .with_unix_socket_mode(UnixSocketMode::Enabled);
        let mut first_parallel_child = spawn_network_probe(
            backend,
            workspace,
            access_fixture,
            first_parallel_policy,
            "http-proxy",
            first_parallel_target,
        );
        let mut second_parallel_child = spawn_network_probe(
            &parallel_backend,
            &parallel_workspace,
            &parallel_fixture,
            second_parallel_policy,
            "http-proxy-denied",
            first_parallel_target,
        );
        assert_ne!(
            first_parallel_child.id(),
            second_parallel_child.id(),
            "parallel backends must own distinct Windows command processes"
        );
        let first_parallel_result =
            probe_result(&mut first_parallel_child, "parallel first HTTP proxy");
        let second_parallel_result =
            probe_result(&mut second_parallel_child, "parallel second HTTP proxy");
        drop(parallel_fixture_complete);
        let first_parallel_server_result = first_parallel_server
            .join()
            .map_err(|_| "first parallel HTTP fixture thread panicked".to_string())
            .and_then(|result| result.map_err(|error| error.to_string()));
        assert!(
            first_parallel_result.is_ok()
                && second_parallel_result.is_ok()
                && first_parallel_server_result == Ok(1),
            "parallel proxy route results: first child={first_parallel_result:?}; second child={second_parallel_result:?}; permitted target {first_parallel_target} connections={first_parallel_server_result:?}"
        );
        drop(first_parallel_child);
        drop(second_parallel_child);
        drop(parallel_backend);

        for port in backend.setup().expect("ACL setup").proxy_ports() {
            let listener =
                TcpListener::bind((Ipv4Addr::LOCALHOST, *port)).unwrap_or_else(|error| {
                    panic!("last routed child did not release Windows ingress port {port}: {error}")
                });
            drop(listener);
        }
    });
}
