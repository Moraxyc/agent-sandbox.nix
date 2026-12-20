from pathlib import Path
from typing import Sequence

from harness.builders import make_host_linux, make_session, make_spec_linux
import dataclasses

from launcher.lib.build_spec import AllowedSshHost, ProxySpec, PublishedPort
from launcher.lib.git_state import GitState
from launcher.lib.launch_config.linux.compute import compute_launch_config


def _contains_run(args: Sequence[str], run: Sequence[str]) -> bool:
    return any(list(args[i : i + len(run)]) == list(run) for i in range(len(args)))


def test_the_hostname_is_neutralised() -> None:
    config = compute_launch_config(make_spec_linux(), make_host_linux(), make_session())

    assert _contains_run(config.bwrap_args, ["--hostname", "sandbox"])


def test_host_fingerprints_in_proc_are_masked() -> None:
    spec = make_spec_linux()

    config = compute_launch_config(spec, make_host_linux(), make_session())

    empty = str(spec.empty_file)
    assert _contains_run(config.bwrap_args, ["--ro-bind", empty, "/proc/cmdline"])
    assert _contains_run(
        config.bwrap_args, ["--ro-bind", empty, "/proc/sys/kernel/random/boot_id"]
    )


def test_passwd_is_a_single_fabricated_user() -> None:
    host = make_host_linux()

    config = compute_launch_config(make_spec_linux(), host, make_session())

    assert config.passwd == f"user:x:{host.uid}:{host.gid}:sandbox user:{host.real_home}:/bin/sh\n"


CLOSURE = (Path("/nix/store/aaa-coreutils"), Path("/nix/store/bbb-bash"))


def test_allow_nix_binds_the_whole_store_and_nix_var() -> None:
    host = make_host_linux(nix_daemon_socket=Path("/nix/var/nix/daemon-socket/socket"))

    args = compute_launch_config(make_spec_linux(allow_nix=True), host, make_session()).bwrap_args

    assert _contains_run(args, ["--ro-bind", "/nix/store", "/nix/store"])
    assert _contains_run(args, ["--ro-bind-try", "/nix/var", "/nix/var"])
    assert not _contains_run(args, ["--tmpfs", "/nix/store"])


def test_a_daemon_socket_outside_nix_var_is_bound_alone() -> None:
    socket = Path("/tmp/relay/socket")
    host = make_host_linux(nix_daemon_socket=socket)

    args = compute_launch_config(make_spec_linux(allow_nix=True), host, make_session()).bwrap_args

    assert _contains_run(args, ["--ro-bind", str(socket), str(socket)])
    assert str(socket.parent) not in args


def test_without_allow_nix_only_the_closure_is_bound() -> None:
    host = make_host_linux(closure_paths=CLOSURE)

    args = compute_launch_config(make_spec_linux(), host, make_session()).bwrap_args

    assert _contains_run(args, ["--tmpfs", "/nix/store"])
    for store_path in CLOSURE:
        assert _contains_run(args, ["--ro-bind", str(store_path), str(store_path)])
    assert "/nix/var" not in args


def _env(config_argv: Sequence[str]) -> dict[str, str]:
    return dict(arg.split("=", 1) for arg in config_argv if "=" in arg and not arg.startswith("-"))


def test_the_proxy_is_reached_through_the_pasta_gateway() -> None:
    config = compute_launch_config(make_spec_linux(), make_host_linux(), make_session(proxy_port=12345))

    env = _env(config.argv_before_env)
    assert env["HTTP_PROXY"] == env["HTTPS_PROXY"] == "http://10.0.2.2:12345"


def test_java_is_pointed_at_the_proxy_and_the_truststore() -> None:
    truststore = Path("/sessions/20260101-000000-1-sandboxed-agent/java-truststore.p12")

    config = compute_launch_config(
        make_spec_linux(),
        make_host_linux(),
        make_session(proxy_port=12345, java_truststore=truststore),
    )

    assert dict(entry.split("=", 1) for entry in config.append_env) == {
        "MAVEN_ARGS": "-Daether.connector.http.useSystemProperties=true "
        "-Daether.transport.apache.useSystemProperties=true",
        "JAVA_TOOL_OPTIONS": '-Djavax.net.ssl.trustStore="/tmp/sandbox-java-truststore.p12" '
        "-Djavax.net.ssl.trustStoreType=PKCS12 "
        "-Djavax.net.ssl.trustStorePassword=changeit "
        "-Dhttp.proxyHost=10.0.2.2 -Dhttp.proxyPort=12345 "
        "-Dhttps.proxyHost=10.0.2.2 -Dhttps.proxyPort=12345",
    }
    assert _contains_run(
        config.bwrap_args,
        ["--ro-bind", str(truststore), "/tmp/sandbox-java-truststore.p12"],
    )


def test_java_is_left_alone_without_a_truststore() -> None:
    config = compute_launch_config(make_spec_linux(), make_host_linux(), make_session(proxy_port=12345))

    assert config.append_env == ()
    assert "/tmp/sandbox-java-truststore.p12" not in config.bwrap_args


def test_no_proxy_is_set_only_when_a_host_port_is_open() -> None:
    closed = compute_launch_config(make_spec_linux(), make_host_linux(), make_session(proxy_port=1))
    opened = compute_launch_config(
        make_spec_linux(allowed_host_ports=(3000,)), make_host_linux(), make_session(proxy_port=1)
    )

    assert "NO_PROXY" not in _env(closed.argv_before_env)
    assert "NO_PROXY" in _env(opened.argv_before_env)


def test_published_ports_become_pasta_forwards() -> None:
    spec = make_spec_linux(
        published_ports=(
            PublishedPort(port=3000, bind_addr="127.0.0.1"),
            PublishedPort(port=4000, bind_addr="0.0.0.0"),
        )
    )

    argv = compute_launch_config(spec, make_host_linux(), make_session()).argv_before_env

    assert _contains_run(argv, ["-t", "127.0.0.1/3000", "-t", "0.0.0.0/4000"])
    assert not _contains_run(argv, ["-t", "none"])


def test_restricted_mode_leaves_dns_to_the_proxy() -> None:
    spec = make_spec_linux()
    restricted = compute_launch_config(spec, make_host_linux(), make_session(proxy_port=1))
    open_mode = compute_launch_config(spec, make_host_linux(), make_session())

    assert _contains_run(
        restricted.bwrap_args, ["--ro-bind", str(spec.empty_file), "/etc/resolv.conf"]
    )
    assert _contains_run(open_mode.bwrap_args, ["--ro-bind", "/etc/resolv.conf", "/etc/resolv.conf"])
    assert "--dns-forward" not in open_mode.argv_before_env
    assert open_mode.resolv_conf is None


def test_open_mode_uses_usable_systemd_resolv_conf_when_present() -> None:
    systemd_resolv = Path("/run/systemd/resolve/resolv.conf")
    host = make_host_linux(
        resolv_conf_names_loopback=True,
        resolv_conf_lines=("nameserver 127.0.0.53",),
        systemd_resolv_conf=systemd_resolv,
    )

    config = compute_launch_config(make_spec_linux(), host, make_session())

    assert _contains_run(config.bwrap_args, ["--ro-bind", str(systemd_resolv), "/etc/resolv.conf"])
    assert "--dns-forward" not in config.argv_before_env
    assert config.resolv_conf is None


def test_open_mode_forwards_loopback_dns_via_pasta_when_systemd_resolv_is_unusable() -> None:
    session = make_session()
    host = make_host_linux(
        resolv_conf_names_loopback=True,
        resolv_conf_lines=(
            "# stub resolv.conf",
            "nameserver 127.0.0.53",
            "nameserver 8.8.8.8",
            "options edns0 trust-ad",
            "search s.mxme.link internal",
        ),
        systemd_resolv_conf=None,
    )

    config = compute_launch_config(make_spec_linux(), host, session)

    assert _contains_run(
        config.bwrap_args,
        ["--ro-bind", str(session.session_dir / "resolv.conf"), "/etc/resolv.conf"],
    )
    assert _contains_run(
        config.argv_before_env,
        ["--dns-forward", "10.0.2.3", "--dns-host", "127.0.0.53"],
    )
    assert config.resolv_conf is not None
    assert "nameserver 10.0.2.3" in config.resolv_conf
    assert "nameserver 8.8.8.8" in config.resolv_conf
    assert "127.0.0.53" not in config.resolv_conf
    assert "options edns0 trust-ad" in config.resolv_conf
    assert "search s.mxme.link internal" in config.resolv_conf


def test_restricted_mode_ignores_loopback_dns_forwarding() -> None:
    spec = make_spec_linux()
    host = make_host_linux(
        resolv_conf_names_loopback=True,
        resolv_conf_lines=("nameserver 127.0.0.53",),
        systemd_resolv_conf=None,
    )

    config = compute_launch_config(spec, host, make_session(proxy_port=1))

    assert _contains_run(
        config.bwrap_args, ["--ro-bind", str(spec.empty_file), "/etc/resolv.conf"]
    )
    assert "--dns-forward" not in config.argv_before_env
    assert config.resolv_conf is None


def test_the_unix_socket_filter_is_loaded_only_when_sockets_are_off() -> None:
    off = compute_launch_config(make_spec_linux(), make_host_linux(), make_session())
    on = compute_launch_config(make_spec_linux(allow_nix=True), make_host_linux(), make_session())

    assert "--seccomp" in off.bwrap_args
    assert off.seccomp_program is not None
    assert "--seccomp" not in on.bwrap_args
    assert on.seccomp_program is None


def test_ipv6_is_disabled_on_the_interface_pasta_names() -> None:
    config = compute_launch_config(make_spec_linux(), make_host_linux(), make_session())

    assert _contains_run(config.argv_before_env, ["-I", "eth0"])
    assert config.network.sysctls["/proc/sys/net/ipv6/conf/eth0/disable_ipv6"] == "1"


def test_ipv6_is_left_alone_on_a_host_without_it() -> None:
    host = make_host_linux(ipv6_available=False)

    config = compute_launch_config(make_spec_linux(), host, make_session())

    assert not any("ipv6" in path for path in config.network.sysctls)


def test_git_enabled_is_set_only_when_git_is_usable() -> None:
    workspace = Path("/home/someone/project")
    git = GitState(
        common_dir=workspace / ".git",
        repo_root=workspace,
        work_tree_root=workspace,
        protected_dirs=(),
        protected_files={},
        readonly_dirs=(),
    )

    with_git = compute_launch_config(
        make_spec_linux(), make_host_linux(git=git), make_session()
    ).argv_before_env
    without_git = compute_launch_config(
        make_spec_linux(), make_host_linux(), make_session()
    ).argv_before_env

    assert "AGENT_SANDBOX_GIT_ENABLED=1" in with_git
    assert not any(arg.startswith("AGENT_SANDBOX_GIT_ENABLED=") for arg in without_git)


def test_gpu_binds_are_injected_after_dev_when_enabled() -> None:
    dri = Path("/dev/dri")
    driver = Path("/run/opengl-driver")
    host = make_host_linux(gpu_dev_paths=(dri,), gpu_ro_paths=(driver,))

    enabled = compute_launch_config(
        make_spec_linux(allow_gpu=True), host, make_session()
    ).bwrap_args
    disabled = compute_launch_config(
        make_spec_linux(allow_gpu=False), host, make_session()
    ).bwrap_args

    assert _contains_run(
        enabled,
        ["--dev", "/dev", "--dev-bind", str(dri), str(dri), "--ro-bind", str(driver), str(driver)],
    )
    assert "--dev-bind" not in disabled
    assert str(driver) not in disabled


def test_ssh_agent_binds_single_socket_and_sets_env() -> None:
    sock = Path("/run/user/1000/ssh-agent.sock")
    spec = make_spec_linux(allow_ssh_agent=True)
    host = make_host_linux(ssh_agent_socket=sock, ssh_agent_raw=str(sock))

    config = compute_launch_config(spec, host, make_session())

    assert _contains_run(
        config.bwrap_args, ["--ro-bind", str(sock), "/tmp/sandbox-ssh-agent.sock"]
    )
    assert str(sock.parent) not in config.bwrap_args
    assert _env(config.argv_before_env)["SSH_AUTH_SOCK"] == "/tmp/sandbox-ssh-agent.sock"
    assert config.warnings == ()


def test_missing_ssh_agent_warns_and_skips_forwarding() -> None:
    spec = make_spec_linux(allow_ssh_agent=True)
    host = make_host_linux(ssh_agent_socket=None, ssh_agent_raw=None)

    config = compute_launch_config(spec, host, make_session())

    assert "SSH_AUTH_SOCK" not in _env(config.argv_before_env)
    assert any("SSH_AUTH_SOCK is not set" in w for w in config.warnings)


def test_ssh_tunnel_generates_proxy_command_config_and_opens_nft_port() -> None:
    host_cfg = Path("/home/someone/.ssh/config")
    known_hosts = Path("/home/someone/.ssh/known_hosts")
    proxy_spec = ProxySpec(
        binary=Path("/nix/store/proxy/bin/sandbox-proxy"),
        allowlist_file=Path("/nix/store/allowlist.json"),
        ssh_allowlist_file=Path("/nix/store/ssh-allowlist.json"),
        ssh_connect_binary=Path("/nix/store/proxy/bin/sandbox-ssh-connect"),
        redirects={},
    )
    spec = dataclasses.replace(
        make_spec_linux(allowed_ssh_hosts=(AllowedSshHost(host="github.com", port=22),)),
        proxy=proxy_spec,
    )
    host = make_host_linux(ssh_config=host_cfg, ssh_known_hosts=known_hosts)
    session = make_session(proxy_port=12345, ssh_proxy_port=23456)

    config = compute_launch_config(spec, host, session)

    assert config.ssh_config is not None
    assert 'Include "/tmp/sandbox-host-ssh-config"' in config.ssh_config
    assert "ProxyCommand /nix/store/proxy/bin/sandbox-ssh-connect 10.0.2.2:23456 %h %p" in config.ssh_config
    assert _contains_run(
        config.bwrap_args, ["--ro-bind", str(host_cfg), "/tmp/sandbox-host-ssh-config"]
    )
    assert _contains_run(
        config.bwrap_args,
        ["--ro-bind", str(session.session_dir / "ssh-config"), "/home/someone/.ssh/config"],
    )
    assert _contains_run(
        config.bwrap_args, ["--ro-bind", str(known_hosts), "/home/someone/.ssh/known_hosts"]
    )
    assert (
        "add rule ip sandbox_filter output ip daddr 10.0.2.2 tcp dport 23456 accept"
        in config.network.rules
    )


def test_allow_ssh_stages_store_config_and_includes_with_control_path() -> None:
    store_cfg = Path("/nix/store/aaa-ssh-config")
    store_rex = Path("/nix/store/bbb-rex/50-rex.conf")
    spec = make_spec_linux(allow_ssh=True, allow_unix_sockets=True)
    host = make_host_linux(
        ssh_config=store_cfg,
        ssh_config_text=(
            f"Include ~/.ssh/extra_config {store_rex}\n"
            "Host *\n"
            "    ControlMaster auto\n"
            "    ControlPath ~/.ssh/master-%r@%n:%p\n"
        ),
        ssh_store_includes=((store_rex, 'Match exec "true"\n    SetEnv TERM=xterm-256color\n'),),
    )
    session = make_session()

    config = compute_launch_config(spec, host, session)

    assert config.ssh_config is not None
    assert "Include ~/.ssh/extra_config /tmp/sandbox-ssh-include-0" in config.ssh_config
    assert "    ControlPath /tmp/sandbox-ssh-cm-%C" in config.ssh_config
    assert dict(config.ssh_staged_files) == {
        "ssh-include-0": 'Match exec "true"\n    SetEnv TERM=xterm-256color\n'
    }
    assert _contains_run(
        config.bwrap_args,
        ["--ro-bind", str(session.session_dir / "ssh-config"), "/home/someone/.ssh/config"],
    )
    assert _contains_run(
        config.bwrap_args,
        ["--ro-bind", str(session.session_dir / "ssh-include-0"), "/tmp/sandbox-ssh-include-0"],
    )
    assert str(store_cfg) not in config.bwrap_args
    assert str(store_rex) not in config.bwrap_args


def test_ssh_tunnel_stages_host_config_instead_of_binding_store_path() -> None:
    store_cfg = Path("/nix/store/aaa-ssh-config")
    proxy_spec = ProxySpec(
        binary=Path("/nix/store/proxy/bin/sandbox-proxy"),
        allowlist_file=Path("/nix/store/allowlist.json"),
        ssh_allowlist_file=Path("/nix/store/ssh-allowlist.json"),
        ssh_connect_binary=Path("/nix/store/proxy/bin/sandbox-ssh-connect"),
        redirects={},
    )
    spec = dataclasses.replace(
        make_spec_linux(
            allow_unix_sockets=True,
            allowed_ssh_hosts=(AllowedSshHost(host="github.com", port=22),),
        ),
        proxy=proxy_spec,
    )
    host = make_host_linux(
        ssh_config=store_cfg,
        ssh_config_text="Host demo\n    User alice\n",
    )
    session = make_session(proxy_port=12345, ssh_proxy_port=23456)

    config = compute_launch_config(spec, host, session)

    assert config.ssh_config is not None
    assert 'Include "/tmp/sandbox-host-ssh-config"' in config.ssh_config
    assert "    ControlPath /tmp/sandbox-ssh-cm-%C" in config.ssh_config
    assert dict(config.ssh_staged_files)["ssh-host-config"] == "Host demo\n    User alice\n"
    assert _contains_run(
        config.bwrap_args,
        ["--ro-bind", str(session.session_dir / "ssh-host-config"), "/tmp/sandbox-host-ssh-config"],
    )
    assert str(store_cfg) not in config.bwrap_args


def test_locale_archive_is_passed_and_bound_only_when_needed() -> None:
    archive = Path("/nix/store/ccc-glibc-locales/lib/locale/locale-archive")

    without = compute_launch_config(make_spec_linux(), make_host_linux(), make_session())
    assert "LOCALE_ARCHIVE" not in _env(without.argv_before_env)
    assert str(archive) not in without.bwrap_args

    unbound = compute_launch_config(
        make_spec_linux(allow_nix=False),
        make_host_linux(closure_paths=CLOSURE, locale_archive=archive),
        make_session(),
    )
    assert _env(unbound.argv_before_env)["LOCALE_ARCHIVE"] == str(archive)
    assert _contains_run(unbound.bwrap_args, ["--ro-bind", str(archive), str(archive)])

    in_closure = compute_launch_config(
        make_spec_linux(allow_nix=False),
        make_host_linux(closure_paths=(archive.parents[2],), locale_archive=archive),
        make_session(),
    )
    assert _env(in_closure.argv_before_env)["LOCALE_ARCHIVE"] == str(archive)
    assert not _contains_run(in_closure.bwrap_args, ["--ro-bind", str(archive), str(archive)])

    with_nix = compute_launch_config(
        make_spec_linux(allow_nix=True),
        make_host_linux(locale_archive=archive),
        make_session(),
    )
    assert _env(with_nix.argv_before_env)["LOCALE_ARCHIVE"] == str(archive)
    assert not _contains_run(with_nix.bwrap_args, ["--ro-bind", str(archive), str(archive)])
