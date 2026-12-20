from pathlib import Path
from typing import Literal, Mapping

from launcher.lib.build_spec import (
    AllowedSshHost,
    DependenciesDarwin,
    DependenciesLinux,
    InjectedCredentialSpec,
    PublishedPort,
    SandboxBuildSpecDarwin,
    SandboxBuildSpecLinux,
)
from launcher.lib.git_state import GitState
from launcher.lib.host_state import DeclaredPath, HostStateDarwin, HostStateLinux, MaskedPath
from launcher.lib.session_state import ProxyState, SessionState, SessionStateDarwin
from launcher.lib.symlinks import ResolvedPath

_HOME = Path("/home/someone")
_SESSION_DIR = Path("/sessions/20260101-000000-1-sandboxed-agent")


def make_spec_linux(
    *,
    allow_nix: bool = False,
    allow_gpu: bool = False,
    allow_ssh: bool = False,
    allow_ssh_agent: bool = False,
    allowed_ssh_hosts: tuple[AllowedSshHost, ...] = (),
    allow_unix_sockets: bool | None = None,
    allowed_host_ports: tuple[int, ...] | None = (),
    published_ports: tuple[PublishedPort, ...] = (),
    symlink_scan_excludes: tuple[str, ...] = (),
    openssl: Path | None = None,
) -> SandboxBuildSpecLinux:
    return SandboxBuildSpecLinux(
        version="0.0.0",
        platform="linux",
        out_name="sandboxed-agent",
        sandbox_path="/bin",
        pkg_config_path="",
        allow_nix=allow_nix,
        allow_unix_sockets=(
            allow_nix or allow_ssh_agent
            if allow_unix_sockets is None
            else allow_unix_sockets
        ),
        allow_headless_browsers=(),
        allow_gpu=allow_gpu,
        allow_ssh=allow_ssh,
        allow_ssh_agent=allow_ssh_agent,
        allowed_ssh_hosts=allowed_ssh_hosts,
        scan_inner_symlinks=True,
        java_proxy_integration=False,
        rw_dirs=(),
        rw_files=(),
        ro_dirs=(),
        ro_files=(),
        optional_rw_dirs=(),
        optional_rw_files=(),
        optional_ro_dirs=(),
        optional_ro_files=(),
        masked_dirs=(),
        masked_files=(),
        symlink_scan_excludes=symlink_scan_excludes,
        workspace_dir="$PWD",
        env_keys=(),
        allowed_host_ports=allowed_host_ports,
        published_ports=published_ports,
        closure_paths_file=Path("/nix/store/closure"),
        cacert_dir=Path("/nix/store/cacert/etc/ssl/certs"),
        cacert_bundle=Path("/nix/store/cacert/etc/ssl/certs/ca-bundle.crt"),
        cacert_no_trust_rules_bundle=Path(
            "/nix/store/cacert/etc/ssl/certs/ca-no-trust-rules-bundle.crt"
        ),
        shell=Path("/nix/store/bash/bin/bash"),
        pre_entry_script=Path("/nix/store/pre-entry"),
        sandboxed_binary=Path("/nix/store/agent/bin/agent"),
        proxy=None,
        injected_credentials={},
        hosts_file=Path("/nix/store/hosts"),
        empty_file=Path("/nix/store/empty"),
        dependencies=DependenciesLinux(
            git=Path("/nix/store/git/bin/git"),
            bwrap=Path("/nix/store/bwrap/bin/bwrap"),
            pasta=Path("/nix/store/passt/bin/pasta"),
            nft=Path("/nix/store/nftables/bin/nft"),
            env=Path("/nix/store/coreutils/bin/env"),
            python=Path("/nix/store/python3/bin/python3"),
            nix=Path("/nix/store/nix/bin/nix") if allow_nix else None,
            certutil=None,
            openssl=openssl,
        ),
    )


def make_spec_darwin(
    *,
    allow_nix: bool = False,
    allow_unix_sockets: bool = False,
    allow_ssh: bool = False,
    allow_ssh_agent: bool = False,
    allowed_ssh_hosts: tuple[AllowedSshHost, ...] = (),
    env_keys: tuple[str, ...] = (),
    symlink_scan_excludes: tuple[str, ...] = (),
    injected_credentials: Mapping[str, InjectedCredentialSpec] | None = None,
    openssl: Path | None = None,
) -> SandboxBuildSpecDarwin:
    return SandboxBuildSpecDarwin(
        version="0.0.0",
        platform="darwin",
        out_name="sandboxed-agent",
        sandbox_path="/bin",
        pkg_config_path="",
        allow_nix=allow_nix,
        allow_unix_sockets=allow_unix_sockets,
        allow_headless_browsers=(),
        allow_gpu=False,
        allow_ssh=allow_ssh,
        allow_ssh_agent=allow_ssh_agent,
        allowed_ssh_hosts=allowed_ssh_hosts,
        scan_inner_symlinks=True,
        java_proxy_integration=False,
        rw_dirs=(),
        rw_files=(),
        ro_dirs=(),
        ro_files=(),
        optional_rw_dirs=(),
        optional_rw_files=(),
        optional_ro_dirs=(),
        optional_ro_files=(),
        masked_dirs=(),
        masked_files=(),
        symlink_scan_excludes=symlink_scan_excludes,
        workspace_dir="$PWD",
        env_keys=env_keys,
        allowed_host_ports=(),
        published_ports=(),
        closure_paths_file=Path("/nix/store/closure"),
        cacert_dir=Path("/nix/store/cacert/etc/ssl/certs"),
        cacert_bundle=Path("/nix/store/cacert/etc/ssl/certs/ca-bundle.crt"),
        cacert_no_trust_rules_bundle=Path(
            "/nix/store/cacert/etc/ssl/certs/ca-no-trust-rules-bundle.crt"
        ),
        shell=Path("/nix/store/bash/bin/bash"),
        pre_entry_script=Path("/nix/store/pre-entry"),
        sandboxed_binary=Path("/nix/store/agent/bin/agent"),
        proxy=None,
        injected_credentials=injected_credentials or {},
        dependencies=DependenciesDarwin(
            git=Path("/nix/store/git/bin/git"),
            python=Path("/nix/store/python3/bin/python3"),
            nix=Path("/nix/store/nix/bin/nix") if allow_nix else None,
            openssl=openssl,
        ),
    )


def make_host_darwin(
    *,
    workspace_dir: Path = _HOME / "project",
    real_home: Path = _HOME,
    has_controlling_terminal: bool = False,
    declared: tuple[DeclaredPath, ...] = (),
    masked: tuple[MaskedPath, ...] = (),
    wrapper_config_files: tuple[Path, ...] = (),
    workspace_inner_symlinks: tuple[ResolvedPath, ...] = (),
    git: GitState | None = None,
    git_masked: bool = False,
    closure_paths: tuple[Path, ...] = (),
    nix_daemon_socket: Path | None = None,
    nix_sandbox_setting: Literal["true", "false", "relaxed"] | None = None,
    nix_user_is_trusted: bool | None = None,
    ssh_agent_socket: Path | None = None,
    ssh_agent_raw: str | None = None,
    ssh_config: Path | None = None,
    ssh_config_text: str | None = None,
    ssh_store_includes: tuple[tuple[Path, str], ...] = (),
    ssh_known_hosts: Path | None = None,
    ssh_warnings: tuple[str, ...] = (),
) -> HostStateDarwin:
    return HostStateDarwin(
        workspace_dir=workspace_dir,
        workspace_dir_exists=True,
        wrapper_config_files=wrapper_config_files,
        workspace_inner_symlinks=workspace_inner_symlinks,
        launch_dir=workspace_dir,
        real_home=real_home,
        uid=501,
        gid=20,
        term="xterm",
        has_controlling_terminal=has_controlling_terminal,
        declared=declared,
        masked=masked,
        git=git,
        git_masked=git_masked,
        closure_paths=closure_paths,
        nix_daemon_socket=nix_daemon_socket,
        nix_sandbox_setting=nix_sandbox_setting,
        nix_user_is_trusted=nix_user_is_trusted,
        ssh_agent_socket=ssh_agent_socket,
        ssh_agent_raw=ssh_agent_raw,
        ssh_config=ssh_config,
        ssh_config_text=ssh_config_text,
        ssh_store_includes=ssh_store_includes,
        ssh_known_hosts=ssh_known_hosts,
        ssh_warnings=ssh_warnings,
        tty=None,
    )


def make_host_linux(
    *,
    declared: tuple[DeclaredPath, ...] = (),
    masked: tuple[MaskedPath, ...] = (),
    wrapper_config_files: tuple[Path, ...] = (),
    workspace_inner_symlinks: tuple[ResolvedPath, ...] = (),
    git: GitState | None = None,
    git_masked: bool = False,
    closure_paths: tuple[Path, ...] = (),
    nix_daemon_socket: Path | None = None,
    machine: str = "x86_64",
    ipv6_available: bool = True,
    no_new_privs: bool = False,
    gpu_dev_paths: tuple[Path, ...] = (),
    gpu_ro_paths: tuple[Path, ...] = (),
    locale_archive: Path | None = None,
    ssh_agent_socket: Path | None = None,
    ssh_agent_raw: str | None = None,
    ssh_config: Path | None = None,
    ssh_config_text: str | None = None,
    ssh_store_includes: tuple[tuple[Path, str], ...] = (),
    ssh_known_hosts: Path | None = None,
    ssh_warnings: tuple[str, ...] = (),
    resolv_conf_names_loopback: bool = False,
    resolv_conf_lines: tuple[str, ...] = (),
    systemd_resolv_conf: Path | None = None,
) -> HostStateLinux:
    return HostStateLinux(
        workspace_dir=_HOME / "project",
        workspace_dir_exists=True,
        wrapper_config_files=wrapper_config_files,
        workspace_inner_symlinks=workspace_inner_symlinks,
        launch_dir=_HOME / "project",
        real_home=_HOME,
        uid=1000,
        gid=100,
        term="xterm",
        has_controlling_terminal=False,
        declared=declared,
        masked=masked,
        git=git,
        git_masked=git_masked,
        closure_paths=closure_paths,
        nix_daemon_socket=nix_daemon_socket,
        nix_sandbox_setting=None,
        nix_user_is_trusted=None,
        ssh_agent_socket=ssh_agent_socket,
        ssh_agent_raw=ssh_agent_raw,
        ssh_config=ssh_config,
        ssh_config_text=ssh_config_text,
        ssh_store_includes=ssh_store_includes,
        ssh_known_hosts=ssh_known_hosts,
        ssh_warnings=ssh_warnings,
        resolv_conf_names_loopback=resolv_conf_names_loopback,
        resolv_conf_lines=resolv_conf_lines,
        systemd_resolv_conf=systemd_resolv_conf,
        machine=machine,
        ipv6_available=ipv6_available,
        no_new_privs=no_new_privs,
        gpu_dev_paths=gpu_dev_paths,
        gpu_ro_paths=gpu_ro_paths,
        locale_archive=locale_archive,
    )


def make_session(
    *,
    proxy_port: int | None = None,
    ssh_proxy_port: int | None = None,
    java_truststore: Path | None = None,
) -> SessionState:
    proxy = (
        None
        if proxy_port is None
        else ProxyState(port=proxy_port, ssh_port=ssh_proxy_port, pid=1)
    )
    return SessionState(
        session_dir=_SESSION_DIR,
        proxy=proxy,
        nss_db=None,
        firefox_policies=None,
        java_truststore=java_truststore,
    )


def make_session_darwin(
    *,
    proxy_port: int | None = None,
    ssh_proxy_port: int | None = None,
    java_truststore: Path | None = None,
    ssh_control_dir: Path | None = None,
) -> SessionStateDarwin:
    proxy = (
        None
        if proxy_port is None
        else ProxyState(port=proxy_port, ssh_port=ssh_proxy_port, pid=1)
    )
    return SessionStateDarwin(
        session_dir=_SESSION_DIR,
        proxy=proxy,
        nss_db=None,
        firefox_policies=None,
        java_truststore=java_truststore,
        sandbox_home=_SESSION_DIR / "home",
        sandbox_tmpdir=_SESSION_DIR / "tmp",
        ssh_control_dir=ssh_control_dir,
    )
