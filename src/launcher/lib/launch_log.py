"""Appends to launch.log. Best effort throughout, unlike every other write in
the launcher: failing to log must never be why a sandbox does not start."""

import traceback
from datetime import datetime
from pathlib import Path
from typing import Sequence

from launcher.lib.build_spec import (
    CredentialHostSpec,
    SandboxBuildSpecDarwin,
    SandboxBuildSpecLinux,
)
from launcher.lib.host_state import DeclaredDir, DeclaredPath, HostState
from launcher.lib.session_state import SessionState, SessionStateDarwin

_TIMESTAMP = "%Y-%m-%dT%H:%M:%S"
_NONE = "(none)"
_LABEL_WIDTH = 18


def _append(log_file: Path, lines: Sequence[str]) -> None:
    # backslashreplace because a path read from the host can hold bytes that
    # are not valid UTF-8, and a log is not worth a UnicodeEncodeError.
    try:
        with log_file.open("a", encoding="utf-8", errors="backslashreplace") as log:
            log.write("".join(f"{line}\n" for line in lines))
    except OSError:
        pass


def _heading(now: datetime | None, title: str) -> str:
    if now is None:
        return f"=== {title} ==="
    return f"=== {now.strftime(_TIMESTAMP)} {title} ==="


def _field(label: str, value: str) -> str:
    return f"{label + ':':<{_LABEL_WIDTH}} {value}".rstrip()


def _list_field(label: str, values: Sequence[str]) -> str:
    return _field(label, ", ".join(values) if values else _NONE)


def _get_declared_label(declared: DeclaredPath) -> str:
    if isinstance(declared, DeclaredDir):
        return f"{declared.mode}Dir"
    return f"{declared.mode}File"


def _get_credential_host_label(host: str, entry: CredentialHostSpec) -> str:
    if entry.scheme == "header":
        return f"{host} (header {entry.header})"
    return f"{host} ({entry.scheme})"


def write_launch_request(
    log_file: Path,
    session_dir: Path,
    spec_path: Path,
    spec: SandboxBuildSpecLinux | SandboxBuildSpecDarwin,
    cwd: Path,
    now: datetime,
) -> None:
    """Written before the host is read, so it survives everything after it."""
    if spec.allowed_host_ports is None:
        host_ports = "all host-local TCP ports"
    elif spec.allowed_host_ports:
        host_ports = ", ".join(str(port) for port in spec.allowed_host_ports)
    else:
        host_ports = _NONE

    if spec.published_ports:
        published_ports = ", ".join(
            f"{forward.bind_addr}/{forward.port}" for forward in spec.published_ports
        )
    else:
        published_ports = _NONE

    if spec.allowed_ssh_hosts:
        ssh_hosts = ", ".join(
            f"[{entry.host}]:{entry.port}"
            if ":" in entry.host
            else f"{entry.host}:{entry.port}"
            for entry in spec.allowed_ssh_hosts
        )
    else:
        ssh_hosts = _NONE

    if spec.proxy is None:
        network = "unrestricted"
    else:
        network = f"restricted (allowlist {spec.proxy.allowlist_file})"

    credentials = [
        f"  {name} -> "
        + ", ".join(
            _get_credential_host_label(host, entry)
            for host, entries in credential.hosts.items()
            for entry in entries
        )
        for name, credential in spec.injected_credentials.items()
    ]

    _append(
        log_file,
        [
            _heading(now, f"{spec.out_name} launch requested"),
            _field("spec", str(spec_path)),
            _field("session", str(session_dir)),
            _field("launch directory", str(cwd)),
            _field("version", spec.version),
            _field("platform", spec.platform),
            _field("network", network),
            _field("allowNix", str(spec.allow_nix).lower()),
            _field("allowGpu", str(spec.allow_gpu).lower()),
            _field("allowSsh", str(spec.allow_ssh).lower()),
            _field("allowSshAgent", str(spec.allow_ssh_agent).lower()),
            _field("allowedSshHosts", ssh_hosts),
            _field("scanInnerSymlinks", str(spec.scan_inner_symlinks).lower()),
            _field("allowUnixSockets", str(spec.allow_unix_sockets).lower()),
            _list_field("allowHeadlessBrowsers", spec.allow_headless_browsers),
            _field("javaProxyIntegration", str(spec.java_proxy_integration).lower()),
            _field("allowedHostPorts", host_ports),
            _field("publishedPorts", published_ports),
            # Keys only. The values must never land here: keeping them out is
            # what makes a session directory safe to attach to an issue.
            _list_field("env keys", spec.env_keys),
            _list_field("rwDirs", spec.rw_dirs),
            _list_field("rwFiles", spec.rw_files),
            _list_field("roDirs", spec.ro_dirs),
            _list_field("roFiles", spec.ro_files),
            _list_field("optionalRwDirs", spec.optional_rw_dirs),
            _list_field("optionalRwFiles", spec.optional_rw_files),
            _list_field("optionalRoDirs", spec.optional_ro_dirs),
            _list_field("optionalRoFiles", spec.optional_ro_files),
            _list_field("maskedDirs", spec.masked_dirs),
            _list_field("maskedFiles", spec.masked_files),
            _list_field("symlinkScanExcludes", spec.symlink_scan_excludes),
            _field("injectedCredentials", "" if credentials else _NONE),
            *credentials,
            "",
        ],
    )


def write_launch_refusals(log_file: Path, refusals: Sequence[str]) -> None:
    _append(
        log_file,
        [_heading(None, "launch refused")]
        + [f"  {refusal}" for refusal in refusals]
        + [""],
    )


def write_launch_outcome(
    log_file: Path,
    host: HostState,
    session: SessionState,
    warnings: Sequence[str],
) -> None:
    lines = [
        _heading(None, "launch prepared"),
        _field("workspace", str(host.workspace_dir)),
        _field("home", str(host.real_home)),
        _field("uid/gid", f"{host.uid}/{host.gid}"),
    ]

    if host.git_masked:
        lines.append(_field("git repository", "(masked)"))
    elif host.git is None:
        lines.append(_field("git repository", _NONE))
    else:
        lines.append(
            _field(
                "git repository",
                f"{host.git.repo_root} (git dir {host.git.common_dir})",
            )
        )

    if host.nix_daemon_socket is not None:
        if host.nix_user_is_trusted is None:
            trusted = "unknown"
        else:
            trusted = "yes" if host.nix_user_is_trusted else "no"
        lines.append(
            _field(
                "host nix daemon",
                f"{host.nix_daemon_socket} "
                f"(sandbox = {host.nix_sandbox_setting or 'unreadable'}, "
                f"trusted user: {trusted})",
            )
        )

    if session.proxy is None:
        lines.append(_field("proxy", _NONE))
    elif session.proxy.ssh_port is not None:
        lines.append(
            _field(
                "proxy",
                f"port {session.proxy.port}, ssh port {session.proxy.ssh_port} "
                f"(pid {session.proxy.pid})",
            )
        )
    else:
        lines.append(
            _field("proxy", f"port {session.proxy.port} (pid {session.proxy.pid})")
        )

    if host.ssh_agent_socket is not None:
        lines.append(_field("ssh agent socket", str(host.ssh_agent_socket)))

    if isinstance(session, SessionStateDarwin):
        lines.append(_field("sandbox home", str(session.sandbox_home)))
        lines.append(_field("sandbox tmpdir", str(session.sandbox_tmpdir)))

    lines.append(_field("declared paths", _NONE if not host.declared else ""))
    for declared in host.declared:
        lines.append(
            f"  {_get_declared_label(declared):<7}"
            f"{declared.unexpanded_path} -> {declared.expanded_path}"
        )

    if warnings:
        lines.append(_field("warnings", ""))
        lines += [f"  {warning}" for warning in warnings]

    _append(log_file, lines + [""])


def write_launch_crash(log_file: Path, error: BaseException) -> None:
    # format_exception renders source lines and exception reprs, not local
    # variables, so nothing secret lands here.
    lines = "".join(traceback.format_exception(error)).splitlines()
    _append(log_file, [_heading(None, "launch failed unexpectedly")] + lines + [""])


def write_sandbox_exit(log_file: Path, exit_status: int, now: datetime) -> None:
    _append(log_file, [_heading(now, f"sandbox exited with status {exit_status}"), ""])
