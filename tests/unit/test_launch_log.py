import os
from datetime import datetime
from pathlib import Path

import pytest

from harness.builders import make_host_darwin, make_session_darwin, make_spec_darwin
from launcher.lib.build_spec import AllowedSshHost, CredentialHostSpec, InjectedCredentialSpec
from launcher.lib.host_state import _get_declared_paths
from launcher.lib.launch_config.shared import get_sessions_root_warnings
from launcher.lib.launch_log import (
    write_launch_outcome,
    write_launch_refusals,
    write_launch_request,
)
from launcher.lib.session_state import create_session_dir

NOW = datetime(2026, 1, 1)


def test_the_request_records_the_wrapper_and_the_version(tmp_path: Path) -> None:
    log = tmp_path / "launch.log"

    write_launch_request(log, tmp_path, Path("/spec.json"), make_spec_darwin(), tmp_path, NOW)

    text = log.read_text()
    assert "sandboxed-agent launch requested" in text
    assert "version:           0.0.0" in text
    assert "rwDirs:" in text


def test_the_request_records_symlink_scan_excludes(tmp_path: Path) -> None:
    log = tmp_path / "launch.log"
    spec = make_spec_darwin(
        symlink_scan_excludes=("node_modules", "$HOME/reference/vendor")
    )

    write_launch_request(log, tmp_path, Path("/spec.json"), spec, tmp_path, NOW)

    assert "symlinkScanExcludes: node_modules, $HOME/reference/vendor" in log.read_text()


def test_the_request_records_env_keys(tmp_path: Path) -> None:
    log = tmp_path / "launch.log"
    spec = make_spec_darwin(env_keys=("TEST_VAR",))

    write_launch_request(log, tmp_path, Path("/spec.json"), spec, tmp_path, NOW)

    assert "env keys:          TEST_VAR" in log.read_text()


def test_the_request_records_injected_credentials_without_their_placeholders(
    tmp_path: Path,
) -> None:
    log = tmp_path / "launch.log"
    spec = make_spec_darwin(
        injected_credentials={
            "TEST_TOKEN": InjectedCredentialSpec(
                placeholder="test-placeholder",
                hosts={
                    "a.test": (CredentialHostSpec(scheme="bearer", username=None, header=None),),
                    "b.test": (CredentialHostSpec(scheme="header", username=None, header="X-Test"),),
                },
            )
        }
    )

    write_launch_request(log, tmp_path, Path("/spec.json"), spec, tmp_path, NOW)

    text = log.read_text()
    assert "injectedCredentials:\n  TEST_TOKEN -> a.test (bearer), b.test (header X-Test)\n" in text
    assert "test-placeholder" not in text


def test_the_request_records_ssh_settings(tmp_path: Path) -> None:
    log = tmp_path / "launch.log"
    spec = make_spec_darwin(
        allow_ssh=True,
        allow_ssh_agent=True,
        allow_unix_sockets=True,
        allowed_ssh_hosts=(
            AllowedSshHost(host="github.com", port=22),
            AllowedSshHost(host="2001:db8::1", port=2222),
        ),
    )

    write_launch_request(log, tmp_path, Path("/spec.json"), spec, tmp_path, NOW)

    text = log.read_text()
    assert "allowSsh:          true" in text
    assert "allowSshAgent:     true" in text
    assert "allowedSshHosts:   github.com:22, [2001:db8::1]:2222" in text


def test_the_request_records_no_injected_credentials(tmp_path: Path) -> None:
    log = tmp_path / "launch.log"

    write_launch_request(log, tmp_path, Path("/spec.json"), make_spec_darwin(), tmp_path, NOW)

    assert "injectedCredentials: (none)" in log.read_text()


def test_refusals_are_recorded(tmp_path: Path) -> None:
    log = tmp_path / "launch.log"

    write_launch_refusals(log, ["the reason"])

    assert log.read_text() == "=== launch refused ===\n  the reason\n\n"


def test_the_outcome_records_what_a_declared_path_expanded_to(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home = Path(os.path.realpath(tmp_path))
    monkeypatch.setenv("HOME", str(home))
    (home / ".test-state-dir").mkdir()
    declared = tuple(_get_declared_paths(["$HOME/.test-state-dir"], "rw", "dir", ()))
    log = tmp_path / "launch.log"

    write_launch_outcome(log, make_host_darwin(declared=declared), make_session_darwin(), [])

    assert f"rwDir  $HOME/.test-state-dir -> {home}/.test-state-dir" in log.read_text()


def test_the_outcome_records_ssh_proxy_port_and_agent_socket(tmp_path: Path) -> None:
    log = tmp_path / "launch.log"
    sock = Path("/run/user/1000/ssh-agent.sock")

    write_launch_outcome(
        log,
        make_host_darwin(ssh_agent_socket=sock),
        make_session_darwin(proxy_port=12345, ssh_proxy_port=23456),
        [],
    )

    text = log.read_text()
    assert "proxy:             port 12345, ssh port 23456 (pid 1)" in text
    assert f"ssh agent socket:  {sock}" in text


def test_an_rw_dir_holding_the_sessions_root_warns(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home = Path(os.path.realpath(tmp_path))
    monkeypatch.setenv("HOME", str(home))
    (home / ".test-state-dir").mkdir()
    declared = tuple(_get_declared_paths(["$HOME/.test-state-dir"], "rw", "dir", ()))
    session_dir = home / ".test-state-dir" / "sessions" / "session"

    warnings = get_sessions_root_warnings(make_host_darwin(declared=declared), session_dir)

    assert warnings == [
        f"[WARN][agent-sandbox.nix] {home}/.test-state-dir is declared read-write and "
        f"contains this sandbox's own session records ({session_dir.parent})."
    ]


@pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses permissions")
def test_an_unwritable_sessions_root_fails_with_a_reason(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    monkeypatch.setenv("AGENT_SANDBOX_SESSIONS_ROOT", str(locked / "sessions"))

    with pytest.raises(SystemExit, match="could not create the session directory"):
        create_session_dir(make_spec_darwin(), NOW)

    locked.chmod(0o700)
