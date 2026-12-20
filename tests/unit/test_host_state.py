import os
import socket
from pathlib import Path
from typing import Literal

import pytest

from launcher.lib import host_state
from launcher.lib.constants import INFO_PREFIX
from launcher.lib.host_state import (
    DeclaredDir,
    _get_declared_paths,
    _get_gpu_paths,
    _parse_nix_sandbox_setting,
    _parse_nix_user_is_trusted,
    _get_workspace_dir,
    _path_is_socket,
    _read_host_locale_archive,
    _read_host_ssh_agent,
    _read_host_ssh_config,
    _read_host_ssh_file,
    _read_usable_systemd_resolv_conf,
    _resolv_conf_has_loopback_nameserver,
    get_nix_daemon_socket_path,
    is_loopback_ip,
    parse_resolv_conf_nameserver,
)

CONFIG_SHOW = "\n".join(
    [
        "allowed-users = *",
        "sandbox = false",
        "sandbox-fallback = false",
        "store = auto",
        "trusted-users = root",
    ]
)


def test_sandbox_setting_is_read_from_a_config_show_listing() -> None:
    assert _parse_nix_sandbox_setting(CONFIG_SHOW) == "false"


def test_every_sandbox_value_nix_accepts_is_recognised() -> None:
    for value in ("true", "false", "relaxed"):
        assert _parse_nix_sandbox_setting(f"sandbox = {value}\n") == value


def test_sandbox_fallback_is_not_mistaken_for_sandbox() -> None:
    assert _parse_nix_sandbox_setting("sandbox-fallback = true\n") is None


def test_unknown_sandbox_value_reads_as_unknown() -> None:
    # Unknown rather than a default, so a future nix value cannot silently
    # become the permissive answer.
    assert _parse_nix_sandbox_setting("sandbox = someday\n") is None


def test_missing_sandbox_line_reads_as_unknown() -> None:
    assert _parse_nix_sandbox_setting("") is None


def test_trusted_is_read_from_store_info() -> None:
    assert _parse_nix_user_is_trusted('{"trusted":true,"url":"daemon"}') is True
    assert _parse_nix_user_is_trusted('{"trusted":false,"url":"daemon"}') is False


def test_trusted_is_read_from_an_older_daemons_integer() -> None:
    assert _parse_nix_user_is_trusted('{"trusted":1}') is True
    assert _parse_nix_user_is_trusted('{"trusted":0}') is False


def test_absent_trusted_field_reads_as_unknown() -> None:
    assert _parse_nix_user_is_trusted('{"url":"daemon","version":"2.18.1"}') is None


def test_unparseable_store_info_reads_as_unknown() -> None:
    assert _parse_nix_user_is_trusted("error: connection refused") is None
    assert _parse_nix_user_is_trusted("[]") is None


def test_daemon_socket_path_honours_the_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    real = Path(os.path.realpath(tmp_path)) / "socket"
    link = tmp_path / "link"
    link.symlink_to(real)
    monkeypatch.setenv("NIX_DAEMON_SOCKET_PATH", str(link))

    assert get_nix_daemon_socket_path() == real


def test_a_missing_path_is_not_a_socket(tmp_path: Path) -> None:
    assert not _path_is_socket(tmp_path / "socket")


def test_a_regular_file_is_not_a_socket(tmp_path: Path) -> None:
    regular = tmp_path / "socket"
    regular.touch()

    assert not _path_is_socket(regular)


def test_a_listening_socket_is_a_socket(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind("socket")

        assert _path_is_socket(tmp_path / "socket")


def test_a_symlinked_workspace_resolves_to_its_physical_path(tmp_path: Path) -> None:
    real = Path(os.path.realpath(tmp_path)) / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)

    assert _get_workspace_dir("$PWD", {"PWD": str(link)}) == real


@pytest.mark.parametrize("declared", ["/nix/store", "/nix", "/"])
def test_a_directory_containing_the_whole_store_is_not_scanned(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    declared: str,
) -> None:
    import launcher.lib.host_state as host_state

    scanned: list[Path] = []

    def fake_scan(directory: Path, masked: object, max_depth: object) -> tuple[()]:
        scanned.append(directory)
        return ()

    monkeypatch.setattr(host_state, "_get_inner_symlinks", fake_scan)

    paths = host_state._get_declared_paths([declared], "ro", "dir", ())

    assert scanned == []
    assert isinstance(paths[0], host_state.DeclaredDir)
    assert paths[0].inner_symlinks == ()
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("declared", ["/nix/store/abc-pkg", "/nix/var"])
def test_a_directory_not_containing_the_whole_store_is_still_scanned(
    monkeypatch: pytest.MonkeyPatch,
    declared: str,
) -> None:
    import launcher.lib.host_state as host_state

    scanned: list[Path] = []

    def fake_scan(directory: Path, masked: object, max_depth: object) -> tuple[()]:
        scanned.append(directory)
        return ()

    monkeypatch.setattr(host_state, "_get_inner_symlinks", fake_scan)

    host_state._get_declared_paths([declared], "ro", "dir", ())

    assert scanned == [Path(declared)]


@pytest.mark.parametrize("mode", ["rw", "ro"])
def test_a_scanned_directory_is_logged_before_the_scan(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    mode: Literal["rw", "ro"],
) -> None:
    directory = Path(os.path.realpath(tmp_path))
    logged: list[str] = []

    def fake_scan(directory: Path, masked: object, max_depth: object) -> tuple[()]:
        logged.append(capsys.readouterr().err)
        return ()

    monkeypatch.setattr(host_state, "_get_inner_symlinks", fake_scan)

    host_state._get_declared_paths([str(directory)], mode, "dir", ())

    assert logged == [f"{INFO_PREFIX} scanning {mode}Dir {directory} for symlinks\n"]
    assert capsys.readouterr().err == ""


def test_gpu_paths_are_empty_when_disabled() -> None:
    assert _get_gpu_paths(False) == ((), ())


def test_scan_inner_symlinks_false_skips_directory_walk(tmp_path: Path) -> None:
    declared_dir = tmp_path / "dir"
    declared_dir.mkdir()
    target = tmp_path / "target"
    target.touch()
    (declared_dir / "link").symlink_to(target)

    scanned = _get_declared_paths(
        [str(declared_dir)], "ro", "dir", (), scan_inner_symlinks=True
    )
    skipped = _get_declared_paths(
        [str(declared_dir)], "ro", "dir", (), scan_inner_symlinks=False
    )

    assert isinstance(scanned[0], DeclaredDir)
    assert isinstance(skipped[0], DeclaredDir)
    assert len(scanned[0].inner_symlinks) == 1
    assert skipped[0].inner_symlinks == ()


def test_optional_declared_paths_skip_missing_env_empty_env_and_absent_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    real = Path(os.path.realpath(tmp_path))
    existing = real / "existing"
    existing.mkdir()
    dangling = real / "dangling"
    dangling.symlink_to(real / "missing-target")

    monkeypatch.delenv("OPTIONAL_UNSET", raising=False)
    monkeypatch.setenv("OPTIONAL_EMPTY", "")
    monkeypatch.setenv("OPTIONAL_PRESENT", str(existing))

    result = _get_declared_paths(
        [
            "$OPTIONAL_UNSET",
            "$OPTIONAL_UNSET/sub",
            "$OPTIONAL_EMPTY",
            str(real / "missing"),
            str(dangling),
            "$OPTIONAL_PRESENT",
        ],
        "rw",
        "dir",
        (),
        optional=True,
    )

    assert len(result) == 1
    assert result[0].unexpanded_path == "$OPTIONAL_PRESENT"
    assert result[0].expanded_path == existing


def test_optional_declared_paths_still_reject_unsupported_expansion() -> None:
    with pytest.raises(SystemExit, match="unsupported expansion"):
        _get_declared_paths(["${OPTIONAL_VAR:-fallback}"], "ro", "file", (), optional=True)


def test_optional_declared_paths_keep_literal_relative_paths_for_refusal() -> None:
    result = _get_declared_paths(["relative/path"], "ro", "file", (), optional=True)
    assert len(result) == 1
    assert result[0].expanded_path == Path("relative/path")


def test_read_host_ssh_agent_handles_unset_invalid_and_valid_socket(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    assert _read_host_ssh_agent() == (None, None)

    regular = tmp_path / "not-a-socket"
    regular.touch()
    monkeypatch.setenv("SSH_AUTH_SOCK", str(regular))
    assert _read_host_ssh_agent() == (None, str(regular))

    real_tmp = Path(os.path.realpath(tmp_path))
    monkeypatch.chdir(real_tmp)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind("agent.sock")
        link = real_tmp / "agent-link.sock"
        link.symlink_to(real_tmp / "agent.sock")
        monkeypatch.setenv("SSH_AUTH_SOCK", str(link))
        assert _read_host_ssh_agent() == (real_tmp / "agent.sock", str(link))


def test_read_host_ssh_file_accepts_regular_file_and_warns_on_non_store_symlink(
    tmp_path: Path,
) -> None:
    real = Path(os.path.realpath(tmp_path))
    assert _read_host_ssh_file(real / "missing") == (None, None)

    regular = real / "config"
    regular.write_text("Host *\n")
    assert _read_host_ssh_file(regular) == (regular, None)

    outside = real / "outside-config"
    outside.write_text("Host *\n")
    link = real / "linked-config"
    link.symlink_to(outside)
    path, warning = _read_host_ssh_file(link)
    assert path is None
    assert warning is not None and "outside permitted paths" in warning


def test_read_host_ssh_config_reads_text_and_reports_unreadable(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    cfg.write_text("Host demo\n    User alice\n")
    text, includes, warnings = _read_host_ssh_config(cfg)
    assert text == "Host demo\n    User alice\n"
    assert includes == ()
    assert warnings == ()

    missing_text, missing_includes, missing_warnings = _read_host_ssh_config(tmp_path / "missing")
    assert missing_text is None
    assert missing_includes == ()
    assert any("could not read" in w for w in missing_warnings)


def test_resolv_conf_loopback_and_systemd_usability(tmp_path: Path) -> None:
    assert is_loopback_ip("127.0.0.53")
    assert is_loopback_ip("::1")
    assert is_loopback_ip("::1%lo")
    assert not is_loopback_ip("8.8.8.8")
    assert parse_resolv_conf_nameserver("# nameserver 127.0.0.1") is None
    assert parse_resolv_conf_nameserver("nameserver 127.0.0.53") == "127.0.0.53"

    assert _resolv_conf_has_loopback_nameserver(["nameserver 127.0.0.53", "search local"])
    assert _resolv_conf_has_loopback_nameserver(["nameserver ::1"])
    assert not _resolv_conf_has_loopback_nameserver(["nameserver 8.8.8.8", "# nameserver 127.0.0.1"])

    empty_systemd = tmp_path / "systemd-empty.conf"
    empty_systemd.write_text("# comment\nsearch s.mxme.link internal\n")
    assert _read_usable_systemd_resolv_conf(empty_systemd) is None

    loopback_systemd = tmp_path / "systemd-loopback.conf"
    loopback_systemd.write_text("nameserver 127.0.0.1\n")
    assert _read_usable_systemd_resolv_conf(loopback_systemd) is None

    usable_systemd = tmp_path / "systemd-usable.conf"
    usable_systemd.write_text("nameserver 1.1.1.1\nsearch s.mxme.link\n")
    assert _read_usable_systemd_resolv_conf(usable_systemd) == usable_systemd

    assert _read_usable_systemd_resolv_conf(tmp_path / "missing.conf") is None


def test_read_host_locale_archive_resolves_only_store_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store_file = Path(os.path.realpath(os.__file__))
    assert Path("/nix/store") in store_file.parents

    monkeypatch.delenv("LOCALE_ARCHIVE", raising=False)
    assert _read_host_locale_archive() is None

    monkeypatch.setenv("LOCALE_ARCHIVE", "")
    assert _read_host_locale_archive() is None

    monkeypatch.setenv("LOCALE_ARCHIVE", "relative/locale-archive")
    assert _read_host_locale_archive() is None

    monkeypatch.setenv("LOCALE_ARCHIVE", str(tmp_path / "missing-archive"))
    assert _read_host_locale_archive() is None

    outside = tmp_path / "locale-archive"
    outside.touch()
    monkeypatch.setenv("LOCALE_ARCHIVE", str(outside))
    assert _read_host_locale_archive() is None

    dangling = tmp_path / "dangling-archive"
    dangling.symlink_to(tmp_path / "nope")
    monkeypatch.setenv("LOCALE_ARCHIVE", str(dangling))
    assert _read_host_locale_archive() is None

    monkeypatch.setenv("LOCALE_ARCHIVE", str(store_file.parent))
    assert _read_host_locale_archive() is None

    link = tmp_path / "store-locale-archive"
    link.symlink_to(store_file)
    monkeypatch.setenv("LOCALE_ARCHIVE", str(link))
    assert _read_host_locale_archive() == store_file
