from pathlib import Path

from launcher.lib.constants import SANDBOX_SSH_CONTROL_PATH_LINUX, SANDBOX_SSH_INCLUDE_PREFIX
from launcher.lib.ssh_config import (
    expand_store_includes,
    prepare_sandbox_ssh_files,
    rewrite_ssh_config_text,
)


def test_expand_store_includes_expands_literal_glob_and_nested(tmp_path: Path) -> None:
    store = tmp_path / "nix" / "store"
    pkg_a = store / "aaa-rex"
    pkg_b = store / "bbb-extra"
    pkg_a.mkdir(parents=True)
    pkg_b.mkdir(parents=True)

    nested = pkg_b / "nested.conf"
    nested.write_text("Host nested\n    User bob\n")
    rex = pkg_a / "50-rex.conf"
    rex.write_text(f"Include {nested}\nMatch exec \"true\"\n    SetEnv TERM=xterm\n")
    glob_b = pkg_a / "60-more.conf"
    glob_b.write_text("Host extra\n    Port 2222\n")

    outside = tmp_path / "outside.conf"
    outside.write_text("Host bad\n")
    escaped_link = pkg_a / "99-escape.conf"
    escaped_link.symlink_to(outside)

    cfg = (
        f"Include ~/.ssh/extra_config {pkg_a}/50-*.conf {pkg_a}/60-more.conf\n"
        f"Include {escaped_link}\n"
        f"Include {pkg_a}/missing-*.conf\n"
    )
    expanded, includes, warnings = expand_store_includes(cfg, store_root=store)

    assert f"Include ~/.ssh/extra_config {rex} {glob_b}" in expanded
    assert "# (sandbox skipped empty Include)" in expanded
    assert [p for p, _ in includes] == [nested, rex, glob_b]
    assert any("resolves outside" in w for w in warnings)


def test_rewrite_ssh_config_text_rewrites_includes_and_control_path() -> None:
    store_inc = Path("/nix/store/aaa-rex/50-rex.conf")
    text = (
        f"Include ~/.ssh/extra {store_inc}\n"
        "Host special\n"
        "    ControlPath none\n"
        "Host *\n"
        "    ControlMaster auto\n"
        "    ControlPath ~/.ssh/master-%r@%n:%p\n"
        "    ControlPersist 10m\n"
    )
    rewritten = rewrite_ssh_config_text(
        text,
        {store_inc: "/tmp/sandbox-ssh-include-0"},
        SANDBOX_SSH_CONTROL_PATH_LINUX,
    )
    assert "Include ~/.ssh/extra /tmp/sandbox-ssh-include-0" in rewritten
    assert "    ControlPath none\n" in rewritten
    assert f"    ControlPath {SANDBOX_SSH_CONTROL_PATH_LINUX}\n" in rewritten
    assert "~/.ssh/master-" not in rewritten


def test_prepare_sandbox_ssh_files_open_and_tunnel_modes() -> None:
    store_inc = Path("/nix/store/aaa-rex/50-rex.conf")
    staged = prepare_sandbox_ssh_files(
        allow_ssh=True,
        config_declared=False,
        has_host_ssh_config=True,
        ssh_config_text=f"Include {store_inc}\nHost *\n    ControlMaster auto\n",
        ssh_store_includes=((store_inc, "SetEnv TERM=xterm-256color\n"),),
        control_path=SANDBOX_SSH_CONTROL_PATH_LINUX,
        include_mount_path=lambda i: f"{SANDBOX_SSH_INCLUDE_PREFIX}{i}",
        tunnel=None,
        host_config_include_path="/tmp/sandbox-host-ssh-config",
    )
    assert staged.ssh_config is not None
    assert f"Include {SANDBOX_SSH_INCLUDE_PREFIX}0" in staged.ssh_config
    assert f"    ControlPath {SANDBOX_SSH_CONTROL_PATH_LINUX}" in staged.ssh_config
    assert staged.staged_files == (("ssh-include-0", "SetEnv TERM=xterm-256color\n"),)
    assert staged.include_mounts == (("ssh-include-0", f"{SANDBOX_SSH_INCLUDE_PREFIX}0"),)

    tunnel_staged = prepare_sandbox_ssh_files(
        allow_ssh=False,
        config_declared=False,
        has_host_ssh_config=True,
        ssh_config_text=f"Include {store_inc}\nHost demo\n    User alice\n",
        ssh_store_includes=((store_inc, "SetEnv TERM=xterm-256color\n"),),
        control_path=SANDBOX_SSH_CONTROL_PATH_LINUX,
        include_mount_path=lambda i: f"{SANDBOX_SSH_INCLUDE_PREFIX}{i}",
        tunnel=(Path("/nix/store/proxy/bin/sandbox-ssh-connect"), "10.0.2.2", 23456),
        host_config_include_path="/tmp/sandbox-host-ssh-config",
    )
    assert tunnel_staged.ssh_config is not None
    assert 'Include "/tmp/sandbox-host-ssh-config"' in tunnel_staged.ssh_config
    assert f"    ControlPath {SANDBOX_SSH_CONTROL_PATH_LINUX}" in tunnel_staged.ssh_config
    assert tunnel_staged.has_host_config_file is True
    assert dict(tunnel_staged.staged_files)["ssh-host-config"].startswith(
        f"Include {SANDBOX_SSH_INCLUDE_PREFIX}0"
    )
